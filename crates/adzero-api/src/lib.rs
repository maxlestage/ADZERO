//! # API locale ADZERO
//!
//! Une API HTTP/JSON pour le Control Center et les applications : état,
//! appareils, listes blanches, plateformes, compatibilité, historique,
//! statistiques, listes téléchargées, pause. Préfixe : `/api/v1`.
//!
//! ## Sécurité
//!
//! - **Locale seulement** : [`serve`] refuse une adresse d'écoute qui n'est
//!   pas locale (`127.0.0.1`, `::1`). L'accès depuis le réseau, chiffré par
//!   TLS, viendra avec le Control Center.
//! - **Jeton obligatoire** : chaque requête, sauf `GET /api/v1/health`, porte
//!   `Authorization: Bearer <jeton>`. Seule l'empreinte SHA-256 du jeton est
//!   gardée ([`new_token`]) ; sans jeton configuré, l'API refuse tout.
//! - **Pas de CORS** : une page web ne peut pas piloter l'API.
//!
//! Le traitement ([`Api::handle`]) est séparé du transport HTTP : il se teste
//! sans réseau.

mod routes;

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use adzero_compatibility::Matrix;
use adzero_core::time::now;
use adzero_storage::{Store, StoreError};
use adzero_update::{Fetcher, HttpFetcher, ListDir};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Préférence qui garde l'empreinte du jeton.
const TOKEN_SETTING: &str = "api.token_sha256";
/// Taille maximale d'un corps de requête.
const MAX_BODY: usize = 64 * 1024;

/// Une requête, indépendante du transport.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Méthode HTTP (`GET`, `POST`...).
    pub method: &'a str,
    /// Chemin, sans la requête (`/api/v1/devices`).
    pub path: &'a str,
    /// Paramètres (`limit=20`), sans le `?`.
    pub query: &'a str,
    /// Valeur de l'en-tête `Authorization`.
    pub authorization: Option<&'a str>,
    /// Corps.
    pub body: &'a [u8],
}

/// Une réponse JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    /// Statut HTTP.
    pub status: u16,
    /// Corps JSON.
    pub body: Value,
}

impl Response {
    pub(crate) fn ok(body: Value) -> Response {
        Response { status: 200, body }
    }

    pub(crate) fn created(body: Value) -> Response {
        Response { status: 201, body }
    }

    pub(crate) fn error(status: u16, message: impl Into<String>) -> Response {
        Response {
            status,
            body: json!({ "error": message.into() }),
        }
    }
}

impl From<StoreError> for Response {
    fn from(e: StoreError) -> Response {
        let status = match &e {
            StoreError::NotFound(_) => 404,
            StoreError::InvalidName(_) | StoreError::InvalidListName(_) | StoreError::Inconsistent(_) => 400,
            StoreError::AddressTaken(_) | StoreError::ListExists(_) => 409,
            StoreError::Sqlite(_) | StoreError::NewerSchema { .. } => 500,
        };
        Response::error(status, e.to_string())
    }
}

/// Le traitement des requêtes.
pub struct Api {
    pub(crate) store: Store,
    pub(crate) matrix: Matrix,
    pub(crate) lists: Option<ListDir>,
    pub(crate) fetcher: Box<dyn Fetcher + Send>,
}

impl Api {
    /// L'API sur cette base. `lists` est le dossier des listes téléchargées :
    /// sans lui, leur mise à jour et leur retour arrière sont indisponibles.
    /// Le catalogue des plateformes de la base est aligné sur `matrix`.
    pub fn new(mut store: Store, matrix: Matrix, lists: Option<ListDir>) -> Result<Api, StoreError> {
        store.sync_platforms(
            matrix
                .platforms()
                .iter()
                .map(|p| (p.slug.as_str(), p.name.as_str(), p.category.as_str())),
        )?;
        Ok(Api {
            store,
            matrix,
            lists,
            fetcher: Box::new(HttpFetcher::default()),
        })
    }

    /// Remplace le téléchargeur des listes (tests, miroir).
    pub fn with_fetcher(mut self, fetcher: Box<dyn Fetcher + Send>) -> Api {
        self.fetcher = fetcher;
        self
    }

    /// La base, pour ce que l'API n'expose pas (enregistrer une détection).
    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Traite une requête à la date `now`.
    pub fn handle(&mut self, request: &Request<'_>, now: i64) -> Response {
        if request.method == "GET" && request.path == "/api/v1/health" {
            return Response::ok(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }));
        }
        match self.authorized(request.authorization) {
            Ok(true) => {}
            Ok(false) => return Response::error(401, "jeton absent ou invalide"),
            Err(response) => return response,
        }
        routes::route(self, request, now)
    }

    fn authorized(&self, authorization: Option<&str>) -> Result<bool, Response> {
        let Some(expected) = self.store.setting(TOKEN_SETTING)? else {
            return Err(Response::error(
                503,
                "API non configurée : créer un jeton avec `adzero api token`",
            ));
        };
        let Some(token) = authorization.and_then(|a| a.strip_prefix("Bearer ")) else {
            return Ok(false);
        };
        Ok(constant_time_eq(
            sha256_hex(token.trim().as_bytes()).as_bytes(),
            expected.as_bytes(),
        ))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Comparaison en temps constant : la durée ne révèle pas le préfixe commun.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Crée un nouveau jeton (le précédent cesse de fonctionner) et le renvoie.
/// Seule son empreinte est gardée : il ne pourra pas être réaffiché.
pub fn new_token(store: &Store) -> Result<String, StoreError> {
    let mut bytes = [0u8; 32];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut bytes).expect("la source aléatoire du système est indisponible");
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    store.set_setting(TOKEN_SETTING, &sha256_hex(token.as_bytes()))?;
    Ok(token)
}

/// Vrai si l'API a un jeton.
pub fn has_token(store: &Store) -> Result<bool, StoreError> {
    Ok(store.setting(TOKEN_SETTING)?.is_some())
}

/// L'API en marche.
pub struct ApiServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl ApiServer {
    /// L'adresse effective.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Arrête l'API.
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.join();
    }
}

/// Démarre l'API sur `listen` (adresse locale seulement), avec sa propre
/// connexion à la base `db`.
pub fn serve(listen: SocketAddr, db: &Path) -> Result<ApiServer, Box<dyn std::error::Error + Send + Sync>> {
    if !listen.ip().is_loopback() {
        return Err(format!(
            "l'API n'écoute que sur une adresse locale (127.0.0.1 ou ::1), pas {listen} : \
             l'accès chiffré depuis le réseau viendra avec le Control Center"
        )
        .into());
    }
    let db: PathBuf = db.to_owned();
    let store = Store::open(&db)?;
    let lists = ListDir::beside(&db).ok();
    let mut api = Api::new(store, Matrix::builtin(), lists)?;
    let server = tiny_http::Server::http(listen)?;
    let addr = server
        .server_addr()
        .to_ip()
        .ok_or("adresse d'écoute inattendue")?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::Builder::new()
        .name("adzero-api".to_owned())
        .spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match server.recv_timeout(Duration::from_millis(200)) {
                    Ok(Some(request)) => respond(&mut api, request),
                    Ok(None) => {}
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            }
        })?;
    Ok(ApiServer { addr, stop, thread })
}

fn respond(api: &mut Api, mut request: tiny_http::Request) {
    let url = request.url().to_owned();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let method = request.method().as_str().to_owned();
    let authorization = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Authorization"))
        .map(|h| h.value.as_str().to_owned());
    let response = if request.body_length().is_some_and(|n| n > MAX_BODY) {
        Response::error(413, "corps de requête trop grand")
    } else {
        let mut body = Vec::new();
        match request
            .as_reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut body)
        {
            Ok(_) if body.len() > MAX_BODY => Response::error(413, "corps de requête trop grand"),
            Ok(_) => api.handle(
                &Request {
                    method: &method,
                    path,
                    query,
                    authorization: authorization.as_deref(),
                    body: &body,
                },
                now(),
            ),
            Err(_) => Response::error(400, "corps de requête illisible"),
        }
    };
    let bytes = serde_json::to_vec(&response.body).unwrap_or_default();
    let mut http = tiny_http::Response::from_data(bytes).with_status_code(response.status);
    for (name, value) in [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
    ] {
        if let Ok(header) = tiny_http::Header::from_bytes(name, value) {
            http = http.with_header(header);
        }
    }
    let _ = request.respond(http);
}
