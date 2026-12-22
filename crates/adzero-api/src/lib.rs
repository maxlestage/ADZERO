//! # API locale ADZERO et centre de contrôle
//!
//! Une API HTTP/JSON pour le centre de contrôle et les applications : état,
//! appareils, listes blanches, plateformes, compatibilité, historique,
//! statistiques, listes téléchargées, pause, appareils appairés. Préfixe :
//! `/api/v1`.
//!
//! ## Sécurité
//!
//! - **Locale, ou chiffrée sur le réseau local.** [`serve`] n'écoute que sur
//!   `127.0.0.1` ou `::1`. [`serve_control`] écoute sur une adresse privée
//!   du réseau local, en **HTTPS seulement** pour l'API, avec un certificat
//!   émis par l'autorité de la passerelle, limitée aux adresses locales
//!   ([`certs`]) ; il ne sert que les appareils du réseau local.
//! - **Jeton obligatoire** : chaque requête, sauf `GET /api/v1/health` et
//!   l'appairage, porte `Authorization: Bearer <jeton>` : le jeton principal
//!   ([`new_token`]) ou celui d'un appareil appairé (un par appareil,
//!   révocable). Seules les empreintes SHA-256 sont gardées.
//! - **Appairage** : un code à 8 caractères ([`new_pairing_code`]), valable
//!   10 minutes, à usage unique, 5 essais au plus, s'échange contre le jeton
//!   d'un appareil.
//! - **Pas de CORS** : une page d'un autre site ne peut pas piloter l'API.
//!
//! Le traitement ([`Api::handle`]) est séparé du transport HTTP : il se teste
//! sans réseau.

mod assets;
pub mod certs;
mod http;
mod routes;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use adzero_compatibility::Matrix;
use adzero_core::time::now;
use adzero_storage::{Store, StoreError};
use adzero_update::{Fetched, Fetcher, HttpFetcher, ListDir};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Préférence qui garde l'empreinte du jeton.
const TOKEN_SETTING: &str = "api.token_sha256";
/// Préférence qui garde le code d'appairage en cours.
const PAIRING_SETTING: &str = "api.pairing";
/// Durée de validité d'un code d'appairage (secondes).
const PAIRING_LIFETIME: i64 = 600;
/// Essais permis par code d'appairage.
const PAIRING_ATTEMPTS: u32 = 5;
/// Caractères des codes : sans I, O, 0 ni 1, qui se confondent.
const PAIRING_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// Taille maximale d'un corps de requête.
pub(crate) const MAX_BODY: usize = 64 * 1024;

/// Qui appelle l'API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caller {
    /// Le jeton principal (`adzero api token`).
    Main,
    /// Un appareil appairé.
    Client(i64),
}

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

/// Le téléchargeur des listes, partagé : il sert **hors** du verrou de
/// l'API, pour qu'un serveur lent ne fige pas les autres requêtes.
pub(crate) type SharedFetcher = Arc<dyn Fetcher + Send + Sync>;

/// Un téléchargeur fourni par l'appelant ([`Api::with_fetcher`]), qui n'est
/// pas forcément partageable entre fils : ses appels passent un à un.
struct Serialized(Mutex<Box<dyn Fetcher + Send>>);

impl Fetcher for Serialized {
    fn fetch(&self, url: &str, etag: Option<&str>) -> Result<Fetched, String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fetch(url, etag)
    }
}

/// Le traitement des requêtes.
pub struct Api {
    pub(crate) store: Store,
    pub(crate) matrix: Matrix,
    pub(crate) lists: Option<ListDir>,
    pub(crate) fetcher: SharedFetcher,
    /// Les listes en cours de mise à jour (une seule mise à jour par liste).
    pub(crate) updating: Arc<Mutex<HashSet<String>>>,
}

/// Une requête traitée en une fois, ou un téléchargement à faire sans tenir
/// le verrou de l'API avant de terminer.
pub(crate) enum Staged {
    /// La réponse.
    Done(Response),
    /// Une mise à jour de liste : télécharger ([`routes::download`]), puis
    /// terminer sous le verrou ([`routes::finish_list_update`]).
    Download(routes::ListDownload),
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
            fetcher: Arc::new(HttpFetcher::default()),
            updating: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    /// Remplace le téléchargeur des listes (tests, miroir).
    pub fn with_fetcher(mut self, fetcher: Box<dyn Fetcher + Send>) -> Api {
        self.fetcher = Arc::new(Serialized(Mutex::new(fetcher)));
        self
    }

    /// La base, pour ce que l'API n'expose pas (enregistrer une détection).
    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    /// Traite une requête à la date `now`.
    pub fn handle(&mut self, request: &Request<'_>, now: i64) -> Response {
        match (request.method, request.path.trim_end_matches('/')) {
            ("GET", "/api/v1/health") => {
                return Response::ok(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }));
            }
            ("POST", "/api/v1/pair") => return routes::pair(self, request.body, now),
            _ => {}
        }
        match self.authenticate(request, now) {
            Ok(caller) => routes::route(self, request, now, caller),
            Err(response) => response,
        }
    }

    /// Comme [`Api::handle`], mais une mise à jour de liste s'arrête avant le
    /// téléchargement : le serveur le fait sans tenir le verrou de l'API.
    pub(crate) fn begin(&mut self, request: &Request<'_>, now: i64) -> Staged {
        let Some(name) = routes::list_update_target(request) else {
            return Staged::Done(self.handle(request, now));
        };
        let prepared = self
            .authenticate(request, now)
            .and_then(|_| routes::prepare_list_update(self, name, request.body));
        match prepared {
            Ok(download) => Staged::Download(download),
            Err(response) => Staged::Done(response),
        }
    }

    fn authenticate(&self, request: &Request<'_>, now: i64) -> Result<Caller, Response> {
        match self.caller(request.authorization, now)? {
            Some(caller) => Ok(caller),
            None => Err(Response::error(401, "jeton absent ou invalide")),
        }
    }

    fn caller(&self, authorization: Option<&str>, now: i64) -> Result<Option<Caller>, Response> {
        let expected = self.store.setting(TOKEN_SETTING)?;
        let token = authorization
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(str::trim);
        if let Some(token) = token.filter(|t| !t.is_empty()) {
            let hash = sha256_hex(token.as_bytes());
            if expected
                .as_ref()
                .is_some_and(|e| constant_time_eq(hash.as_bytes(), e.as_bytes()))
            {
                return Ok(Some(Caller::Main));
            }
            if let Some(id) = self.store.api_client_seen(&hash, now)? {
                return Ok(Some(Caller::Client(id)));
            }
        }
        if expected.is_none() && self.store.api_clients()?.is_empty() {
            return Err(Response::error(
                503,
                "API non configurée : créer un jeton avec `adzero api token` \
                 ou appairer un appareil avec `adzero api pair`",
            ));
        }
        Ok(None)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Comparaison en temps constant : la durée ne révèle pas le préfixe commun.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut bytes).expect("la source aléatoire du système est indisponible");
    bytes
}

/// Un jeton aléatoire de 256 bits, en hexadécimal.
pub(crate) fn random_token() -> String {
    random_bytes::<32>().iter().map(|b| format!("{b:02x}")).collect()
}

/// Crée un nouveau jeton principal (le précédent cesse de fonctionner) et le
/// renvoie. Seule son empreinte est gardée : il ne pourra pas être réaffiché.
pub fn new_token(store: &Store) -> Result<String, StoreError> {
    let token = random_token();
    store.set_setting(TOKEN_SETTING, &sha256_hex(token.as_bytes()))?;
    Ok(token)
}

/// L'empreinte d'un jeton, telle que la base la garde.
pub(crate) fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Vrai si l'API a un jeton principal ou un appareil appairé.
pub fn has_token(store: &Store) -> Result<bool, StoreError> {
    Ok(store.setting(TOKEN_SETTING)?.is_some() || !store.api_clients()?.is_empty())
}

/// Un code d'appairage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingCode {
    /// Le code, en deux groupes de 4 (« K7QX-M2PA »).
    pub code: String,
    /// Fin de validité.
    pub expires_at: i64,
}

/// Crée un code d'appairage, valable 10 minutes et une fois ; il remplace le
/// code précédent. Seule son empreinte est gardée.
pub fn new_pairing_code(store: &Store, now: i64) -> Result<PairingCode, StoreError> {
    let code: String = random_bytes::<8>()
        .iter()
        .map(|b| char::from(PAIRING_ALPHABET[usize::from(b & 31)]))
        .collect();
    let expires_at = now + PAIRING_LIFETIME;
    store.set_setting(
        PAIRING_SETTING,
        &format!("{}:{expires_at}:{PAIRING_ATTEMPTS}", sha256_hex(code.as_bytes())),
    )?;
    Ok(PairingCode {
        code: format!("{}-{}", &code[..4], &code[4..]),
        expires_at,
    })
}

/// Consomme le code d'appairage `code` s'il est bon. Un essai manqué en
/// retire un ; le code disparaît après 5 essais, à son expiration ou à son
/// premier usage.
pub(crate) fn redeem_pairing_code(store: &Store, code: &str, now: i64) -> Result<bool, StoreError> {
    let Some(state) = store.setting(PAIRING_SETTING)? else {
        return Ok(false);
    };
    let mut parts = state.split(':');
    let (Some(hash), Some(Ok(expires_at)), Some(Ok(attempts))) = (
        parts.next(),
        parts.next().map(str::parse::<i64>),
        parts.next().map(str::parse::<u32>),
    ) else {
        store.remove_setting(PAIRING_SETTING)?;
        return Ok(false);
    };
    if expires_at <= now || attempts == 0 {
        store.remove_setting(PAIRING_SETTING)?;
        return Ok(false);
    }
    let code: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if constant_time_eq(sha256_hex(code.as_bytes()).as_bytes(), hash.as_bytes()) {
        store.remove_setting(PAIRING_SETTING)?;
        return Ok(true);
    }
    if attempts <= 1 {
        store.remove_setting(PAIRING_SETTING)?;
    } else {
        store.set_setting(PAIRING_SETTING, &format!("{hash}:{expires_at}:{}", attempts - 1))?;
    }
    Ok(false)
}

/// Le centre de contrôle, tel qu'il est publié sur le réseau local.
#[derive(Debug, Clone)]
pub struct ControlInfo {
    /// L'adresse du centre de contrôle (`https://192.168.1.10:8443`).
    pub origin: String,
    /// La page d'installation, en clair (`http://192.168.1.10:8443/`).
    pub setup: String,
    /// Le nom de l'autorité de la passerelle.
    pub authority: String,
    /// L'empreinte SHA-256 de son certificat, comme iOS l'affiche.
    pub fingerprint: String,
}

/// L'API en marche.
pub struct ApiServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    control: Option<ControlInfo>,
}

impl ApiServer {
    /// L'adresse effective.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Le centre de contrôle, pour un serveur démarré par [`serve_control`].
    pub fn control(&self) -> Option<&ControlInfo> {
        self.control.as_ref()
    }

    /// Arrête l'API.
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.thread.join();
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn open_api(db: &Path) -> Result<Api, BoxError> {
    let db: PathBuf = db.to_owned();
    let store = Store::open(&db)?;
    let lists = ListDir::beside(&db).ok();
    Ok(Api::new(store, Matrix::builtin(), lists)?)
}

fn start(
    listener: TcpListener,
    shared: http::Shared,
    control: Option<ControlInfo>,
) -> Result<ApiServer, BoxError> {
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let shared = Arc::new(shared);
    let thread = thread::Builder::new()
        .name("adzero-api".to_owned())
        .spawn(move || http::accept_loop(listener, shared, flag))?;
    Ok(ApiServer {
        addr,
        stop,
        thread,
        control,
    })
}

/// Démarre l'API sur `listen` (adresse locale seulement), avec sa propre
/// connexion à la base `db`. Le centre de contrôle y est aussi servi, en
/// HTTP : `http://127.0.0.1:<port>/` est un contexte sûr pour le navigateur
/// de la machine (ou un tunnel SSH).
pub fn serve(listen: SocketAddr, db: &Path) -> Result<ApiServer, BoxError> {
    if !listen.ip().is_loopback() {
        return Err(format!(
            "l'API n'écoute que sur une adresse locale (127.0.0.1 ou ::1), pas {listen} : \
             pour le réseau local, utiliser le centre de contrôle chiffré (--control)"
        )
        .into());
    }
    let shared = http::Shared {
        api: Mutex::new(open_api(db)?),
        assets: Arc::new(assets::Assets::new()),
        tls: None,
        origin: None,
    };
    start(TcpListener::bind(listen)?, shared, None)
}

/// Démarre le centre de contrôle sur `listen`, une adresse privée du réseau
/// local de la passerelle (`192.168.1.10:8443`) : HTTPS pour le centre et
/// l'API ; en clair, la seule page d'installation. L'autorité est gardée
/// dans `dir` (créée au premier démarrage).
pub fn serve_control(listen: SocketAddr, db: &Path, dir: &Path) -> Result<ApiServer, BoxError> {
    serve_control_at(listen, listen.ip(), db, dir)
}

/// Comme [`serve_control`], mais écoute sur `bind` en publiant l'adresse
/// `published` (certificat, liens) : `bind` est `published` ou une adresse
/// locale (tests, redirection de port locale).
#[doc(hidden)]
pub fn serve_control_at(
    bind: SocketAddr,
    published: IpAddr,
    db: &Path,
    dir: &Path,
) -> Result<ApiServer, BoxError> {
    if !certs::is_local_network(published) {
        return Err(format!(
            "le centre de contrôle écoute sur une adresse privée du réseau local \
             (192.168.x.x, 10.x.x.x, 172.16-31.x.x, 169.254.x.x, fc00::/7, fe80::/10), pas {bind}"
        )
        .into());
    }
    if bind.ip() != published && !bind.ip().is_loopback() {
        return Err(format!("adresse d'écoute {bind} différente de l'adresse publiée {published}").into());
    }
    let authority = certs::Authority::load_or_create(dir, now())?;
    let listener = TcpListener::bind(bind)?;
    let addr = SocketAddr::new(published, listener.local_addr()?.port());
    let host = local_hostname();
    let info = ControlInfo {
        origin: format!("https://{addr}"),
        setup: format!("http://{addr}/"),
        authority: authority.common_name(),
        fingerprint: authority.fingerprint(),
    };
    let shared = http::Shared {
        api: Mutex::new(open_api(db)?),
        assets: Arc::new(assets::Assets::new()),
        tls: Some(http::Tls::new(authority, published, host)?),
        origin: Some(info.origin.clone()),
    };
    start(listener, shared, Some(info))
}

/// `<nom de la machine>.local`, si le nom s'y prête.
fn local_hostname() -> Option<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()?;
    let name = name.trim().to_ascii_lowercase();
    let valid = (1..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    valid.then(|| format!("{name}.local"))
}

/// Répond à une requête reçue.
pub(crate) fn serve_request(
    shared: &http::Shared,
    scheme: http::Scheme,
    incoming: &http::Incoming,
) -> http::Outgoing {
    use http::{Outgoing, Scheme};

    let (path, query) = incoming.target.split_once('?').unwrap_or((&incoming.target, ""));
    let origin = shared.origin.as_deref().unwrap_or_default();
    if path == "/api" || path.starts_with("/api/") {
        if scheme == Scheme::Setup {
            return Outgoing::json(&Response::error(
                403,
                format!("l'API ne répond qu'en HTTPS : {origin}{path}"),
            ));
        }
        let request = http::api_request(incoming, path, query);
        let staged = shared
            .api
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin(&request, now());
        let response = match staged {
            Staged::Done(response) => response,
            Staged::Download(download) => {
                // Le téléchargement (jusqu'à plusieurs minutes) se fait sans
                // le verrou : les autres requêtes sont servies pendant ce temps.
                let downloaded = routes::download(download);
                let mut api = shared.api.lock().unwrap_or_else(PoisonError::into_inner);
                routes::finish_list_update(&mut api, downloaded, now())
            }
        };
        return Outgoing::json(&response);
    }
    if !matches!(incoming.method.as_str(), "GET" | "HEAD") {
        if scheme == Scheme::Setup {
            return redirect(origin, &incoming.target);
        }
        return Outgoing::json(&Response::error(
            405,
            "seules les lectures (GET) sont permises ici",
        ))
        .header("Allow", "GET, HEAD");
    }
    if let Some(tls) = &shared.tls {
        let authority = tls.authority();
        let setup_page = matches!(path, "/setup" | "/installer") || (scheme == Scheme::Setup && path == "/");
        if setup_page {
            let page = shared
                .assets
                .versioned(assets::SETUP)
                .replace("{{NAME}}", &html_escape(&authority.common_name()))
                .replace("{{FINGERPRINT}}", &html_escape(&authority.fingerprint()))
                .replace("{{URL}}", &html_escape(&format!("{origin}/")))
                .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));
            return Outgoing::new(200, "text/html; charset=utf-8", page.into_bytes())
                .header("Cache-Control", "no-store")
                .header("Content-Security-Policy", assets::CSP)
                .header("X-Frame-Options", "DENY");
        }
        match path {
            "/adzero.mobileconfig" => {
                let url = format!("{origin}/");
                let profile = authority.mobileconfig(Some((&url, shared.assets.touch_icon())));
                return Outgoing::new(200, "application/x-apple-aspen-config", profile.into_bytes())
                    .header(
                        "Content-Disposition",
                        "attachment; filename=\"adzero.mobileconfig\"",
                    )
                    .header("Cache-Control", "no-store");
            }
            "/adzero-ca.crt" => {
                return Outgoing::new(200, "application/x-x509-ca-cert", authority.der().to_vec())
                    .header("Content-Disposition", "attachment; filename=\"adzero-ca.crt\"")
                    .header("Cache-Control", "no-store");
            }
            "/adzero-ca.pem" => {
                return Outgoing::new(200, "application/x-pem-file", authority.pem().as_bytes().to_vec())
                    .header("Content-Disposition", "attachment; filename=\"adzero-ca.pem\"")
                    .header("Cache-Control", "no-store");
            }
            _ => {}
        }
    }
    match shared.assets.get(path) {
        // En clair, seulement ce qu'il faut à la page d'installation.
        Some(_) if scheme == Scheme::Setup && !SETUP_FILES.contains(&path) => {
            redirect(origin, &incoming.target)
        }
        Some(asset) => http::asset(asset, assets::Assets::is_html(asset).then_some(assets::CSP)),
        None if scheme == Scheme::Setup => redirect(origin, &incoming.target),
        None => Outgoing::new(
            404,
            "text/plain; charset=utf-8",
            "Page introuvable.\n".as_bytes().to_vec(),
        )
        .header("Cache-Control", "no-store"),
    }
}

/// Les seuls fichiers servis en clair : ceux de la page d'installation.
const SETUP_FILES: &[&str] = &["/app.css", "/icon.svg", "/icons/apple-touch-icon.png"];

fn redirect(origin: &str, target: &str) -> http::Outgoing {
    http::Outgoing::new(308, "text/plain; charset=utf-8", b"HTTPS\n".to_vec())
        .header("Location", format!("{origin}{target}"))
        .header("Cache-Control", "no-store")
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Fait passer `input`, des octets reçus tels quels, par le serveur HTTP
/// (comme sur l'API locale) et renvoie les octets répondus, avec l'API pour
/// la requête suivante. Pour les essais de robustesse : aucune entrée ne
/// doit le faire paniquer.
#[doc(hidden)]
pub fn serve_bytes(api: Api, input: &[u8]) -> (Vec<u8>, Api) {
    use std::sync::OnceLock;
    static ASSETS: OnceLock<Arc<assets::Assets>> = OnceLock::new();
    let shared = http::Shared {
        api: Mutex::new(api),
        assets: ASSETS.get_or_init(|| Arc::new(assets::Assets::new())).clone(),
        tls: None,
        origin: None,
    };
    let mut stream = http::Memory::new(input);
    http::serve_stream(&shared, http::Scheme::Local, &mut stream);
    let api = shared.api.into_inner().unwrap_or_else(PoisonError::into_inner);
    (stream.output, api)
}
