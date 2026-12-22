//! L'API locale : traitement des requêtes, puis un vrai échange HTTP.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use adzero_api::{Api, Request, Response, has_token, new_token, serve};
use adzero_compatibility::Matrix;
use adzero_core::{Action, Confidence, Decision, Detection, DetectionKind, Outcome, Reason, Source, Target};
use adzero_rules::ListCategory;
use adzero_storage::{DetectionRecord, Store};
use adzero_update::{Fetched, Fetcher, ListDir};
use serde_json::{Value, json};

const NOW: i64 = 1_800_000_000;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("adzero-api-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Un téléchargeur qui sert un contenu fixé par le test, avec une étiquette
/// (ETag) tirée de sa taille : comme un vrai serveur, il répond « pas
/// modifié » quand l'étiquette demandée est celle du contenu.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Vec<u8>>>);

impl Fetcher for Fake {
    fn fetch(&self, _url: &str, etag: Option<&str>) -> Result<Fetched, String> {
        let bytes = self.0.lock().unwrap().clone();
        let current = format!("\"{}\"", bytes.len());
        if etag == Some(current.as_str()) {
            return Ok(Fetched::NotModified);
        }
        Ok(Fetched::Body {
            bytes,
            etag: Some(current),
        })
    }
}

struct Harness {
    api: Api,
    token: String,
    fake: Fake,
}

impl Harness {
    fn new(name: &str) -> Harness {
        let store = Store::open_in_memory().unwrap();
        let token = new_token(&store).unwrap();
        let fake = Fake::default();
        let lists = ListDir::new(scratch(name)).unwrap();
        let api = Api::new(store, Matrix::builtin(), Some(lists))
            .unwrap()
            .with_fetcher(Box::new(fake.clone()));
        Harness { api, token, fake }
    }

    fn call(&mut self, method: &str, path: &str, body: Option<Value>) -> Response {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let authorization = format!("Bearer {}", self.token);
        self.api.handle(
            &Request {
                method,
                path,
                query,
                authorization: Some(&authorization),
                body: body.as_bytes(),
            },
            NOW,
        )
    }

    fn ok(&mut self, method: &str, path: &str, body: Option<Value>) -> Value {
        let response = self.call(method, path, body);
        assert!(
            (200..300).contains(&response.status),
            "{method} {path} : {} {}",
            response.status,
            response.body
        );
        response.body
    }
}

#[test]
fn le_jeton_est_obligatoire() {
    let store = Store::open_in_memory().unwrap();
    let mut api = Api::new(store, Matrix::builtin(), None).unwrap();
    let request = |authorization| Request {
        method: "GET",
        path: "/api/v1/status",
        query: "",
        authorization,
        body: b"",
    };
    // Sans jeton configuré, tout est refusé, sauf la santé.
    assert_eq!(api.handle(&request(Some("Bearer x")), NOW).status, 503);
    let health = Request {
        path: "/api/v1/health",
        ..request(None)
    };
    assert_eq!(api.handle(&health, NOW).status, 200);

    let store = Store::open_in_memory().unwrap();
    assert!(!has_token(&store).unwrap());
    let token = new_token(&store).unwrap();
    assert!(has_token(&store).unwrap());
    assert_eq!(token.len(), 64);
    // Seule l'empreinte est gardée.
    let stored = store.setting("api.token_sha256").unwrap().unwrap();
    assert_ne!(stored, token);
    let mut api = Api::new(store, Matrix::builtin(), None).unwrap();
    assert_eq!(api.handle(&request(None), NOW).status, 401);
    assert_eq!(api.handle(&request(Some("Bearer mauvais")), NOW).status, 401);
    assert_eq!(api.handle(&request(Some(&token)), NOW).status, 401);
    let good = format!("Bearer {token}");
    let response = api.handle(&request(Some(&good)), NOW);
    assert_eq!(response.status, 200);
    assert_eq!(response.body["protection"]["active"], true);
    assert_eq!(response.body["engine"], "local");
}

#[test]
fn appareils() {
    let mut h = Harness::new("appareils");
    let created = h.ok(
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "Salon", "kind": "apple-tv", "address": "192.168.1.20" })),
    );
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["address"], "192.168.1.20");
    assert_eq!(created["excluded"], false);

    // Même adresse : conflit, et rien n'est créé.
    let conflict = h.call(
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "Chambre", "kind": "android-tv", "address": "192.168.1.20" })),
    );
    assert_eq!(conflict.status, 409);
    assert_eq!(
        h.ok("GET", "/api/v1/devices", None)["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let bad = h.call(
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "X", "kind": "grille-pain" })),
    );
    assert_eq!(bad.status, 400);
    let unknown_field = h.call(
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "X", "kind": "apple-tv", "admin": true })),
    );
    assert_eq!(unknown_field.status, 400);

    let path = format!("/api/v1/devices/{id}");
    let patched = h.ok(
        "PATCH",
        &path,
        Some(json!({ "name": "Séjour", "excluded": true })),
    );
    assert_eq!(patched["name"], "Séjour");
    assert_eq!(patched["excluded"], true);
    assert_eq!(patched["address"], "192.168.1.20");
    // Une modification invalide ne change rien.
    assert_eq!(
        h.call("PATCH", &path, Some(json!({ "excluded": false, "address": "x" })))
            .status,
        400
    );
    assert_eq!(h.ok("GET", &path, None)["excluded"], true);
    let cleared = h.ok("PATCH", &path, Some(json!({ "address": null })));
    assert_eq!(cleared["address"], Value::Null);
    assert_eq!(cleared["name"], "Séjour");

    assert_eq!(h.call("GET", "/api/v1/devices/pas-un-id", None).status, 400);
    h.ok("DELETE", &path, None);
    assert_eq!(h.call("GET", &path, None).status, 404);
}

#[test]
fn liste_blanche_plateformes_pause() {
    let mut h = Harness::new("blanche");
    let added = h.call(
        "POST",
        "/api/v1/allowlist",
        Some(json!({ "domain": "Ads.Example.com" })),
    );
    assert_eq!(added.status, 201);
    assert_eq!(added.body["domain"], "ads.example.com");
    assert_eq!(
        h.call(
            "POST",
            "/api/v1/allowlist",
            Some(json!({ "domain": "ads.example.com" }))
        )
        .status,
        200
    );
    assert_eq!(
        h.call("POST", "/api/v1/allowlist", Some(json!({ "domain": "com" })))
            .status,
        400
    );
    assert_eq!(
        h.ok("GET", "/api/v1/allowlist", None)["domains"],
        json!(["ads.example.com"])
    );
    h.ok("DELETE", "/api/v1/allowlist/ads.example.com", None);
    assert_eq!(
        h.call("DELETE", "/api/v1/allowlist/ads.example.com", None).status,
        404
    );

    let platforms = h.ok("GET", "/api/v1/platforms", None);
    let slug = platforms["platforms"][0]["slug"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/platforms/{slug}/allowlisted");
    h.ok("PUT", &path, Some(json!({ "allowlisted": true })));
    let platforms = h.ok("GET", "/api/v1/platforms", None);
    assert_eq!(platforms["platforms"][0]["allowlisted"], true);
    assert_eq!(
        h.call(
            "PUT",
            "/api/v1/platforms/inconnue/allowlisted",
            Some(json!({ "allowlisted": true }))
        )
        .status,
        404
    );

    let compat = h.ok("GET", "/api/v1/compatibility", None);
    assert_eq!(compat["default_status"], "unknown");
    assert!(!compat["entries"].as_array().unwrap().is_empty());

    assert_eq!(h.ok("GET", "/api/v1/pause", None)["paused"], false);
    let paused = h.ok("PUT", "/api/v1/pause", Some(json!({ "minutes": 30 })));
    assert_eq!(paused["until"], NOW + 1800);
    assert_eq!(h.ok("GET", "/api/v1/status", None)["protection"]["active"], false);
    assert_eq!(
        h.call("PUT", "/api/v1/pause", Some(json!({ "minutes": 0 })))
            .status,
        400
    );
    assert_eq!(h.ok("DELETE", "/api/v1/pause", None)["paused"], false);
}

#[test]
fn historique_et_faux_positif() {
    let mut h = Harness::new("historique");
    let detection = Detection {
        kind: DetectionKind::AdRequest,
        confidence: Confidence::new(99).unwrap(),
        source: Source::Network,
        target: Target::Request {
            host: "ads.example.com".to_owned(),
        },
        platform: None,
        device: None,
    };
    let decision = Decision {
        action: Action::BlockRequest,
        reason: Reason::Blocked,
    };
    let record = DetectionRecord::new(&detection, decision, Outcome::Neutralized { measured: None }, NOW);
    h.api.store_mut().record(&record).unwrap();

    let list = h.ok("GET", "/api/v1/detections?limit=10", None);
    let first = &list["detections"][0];
    assert_eq!(first["blocked_host"], "ads.example.com");
    assert_eq!(first["action"], "block-request");
    assert_eq!(first["confidence"], 99);
    assert_eq!(h.call("GET", "/api/v1/detections?limit=0", None).status, 400);

    let id = first["id"].as_i64().unwrap();
    let reported = h.ok("POST", &format!("/api/v1/detections/{id}/false-positive"), None);
    assert_eq!(reported["allowlisted"], "ads.example.com");
    assert_eq!(
        h.ok("GET", "/api/v1/allowlist", None)["domains"],
        json!(["ads.example.com"])
    );
    assert_eq!(
        h.call("POST", "/api/v1/detections/999/false-positive", None)
            .status,
        404
    );

    let events = h.ok("GET", "/api/v1/security-events", None);
    assert_eq!(events["events"][0]["kind"], "false-positive");
    assert!(
        h.ok("GET", "/api/v1/statistics", None)["ads_detected"]
            .as_u64()
            .is_some()
    );
}

#[test]
fn listes() {
    let mut h = Harness::new("listes");
    assert_eq!(h.call("POST", "/api/v1/lists/pubs/update", None).status, 404);
    h.api
        .store_mut()
        .add_list_source("pubs", "https://listes.example/pubs.txt", ListCategory::Ads, NOW)
        .unwrap();
    let hosts = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|i| format!("0.0.0.0 ads{i}.example.com\n"))
            .collect::<String>()
            .into_bytes()
    };
    *h.fake.0.lock().unwrap() = hosts(200);
    let installed = h.ok("POST", "/api/v1/lists/pubs/update", None);
    assert_eq!(installed["result"], "installed");
    assert_eq!(installed["rules"], 200);

    // Une version qui a fondu est refusée, sauf avec force.
    *h.fake.0.lock().unwrap() = hosts(20);
    assert_eq!(
        h.ok("POST", "/api/v1/lists/pubs/update", None)["result"],
        "rejected"
    );
    let forced = h.ok(
        "POST",
        "/api/v1/lists/pubs/update",
        Some(json!({ "force": true })),
    );
    assert_eq!(forced["result"], "installed");
    assert_eq!(forced["rules"], 20);

    let back = h.ok("POST", "/api/v1/lists/pubs/rollback", None);
    assert_eq!(back["rules"], 200);
    // La source sert encore la version annulée : la mise à jour par l'API
    // la refuse (retour arrière en vigueur), et pas seulement la première
    // fois (requête conditionnelle avec l'étiquette de la version annulée).
    for _ in 0..3 {
        let held = h.ok("POST", "/api/v1/lists/pubs/update", None);
        assert_eq!(held["result"], "rejected", "{held}");
    }
    let lists = h.ok("GET", "/api/v1/lists", None);
    assert_eq!(lists["lists"][0]["rolled_back"], true);
    assert_eq!(lists["lists"][0]["rules"], 200);
    // Une nouvelle version s'installe normalement, et la note disparaît.
    *h.fake.0.lock().unwrap() = hosts(210);
    assert_eq!(
        h.ok("POST", "/api/v1/lists/pubs/update", None)["result"],
        "installed"
    );
    let lists = h.ok("GET", "/api/v1/lists", None);
    assert_eq!(lists["lists"][0]["rolled_back"], false);
    assert_eq!(lists["lists"][0]["rules"], 210);
    let back = h.ok("POST", "/api/v1/lists/pubs/rollback", None);
    assert_eq!(back["rules"], 200);
    let lists = h.ok("GET", "/api/v1/lists", None);
    assert_eq!(lists["lists"][0]["rules"], 200);
    assert_eq!(lists["lists"][0]["signing_key_id"], Value::Null);
    assert_eq!(lists["lists"][0]["category"], "ads");
}

#[test]
fn chemins_et_methodes() {
    let mut h = Harness::new("chemins");
    assert_eq!(h.call("GET", "/api/v1/inconnu", None).status, 404);
    assert_eq!(h.call("GET", "/autre", None).status, 404);
    assert_eq!(h.call("DELETE", "/api/v1/status", None).status, 405);
    assert_eq!(h.call("GET", "/api/v1/lists/pubs/update", None).status, 405);
    assert_eq!(h.call("POST", "/api/v1/allowlist", None).status, 400);
    assert_eq!(h.call("GET", "/api/v1/status/", None).status, 200);
}

/// Envoie une requête HTTP brute et renvoie le statut, les en-têtes et le corps.
fn http(addr: SocketAddr, request: &str) -> (u16, String, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (
        status,
        head.to_owned(),
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}

#[test]
fn echange_http() {
    let dir = scratch("http");
    let db = dir.join("adzero.db");
    let token = new_token(&Store::open(&db).unwrap()).unwrap();

    let refused = serve("0.0.0.0:0".parse().unwrap(), &db);
    assert!(refused.is_err(), "l'API ne doit écouter qu'en local");

    let server = serve("127.0.0.1:0".parse().unwrap(), &db).unwrap();
    let addr = server.addr();

    let (status, head, body) = http(
        addr,
        "GET /api/v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(body["status"], "ok");
    let head = head.to_ascii_lowercase();
    assert!(head.contains("content-type: application/json"));
    assert!(!head.contains("access-control-allow-origin"));

    let (status, _, _) = http(
        addr,
        "GET /api/v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);

    let body = r#"{"name":"Salon","kind":"apple-tv"}"#;
    let (status, _, created) = http(
        addr,
        &format!(
            "POST /api/v1/devices HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(status, 201);
    assert_eq!(created["name"], "Salon");

    // Les changements faits par l'API sont dans la base partagée.
    assert_eq!(Store::open(&db).unwrap().devices().unwrap().len(), 1);

    let big = "x".repeat(70 * 1024);
    let (status, _, _) = http(
        addr,
        &format!(
            "POST /api/v1/allowlist HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        ),
    );
    assert_eq!(status, 413);

    server.stop();
}

/// Comme `http`, mais échoue si la réponse tarde plus de `within`.
fn http_within(addr: SocketAddr, request: &str, within: std::time::Duration) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(within)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .unwrap_or_else(|e| panic!("pas de réponse en {within:?} : {e}"));
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

/// Un serveur de listes lent : il signale chaque demande reçue, puis attend
/// le feu vert du test pour répondre.
fn slow_list_server(
    body: Vec<u8>,
) -> (
    SocketAddr,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    use std::sync::mpsc::channel;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (asked, asked_rx) = channel();
    let (go, go_rx) = channel::<()>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let _ = asked.send(());
            if go_rx.recv().is_err() {
                return;
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&body);
        }
    });
    (addr, asked_rx, go)
}

#[test]
fn une_liste_lente_ne_fige_pas_l_api() {
    let dir = scratch("lente");
    let db = dir.join("adzero.db");
    let list: Vec<u8> = (0..200)
        .map(|i| format!("0.0.0.0 ads{i}.example.com\n"))
        .collect::<String>()
        .into_bytes();
    let (lists, asked, go) = slow_list_server(list);
    let token = {
        let store = Store::open(&db).unwrap();
        store
            .add_list_source(
                "pubs",
                &format!("http://{lists}/pubs.txt"),
                ListCategory::Ads,
                NOW,
            )
            .unwrap();
        new_token(&store).unwrap()
    };
    let server = serve("127.0.0.1:0".parse().unwrap(), &db).unwrap();
    let addr = server.addr();
    let update = format!(
        "POST /api/v1/lists/pubs/update HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let first = {
        let update = update.clone();
        std::thread::spawn(move || http_within(addr, &update, std::time::Duration::from_secs(60)))
    };
    // Le téléchargement a commencé et le serveur de listes ne répond pas.
    asked.recv_timeout(std::time::Duration::from_secs(30)).unwrap();

    // Pendant ce temps, l'API répond aux autres requêtes.
    let quick = std::time::Duration::from_secs(5);
    let (status, body) = http_within(
        addr,
        &format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
             Connection: close\r\n\r\n"
        ),
        quick,
    );
    assert_eq!(status, 200);
    assert_eq!(body["protection"]["active"], true);
    // Une seconde mise à jour de la même liste ne relance pas le téléchargement.
    let (status, body) = http_within(addr, &update, quick);
    assert_eq!(status, 409, "{body}");

    // Le serveur de listes répond : la version est installée.
    go.send(()).unwrap();
    let (status, body) = first.join().unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["result"], "installed");
    assert_eq!(body["rules"], 200);
    // Terminée, la mise à jour peut être relancée.
    go.send(()).unwrap();
    let (status, body) = http_within(addr, &update, std::time::Duration::from_secs(60));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["result"], "unchanged");
    server.stop();
}

#[test]
fn appareils_vus_sur_le_reseau() {
    let mut h = Harness::new("reseau");
    let tv: std::net::IpAddr = "192.168.1.23".parse().unwrap();
    let other: std::net::IpAddr = "192.168.1.30".parse().unwrap();
    let store = h.api.store_mut();
    store
        .record_network_clients(&[(tv, 12), (other, 1)], NOW)
        .unwrap();
    store
        .set_network_client_details(tv, Some("a4:5e:60:11:22:33"), Some("lgwebostv.lan"), NOW)
        .unwrap();
    let list = h.ok("GET", "/api/v1/network/clients", None);
    let tv_json = list["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["address"] == "192.168.1.23")
        .unwrap()
        .clone();
    assert_eq!(tv_json["hostname"], "lgwebostv.lan");
    assert_eq!(tv_json["suggested_name"], "lgwebostv");
    assert_eq!(tv_json["suggested_kind"], "webos");
    assert_eq!(tv_json["queries"], 12);
    assert_eq!(tv_json["device"], Value::Null);

    // Déclaré d'un geste avec la suggestion : il est relié.
    let device = h.ok(
        "POST",
        "/api/v1/devices",
        Some(json!({ "name": "lgwebostv", "kind": "webos", "address": "192.168.1.23" })),
    );
    let list = h.ok("GET", "/api/v1/network/clients", None);
    let linked = list["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["address"] == "192.168.1.23")
        .unwrap()
        .clone();
    assert_eq!(linked["device"], device["id"]);
    assert_eq!(h.call("POST", "/api/v1/network/clients", None).status, 405);
}

#[test]
fn diagnostic() {
    let mut h = Harness::new("diagnostic");
    let d = h.ok("GET", "/api/v1/diagnostics", None);
    let checks = d["checks"].as_array().unwrap();
    let lists = checks.iter().find(|c| c["id"] == "lists").unwrap();
    assert_eq!(lists["level"], "error");
    assert!(lists["remedy"].as_str().unwrap().contains("adzero lists"));
    assert_eq!(d["errors"], 1);
    assert_eq!(checks[0]["level"], "error", "les problèmes d'abord");
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "clock" && c["level"] == "ok" && c["remedy"].is_null())
    );
}

/// L'API locale n'a pas de limite par adresse : tous ses clients partagent
/// 127.0.0.1, et plus de 16 connexions simultanées sont toutes servies.
#[test]
fn api_locale_sans_limite_par_adresse() {
    let dir = scratch("connexions");
    let db = dir.join("adzero.db");
    new_token(&Store::open(&db).unwrap()).unwrap();
    let server = serve("127.0.0.1:0".parse().unwrap(), &db).unwrap();
    let addr = server.addr();
    // Toutes ouvertes avant la première requête : elles sont simultanées.
    let mut streams: Vec<TcpStream> = (0..24).map(|_| TcpStream::connect(addr).unwrap()).collect();
    std::thread::sleep(std::time::Duration::from_millis(500));
    for (i, stream) in streams.iter_mut().enumerate() {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap_or_else(|e| panic!("connexion {i} : {e}"));
        let mut head = [0u8; 12];
        stream
            .read_exact(&mut head)
            .unwrap_or_else(|e| panic!("connexion {i} sans réponse : {e}"));
        assert_eq!(&head, b"HTTP/1.1 200", "connexion {i}");
    }
}
