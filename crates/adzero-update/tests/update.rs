//! Mise à jour des listes contre un vrai serveur HTTP local.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use adzero_rules::ListCategory;
use adzero_storage::Store;
use adzero_update::{HttpFetcher, ListDir, Rejection, UpdateOutcome, rollback, update, update_all};

const NOW: i64 = 1_800_000_000;

/// Ce que le serveur répond : statut, contenu, étiquette.
struct Page {
    status: u16,
    body: Vec<u8>,
    etag: Option<String>,
}

/// Un petit serveur HTTP/1.1 : une requête par connexion, 304 si l'étiquette
/// demandée est la bonne.
struct Http {
    url: String,
    page: Arc<Mutex<Page>>,
    requests: Arc<AtomicUsize>,
}

impl Http {
    fn start() -> Http {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/liste.txt", listener.local_addr().unwrap());
        let page = Arc::new(Mutex::new(Page {
            status: 200,
            body: Vec::new(),
            etag: None,
        }));
        let requests = Arc::new(AtomicUsize::new(0));
        let (shared, count) = (page.clone(), requests.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut if_none_match = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("if-none-match")
                    {
                        if_none_match = Some(value.trim().to_owned());
                    }
                }
                let page = shared.lock().unwrap();
                let mut out = stream;
                if page.etag.is_some() && page.etag == if_none_match {
                    let _ = out.write_all(
                        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let etag = page
                    .etag
                    .as_ref()
                    .map(|e| format!("ETag: {e}\r\n"))
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\n{etag}Connection: close\r\n\r\n",
                    page.status,
                    page.body.len()
                );
                let _ = out.write_all(head.as_bytes());
                let _ = out.write_all(&page.body);
            }
        });
        Http { url, page, requests }
    }

    fn serve(&self, status: u16, body: Vec<u8>, etag: Option<&str>) {
        *self.page.lock().unwrap() = Page {
            status,
            body,
            etag: etag.map(str::to_owned),
        };
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn list(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| format!("0.0.0.0 ads{i}.example.com\n"))
        .collect::<String>()
        .into_bytes()
}

struct Env {
    store: Store,
    dir: ListDir,
    root: PathBuf,
}

impl Env {
    fn new(name: &str, url: &str) -> Env {
        let root = std::env::temp_dir().join(format!("adzero-update-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Store::open_in_memory().unwrap();
        store
            .add_list_source("pubs", url, ListCategory::Ads, NOW)
            .unwrap();
        Env {
            store,
            dir: ListDir::new(&root).unwrap(),
            root,
        }
    }

    fn update(&mut self, force: bool) -> UpdateOutcome {
        let source = self.store.list_source("pubs").unwrap().unwrap();
        update(
            &mut self.store,
            &self.dir,
            &HttpFetcher::default(),
            &source,
            force,
            NOW,
        )
        .unwrap()
    }

    fn current_rules(&self) -> usize {
        std::fs::read_to_string(self.dir.current("pubs"))
            .unwrap()
            .lines()
            .count()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn installation_puis_telechargement_conditionnel() {
    let http = Http::start();
    let mut env = Env::new("etag", &http.url);
    http.serve(200, list(200), Some("\"v1\""));
    assert!(matches!(
        env.update(false),
        UpdateOutcome::Installed {
            rules: 200,
            previous_rules: 0,
            ..
        }
    ));
    assert_eq!(env.current_rules(), 200);
    let source = env.store.list_source("pubs").unwrap().unwrap();
    assert_eq!((source.rules, source.etag.as_deref()), (200, Some("\"v1\"")));

    // Même étiquette : 304, rien n'est retéléchargé.
    assert_eq!(env.update(false), UpdateOutcome::Unchanged);
    // Sans étiquette mais même contenu : reconnu par son empreinte.
    http.serve(200, list(200), None);
    assert_eq!(env.update(false), UpdateOutcome::Unchanged);
    assert_eq!(http.requests(), 3);
    assert_eq!(env.store.list_versions("pubs", 10).unwrap().len(), 1);
}

#[test]
fn nouvelle_version_et_retour_arriere() {
    let http = Http::start();
    let mut env = Env::new("rollback", &http.url);
    http.serve(200, list(200), None);
    env.update(false);
    http.serve(200, list(250), None);
    assert!(matches!(
        env.update(false),
        UpdateOutcome::Installed {
            rules: 250,
            previous_rules: 200,
            ..
        }
    ));

    let source = env.store.list_source("pubs").unwrap().unwrap();
    let (rules, _) = rollback(&mut env.store, &env.dir, &source, NOW + 1)
        .unwrap()
        .unwrap();
    assert_eq!(rules, 200);
    assert_eq!(env.current_rules(), 200);
    assert_eq!(env.store.list_source("pubs").unwrap().unwrap().rules, 200);
    let versions = env.store.list_versions("pubs", 10).unwrap();
    assert_eq!(versions.len(), 3);
    assert!(versions[1].2, "la version annulée est marquée");
    assert_eq!(env.store.security_events(1).unwrap()[0].1, "list-rollback");
}

#[test]
fn versions_malsaines_refusees() {
    let http = Http::start();
    let mut env = Env::new("reject", &http.url);
    http.serve(200, list(200), None);
    env.update(false);

    // Une page d'erreur servie avec le statut 200.
    http.serve(
        200,
        b"<html>\n<head>\n<title>Maintenance</title>\n</head>\n</html>\n".to_vec(),
        None,
    );
    assert!(matches!(
        env.update(false),
        UpdateOutcome::Rejected(Rejection::Empty | Rejection::Unreadable { .. })
    ));
    assert_eq!(env.current_rules(), 200, "la version en service reste");
    assert!(
        env.store
            .list_source("pubs")
            .unwrap()
            .unwrap()
            .last_error
            .unwrap()
            .contains("refusée")
    );
    assert_eq!(env.store.security_events(1).unwrap()[0].1, "list-rejected");

    // Une liste tronquée : refusée, sauf si on force.
    http.serve(200, list(60), None);
    assert_eq!(
        env.update(false),
        UpdateOutcome::Rejected(Rejection::Shrunk {
            before: 200,
            after: 60
        })
    );
    assert_eq!(env.current_rules(), 200);
    assert!(matches!(
        env.update(true),
        UpdateOutcome::Installed { rules: 60, .. }
    ));
}

#[test]
fn echecs_sans_effet() {
    let http = Http::start();
    let mut env = Env::new("fail", &http.url);
    http.serve(200, list(10), None);
    env.update(false);
    http.serve(500, Vec::new(), None);
    assert_eq!(
        env.update(false),
        UpdateOutcome::Failed("réponse HTTP 500".to_owned())
    );
    assert_eq!(env.current_rules(), 10);

    // Pas de HTTP en clair vers une autre machine : aucune requête n'est faite.
    let before = http.requests();
    env.store
        .add_list_source("clair", "http://example.org/l.txt", ListCategory::Ads, NOW)
        .unwrap();
    let source = env.store.list_source("clair").unwrap().unwrap();
    let outcome = update(
        &mut env.store,
        &env.dir,
        &HttpFetcher::default(),
        &source,
        false,
        NOW,
    )
    .unwrap();
    assert!(matches!(outcome, UpdateOutcome::Failed(e) if e.contains("HTTPS")));
    assert_eq!(http.requests(), before);
}

#[test]
fn toutes_les_sources_actives() {
    let http = Http::start();
    let mut env = Env::new("all", &http.url);
    env.store
        .add_list_source("off", &http.url, ListCategory::Trackers, NOW)
        .unwrap();
    env.store.set_list_source_enabled("off", false).unwrap();
    http.serve(200, list(5), None);
    let outcomes = update_all(&mut env.store, &env.dir, &HttpFetcher::default(), NOW).unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].0, "pubs");
    assert!(!env.dir.current("off").exists());
}
