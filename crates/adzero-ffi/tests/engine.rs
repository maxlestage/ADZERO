//! Le moteur tel que le verront Kotlin et Swift.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use adzero_ffi::{
    BundledList, DnsVerdict, Engine, EngineConfig, EngineError, FetchError, FetchResult, ListFetcher,
    ListKind, ListUpdateResult, compatibility, version,
};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("adzero-ffi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn query(id: u16, name: &str) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    packet
}

fn engine(dir: &std::path::Path, bundled: &str) -> Arc<Engine> {
    let list = dir.join("fournie.txt");
    std::fs::write(&list, bundled).unwrap();
    Engine::new(EngineConfig {
        database: dir.join("donnees/adzero.db").to_string_lossy().into_owned(),
        bundled_lists: vec![BundledList {
            path: list.to_string_lossy().into_owned(),
            kind: ListKind::Ads,
        }],
    })
    .unwrap()
}

fn blocked(engine: &Engine, name: &str) -> bool {
    matches!(
        engine.handle_dns(query(7, name), None),
        DnsVerdict::Respond { .. }
    )
}

#[test]
fn bloque_transmet_et_compte() {
    let dir = scratch("dns");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    let DnsVerdict::Respond { packet } = engine.handle_dns(query(42, "x.ads.example.com"), None) else {
        panic!("devrait être bloqué");
    };
    assert_eq!(&packet[..2], &42u16.to_be_bytes());
    assert_eq!(&packet[packet.len() - 4..], &[0, 0, 0, 0]);
    assert_eq!(
        engine.handle_dns(query(1, "example.com"), None),
        DnsVerdict::Forward
    );
    // Fail-open : un paquet incompris est transmis.
    assert_eq!(engine.handle_dns(vec![1, 2, 3], None), DnsVerdict::Forward);
    assert_eq!(
        engine.handle_dns(query(2, "x.ads.example.com"), Some("pas une adresse".into())),
        DnsVerdict::Respond {
            packet: packet.clone()
        }
        .clone_with_id(2)
    );

    assert_eq!(engine.flush(), 2);
    let status = engine.status().unwrap();
    assert!(status.protection_active);
    assert_eq!(status.statistics.ads_neutralized, 2);
    assert_eq!(status.lists.len(), 1);
    assert_eq!(status.lists[0].rules, 1);
    assert_eq!(status.version, version());

    let history = engine.recent_detections(10).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].action, "block-request");
    assert_eq!(history[0].blocked_host.as_deref(), Some("x.ads.example.com"));
}

trait WithId {
    fn clone_with_id(self, id: u16) -> Self;
}

impl WithId for DnsVerdict {
    fn clone_with_id(self, id: u16) -> DnsVerdict {
        match self {
            DnsVerdict::Respond { mut packet } => {
                packet[..2].copy_from_slice(&id.to_be_bytes());
                DnsVerdict::Respond { packet }
            }
            other => other,
        }
    }
}

#[test]
fn pause_liste_blanche_faux_positif() {
    let dir = scratch("reglages");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n0.0.0.0 pub.example.net\n");
    engine.pause(10).unwrap();
    assert!(!blocked(&engine, "ads.example.com"));
    assert!(!engine.status().unwrap().protection_active);
    assert!(matches!(engine.pause(0), Err(EngineError::Invalid { .. })));
    engine.resume().unwrap();
    assert!(blocked(&engine, "ads.example.com"));

    assert!(engine.allow_domain("ads.example.com".into()).unwrap());
    assert!(!blocked(&engine, "ads.example.com"));
    assert!(matches!(
        engine.allow_domain("com".into()),
        Err(EngineError::Invalid { .. })
    ));
    assert_eq!(
        engine.allowed_domains().unwrap(),
        vec!["ads.example.com".to_owned()]
    );
    assert!(engine.disallow_domain("ads.example.com".into()).unwrap());
    assert!(blocked(&engine, "ads.example.com"));

    assert!(blocked(&engine, "pub.example.net"));
    let id = engine.recent_detections(1).unwrap()[0].id;
    assert_eq!(
        engine.report_false_positive(id).unwrap().as_deref(),
        Some("pub.example.net")
    );
    assert!(!blocked(&engine, "pub.example.net"));
    assert!(matches!(
        engine.report_false_positive(9999),
        Err(EngineError::NotFound { .. })
    ));
}

/// Le téléchargeur de l'application, simulé.
struct Fake {
    body: Mutex<Vec<u8>>,
    urls: Mutex<Vec<String>>,
    fail: bool,
}

impl ListFetcher for Fake {
    fn fetch(&self, url: String, _etag: Option<String>) -> Result<FetchResult, FetchError> {
        self.urls.lock().unwrap().push(url);
        if self.fail {
            return Err(FetchError::Failed {
                reason: "hors ligne".into(),
            });
        }
        Ok(FetchResult::Body {
            bytes: self.body.lock().unwrap().clone(),
            etag: None,
        })
    }
}

fn hosts(prefix: &str, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| format!("0.0.0.0 {prefix}{i}.example.org\n"))
        .collect::<String>()
        .into_bytes()
}

#[test]
fn listes_telechargees_par_l_application() {
    let dir = scratch("listes");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    assert!(matches!(
        engine.add_list("pubs".into(), "http://exemple.org/l.txt".into(), ListKind::Ads),
        Err(EngineError::Invalid { .. })
    ));
    engine
        .add_list(
            "pubs".into(),
            "https://listes.example/pubs.txt".into(),
            ListKind::Ads,
        )
        .unwrap();
    assert_eq!(engine.status().unwrap().lists.len(), 2);

    let fake = Arc::new(Fake {
        body: Mutex::new(hosts("a", 200)),
        urls: Mutex::default(),
        fail: false,
    });
    let updates = engine.update_lists(fake.clone()).unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        updates[0].result,
        ListUpdateResult::Installed {
            rules: 200,
            previous_rules: 0
        }
    );
    assert_eq!(
        fake.urls.lock().unwrap().as_slice(),
        ["https://listes.example/pubs.txt"]
    );
    // La nouvelle version sert aussitôt.
    assert!(blocked(&engine, "a7.example.org"));

    // Une version qui a fondu est refusée : l'ancienne reste.
    *fake.body.lock().unwrap() = hosts("b", 10);
    let updates = engine.update_lists(fake.clone()).unwrap();
    assert!(matches!(updates[0].result, ListUpdateResult::Rejected { .. }));
    assert!(blocked(&engine, "a7.example.org"));
    assert!(!blocked(&engine, "b1.example.org"));

    // Un téléchargeur en échec ne casse rien.
    let offline = Arc::new(Fake {
        body: Mutex::default(),
        urls: Mutex::default(),
        fail: true,
    });
    let updates = engine.update_lists(offline).unwrap();
    assert_eq!(
        updates[0].result,
        ListUpdateResult::Failed {
            reason: "hors ligne".into()
        }
    );
    assert_eq!(
        engine.lists().unwrap()[0].last_error.as_deref(),
        Some("hors ligne")
    );

    *fake.body.lock().unwrap() = hosts("c", 300);
    engine.update_lists(fake).unwrap();
    assert!(blocked(&engine, "c1.example.org"));
    assert_eq!(engine.rollback_list("pubs".into()).unwrap(), 200);
    assert!(blocked(&engine, "a7.example.org"));
    assert!(!blocked(&engine, "c1.example.org"));

    engine.set_list_enabled("pubs".into(), false).unwrap();
    assert!(!blocked(&engine, "a7.example.org"));
    assert!(blocked(&engine, "ads.example.com"));
    engine.remove_list("pubs".into()).unwrap();
    assert!(engine.lists().unwrap().is_empty());
    assert_eq!(engine.status().unwrap().lists.len(), 1);
}

#[test]
fn donnees_conservees_entre_deux_demarrages() {
    let dir = scratch("redemarrage");
    {
        let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
        assert!(blocked(&engine, "ads.example.com"));
        engine.allow_domain("cdn.example.com".into()).unwrap();
        engine.flush();
    }
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    assert_eq!(engine.status().unwrap().statistics.ads_neutralized, 1);
    assert_eq!(
        engine.allowed_domains().unwrap(),
        vec!["cdn.example.com".to_owned()]
    );
}

#[test]
fn compatibilite_sans_promesse() {
    let netflix = compatibility("netflix".into(), "android-tv".into()).unwrap();
    assert!(!netflix.verified);
    let unknown = compatibility("inconnue".into(), "apple-tv".into()).unwrap();
    assert_eq!(unknown.status, "unknown");
    assert!(!unknown.verified);
    assert!(compatibility("netflix".into(), "grille-pain".into()).is_err());
}

#[test]
fn le_moteur_est_partageable_entre_fils() {
    let dir = scratch("fils");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let engine = engine.clone();
            std::thread::spawn(move || {
                for j in 0..100 {
                    let name = if j % 2 == 0 {
                        "ads.example.com"
                    } else {
                        "example.com"
                    };
                    engine.handle_dns(query(i * 100 + j, name), None);
                }
            })
        })
        .collect();
    engine.maintain().unwrap();
    for t in threads {
        t.join().unwrap();
    }
    engine.flush();
    assert_eq!(engine.status().unwrap().statistics.ads_neutralized, 400);
}
