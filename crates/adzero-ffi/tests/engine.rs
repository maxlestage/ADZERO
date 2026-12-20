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

mod tunnel {
    use super::*;
    use adzero_dns::tunnel::{UdpFlow, build_udp, parse_udp};
    use adzero_ffi::{PacketVerdict, tunnel_mtu};

    fn flow() -> UdpFlow {
        UdpFlow {
            source: "10.111.222.2".parse().unwrap(),
            destination: "10.111.222.1".parse().unwrap(),
            source_port: 40_000,
            destination_port: 53,
        }
    }

    fn ip_query(id: u16, name: &str) -> Vec<u8> {
        build_udp(&flow(), &query(id, name)).unwrap()
    }

    /// La réponse du résolveur à `q` : l'adresse 1.2.3.4, plus `padding`
    /// octets dans un enregistrement TXT.
    fn upstream_answer(q: &[u8], padding: usize) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] |= 0x80;
        r[3] = 0x80;
        r[6..8].copy_from_slice(&2u16.to_be_bytes());
        r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        r.extend_from_slice(&[0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(padding as u16).to_be_bytes());
        r.extend(std::iter::repeat_n(b'x', padding));
        r
    }

    #[test]
    fn bloque_dans_le_tunnel() {
        let dir = scratch("tunnel-bloque");
        let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
        let PacketVerdict::Respond { packet } = engine.handle_packet(ip_query(9, "x.ads.example.com")) else {
            panic!("devrait être bloqué");
        };
        let reply = parse_udp(&packet).unwrap();
        assert_eq!(reply.flow, flow().reversed());
        assert_eq!(&reply.payload[..2], &9u16.to_be_bytes());
        assert_eq!(&reply.payload[reply.payload.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn transmet_et_rapporte_la_reponse() {
        let dir = scratch("tunnel-transmet");
        let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
        let PacketVerdict::Forward { query: pending } = engine.handle_packet(ip_query(5, "example.com"))
        else {
            panic!("devrait être transmis");
        };
        let q = pending.payload();
        assert_eq!(q, query(5, "example.com"));

        let packet = pending.reply(upstream_answer(&q, 0)).unwrap();
        let reply = parse_udp(&packet).unwrap();
        assert_eq!(reply.flow, flow().reversed());
        assert_eq!(reply.payload, upstream_answer(&q, 0).as_slice());

        // Une réponse à une autre requête n'est jamais injectée.
        assert!(
            pending
                .reply(upstream_answer(&query(6, "example.com"), 0))
                .is_none()
        );
        assert!(
            pending
                .reply(upstream_answer(&query(5, "autre.example.com"), 0))
                .is_none()
        );
        assert!(pending.reply(vec![1, 2, 3]).is_none());

        // Trop grande pour le tunnel : tronquée, mais rapportée.
        let big = pending.reply(upstream_answer(&q, 2000)).unwrap();
        assert!(big.len() <= tunnel_mtu() as usize);
        let payload = parse_udp(&big).unwrap().payload;
        assert!(adzero_dns::is_truncated(payload));
        assert!(adzero_dns::is_response_to(payload, &q));

        let servfail = pending.servfail().unwrap();
        let payload = parse_udp(&servfail).unwrap().payload;
        assert_eq!(payload[3] & 0x0F, 2);
        assert_eq!(&payload[..2], &5u16.to_be_bytes());
    }

    #[test]
    fn ignore_ce_qui_n_est_pas_du_dns() {
        let dir = scratch("tunnel-ignore");
        let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
        let other_port = UdpFlow {
            destination_port: 443,
            ..flow()
        };
        let packet = build_udp(&other_port, &query(1, "ads.example.com")).unwrap();
        assert!(matches!(engine.handle_packet(packet), PacketVerdict::Ignore));
        assert!(matches!(
            engine.handle_packet(vec![0x45, 0, 0]),
            PacketVerdict::Ignore
        ));
        // Une requête DNS incomprise est transmise (fail-open).
        let garbage = build_udp(&flow(), &[1, 2, 3]).unwrap();
        assert!(matches!(
            engine.handle_packet(garbage),
            PacketVerdict::Forward { .. }
        ));
    }
}

/// Un téléchargeur qui sert une liste et sa signature.
struct Signed {
    body: Vec<u8>,
    signature: Option<String>,
}

impl ListFetcher for Signed {
    fn fetch(&self, url: String, _etag: Option<String>) -> Result<FetchResult, FetchError> {
        let bytes = if url.ends_with(".minisig") {
            self.signature
                .clone()
                .ok_or(FetchError::Failed { reason: "404".into() })?
                .into_bytes()
        } else {
            self.body.clone()
        };
        Ok(FetchResult::Body { bytes, etag: None })
    }
}

#[test]
fn liste_signee_par_l_application() {
    use adzero_security::{SecretKey, trusted_comment};

    let dir = scratch("signee");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    engine
        .add_list(
            "pubs".into(),
            "https://listes.example/pubs.txt".into(),
            ListKind::Ads,
        )
        .unwrap();
    let key = SecretKey::generate().unwrap();
    assert!(matches!(
        engine.set_list_public_key("pubs".into(), Some("pas une clé".into())),
        Err(EngineError::Invalid { .. })
    ));
    engine
        .set_list_public_key("pubs".into(), Some(key.public_key().to_base64()))
        .unwrap();
    assert_eq!(
        engine.lists().unwrap()[0].signing_key_id,
        Some(key.public_key().id())
    );

    // Sans signature : rien n'est installé.
    let body = hosts("s", 150);
    let unsigned = Arc::new(Signed {
        body: body.clone(),
        signature: None,
    });
    let updates = engine.update_lists(unsigned).unwrap();
    assert!(matches!(updates[0].result, ListUpdateResult::Failed { .. }));
    assert!(!blocked(&engine, "s1.example.org"));

    // Signée pour un autre contenu : refusée.
    let forged = Arc::new(Signed {
        body: body.clone(),
        signature: Some(
            key.sign(&hosts("t", 150), &trusted_comment(10, "pubs.txt"))
                .unwrap(),
        ),
    });
    let updates = engine.update_lists(forged).unwrap();
    assert!(matches!(updates[0].result, ListUpdateResult::Rejected { .. }));

    // Bien signée : en service.
    let good = Arc::new(Signed {
        body: body.clone(),
        signature: Some(key.sign(&body, &trusted_comment(10, "pubs.txt")).unwrap()),
    });
    let updates = engine.update_lists(good).unwrap();
    assert!(matches!(
        updates[0].result,
        ListUpdateResult::Installed { rules: 150, .. }
    ));
    assert!(blocked(&engine, "s1.example.org"));

    engine.set_list_public_key("pubs".into(), None).unwrap();
    assert_eq!(engine.lists().unwrap()[0].signing_key_id, None);
}

#[test]
fn catalogue_ajoute_a_l_ouverture() {
    let dir = scratch("catalogue");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    let added = engine.add_catalog_lists().unwrap();
    assert!(added.iter().any(|n| n == "hagezi-light"));
    assert!(added.iter().any(|n| n == "japon"));
    assert!(
        !added.iter().any(|n| n == "adguard-dns"),
        "réservée à la passerelle"
    );
    assert_eq!(engine.lists().unwrap().len(), added.len());
    let catalog = engine.catalog_lists().unwrap();
    assert_eq!(catalog.len(), added.len());
    assert!(catalog.iter().all(|l| l.added));
    assert!(catalog.iter().any(|l| l.countries.contains(&"kr".to_owned())));

    // Une liste retirée n'est pas remise à l'ouverture suivante.
    engine.remove_list("japon".into()).unwrap();
    assert!(engine.add_catalog_lists().unwrap().is_empty());
    assert!(
        !engine
            .catalog_lists()
            .unwrap()
            .iter()
            .find(|l| l.name == "japon")
            .unwrap()
            .added
    );
}
