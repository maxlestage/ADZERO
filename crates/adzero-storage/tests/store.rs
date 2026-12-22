//! Tests du stockage local.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use adzero_core::time::DAY;
use adzero_core::{
    Action, Capabilities, Confidence, Decision, Detection, DetectionKind, DeviceKind, Mode, Outcome, Policy,
    Source, Target, decide,
};
use adzero_rules::Domain;
use adzero_storage::{DetectionRecord, SCHEMA_VERSION, Store, StoreError};

const NOW: i64 = 1_800_000_000;

fn detection(kind: DetectionKind, target: Target) -> Detection {
    Detection {
        kind,
        confidence: Confidence::CERTAIN,
        source: Source::Network,
        target,
        platform: Some("youtube".to_owned()),
        device: None,
    }
}

fn request(host: &str) -> Target {
    Target::Request {
        host: host.to_owned(),
    }
}

#[test]
fn schema_cree_et_rouvert() {
    let dir = std::env::temp_dir().join(format!("adzero-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("schema.db");
    let _ = std::fs::remove_file(&path);
    {
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        store.add_device("Salon", DeviceKind::AppleTv, NOW).unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.devices().unwrap().len(), 1);
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn base_plus_recente_refusee() {
    let dir = std::env::temp_dir().join(format!("adzero-test-new-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("newer.db");
    let _ = std::fs::remove_file(&path);
    {
        let conn = rusqlite_open(&path);
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
    }
    assert!(matches!(Store::open(&path), Err(StoreError::NewerSchema { .. })));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn rusqlite_open(path: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

#[test]
fn appareils() {
    let store = Store::open_in_memory().unwrap();
    let tv = store.add_device("  Salon ", DeviceKind::Tizen, NOW).unwrap();
    let phone = store
        .add_device("Téléphone", DeviceKind::Iphone, NOW + 1)
        .unwrap();
    assert_eq!(tv.name, "Salon");
    assert_eq!(tv.mode, Mode::Gateway);
    assert_eq!(phone.mode, Mode::Local);
    assert_ne!(tv.id, phone.id);

    store.rename_device(tv.id, "Télévision").unwrap();
    store.set_device_excluded(tv.id, true).unwrap();
    store.mark_synced(phone.id, "0.1.0", NOW + 5).unwrap();
    let devices = store.devices().unwrap();
    assert_eq!(devices[0].name, "Télévision");
    assert!(devices[0].excluded);
    assert_eq!(devices[1].engine_version.as_deref(), Some("0.1.0"));
    assert_eq!(devices[1].last_sync_at, Some(NOW + 5));

    assert!(matches!(
        store.rename_device(tv.id, " "),
        Err(StoreError::InvalidName(_))
    ));
    store.remove_device(tv.id).unwrap();
    assert!(store.device(tv.id).unwrap().is_none());
    assert!(matches!(store.remove_device(tv.id), Err(StoreError::NotFound(_))));
}

#[test]
fn contexte_de_decision() {
    let mut store = Store::open_in_memory().unwrap();
    store.sync_platforms([("youtube", "YouTube", "video")]).unwrap();
    let tv = store.add_device("Salon", DeviceKind::AndroidTv, NOW).unwrap();
    let caps = Capabilities {
        network_filtering: true,
        official_skip: false,
    };

    let ctx = store.context(Some(tv.id), Some("youtube"), caps, NOW).unwrap();
    assert!(!ctx.protection_paused && !ctx.device_excluded && !ctx.platform_allowlisted);

    store.set_device_excluded(tv.id, true).unwrap();
    store.set_platform_allowlisted("youtube", true).unwrap();
    store.pause_until(NOW + 600).unwrap();
    let ctx = store.context(Some(tv.id), Some("youtube"), caps, NOW).unwrap();
    assert!(ctx.protection_paused && ctx.device_excluded && ctx.platform_allowlisted);

    // La pause expire d'elle-même.
    let ctx = store.context(None, None, caps, NOW + 601).unwrap();
    assert!(!ctx.protection_paused);
    store.resume().unwrap();
    assert_eq!(store.paused_until(NOW).unwrap(), None);

    // La liste blanche survit à une mise à jour du catalogue.
    store
        .sync_platforms([("youtube", "YouTube (nouveau nom)", "video")])
        .unwrap();
    assert_eq!(store.allowlisted_platforms().unwrap(), ["youtube"]);
    assert!(store.set_platform_allowlisted("inconnue", true).is_err());
}

#[test]
fn statistiques_et_temps_economise() {
    let mut store = Store::open_in_memory().unwrap();
    let blocked = Decision {
        action: Action::BlockRequest,
        reason: adzero_core::Reason::Blocked,
    };
    let reported = Decision {
        action: Action::Report,
        reason: adzero_core::Reason::NotSupported,
    };

    let d = detection(DetectionKind::AdRequest, request("ads.example.com"));
    store
        .record(&DetectionRecord::new(
            &d,
            blocked,
            Outcome::Neutralized {
                measured: Some(Duration::from_secs(15)),
            },
            NOW,
        ))
        .unwrap();
    let d = detection(DetectionKind::MidRoll, Target::Playback);
    store
        .record(&DetectionRecord::new(
            &d,
            reported,
            Outcome::NotNeutralized,
            NOW + DAY,
        ))
        .unwrap();
    let d = detection(DetectionKind::Tracker, request("t.example.net"));
    store
        .record(&DetectionRecord::new(
            &d,
            blocked,
            Outcome::Neutralized { measured: None },
            NOW,
        ))
        .unwrap();

    let stats = store.statistics().unwrap();
    assert_eq!(stats.ads_detected, 2);
    assert_eq!(stats.ads_neutralized, 1);
    assert_eq!(stats.trackers_blocked, 1);
    assert_eq!(stats.time_saved, Duration::from_secs(15));

    // Les statistiques survivent à la purge des détections.
    assert_eq!(store.purge_detections_before(NOW + DAY).unwrap(), 2);
    assert_eq!(store.recent_detections(10).unwrap().len(), 1);
    assert_eq!(store.statistics().unwrap(), stats);
}

#[test]
fn neutralisation_fictive_refusee() {
    let mut store = Store::open_in_memory().unwrap();
    let d = detection(DetectionKind::MidRoll, Target::Playback);
    let reported = Decision {
        action: Action::Report,
        reason: adzero_core::Reason::NotSupported,
    };
    let record = DetectionRecord::new(
        &d,
        reported,
        Outcome::Neutralized {
            measured: Some(Duration::from_secs(60)),
        },
        NOW,
    );
    assert!(matches!(store.record(&record), Err(StoreError::Inconsistent(_))));
    assert_eq!(store.statistics().unwrap().time_saved, Duration::ZERO);
}

#[test]
fn aucune_donnee_de_visionnage() {
    // Seul un domaine effectivement bloqué est gardé ; jamais un hôte simplement observé.
    let mut store = Store::open_in_memory().unwrap();
    let d = detection(DetectionKind::StreamInsertedAd, request("cdn.example.com"));
    let decision = decide(
        &d,
        &adzero_core::Context {
            capabilities: Capabilities {
                network_filtering: true,
                official_skip: true,
            },
            ..Default::default()
        },
        &Policy::DEFAULT,
    );
    assert_eq!(decision.action, Action::Report);
    store
        .record(&DetectionRecord::new(&d, decision, Outcome::NotNeutralized, NOW))
        .unwrap();
    let (_, record) = &store.recent_detections(1).unwrap()[0];
    assert_eq!(record.blocked_host, None);
    assert_eq!(record.decision, decision);
}

#[test]
fn faux_positif_restaure() {
    let mut store = Store::open_in_memory().unwrap();
    let d = detection(DetectionKind::AdRequest, request("api.example.com"));
    let blocked = Decision {
        action: Action::BlockRequest,
        reason: adzero_core::Reason::Blocked,
    };
    let id = store
        .record(&DetectionRecord::new(
            &d,
            blocked,
            Outcome::Neutralized { measured: None },
            NOW,
        ))
        .unwrap();

    let domain = store.report_false_positive(id, NOW + 1).unwrap();
    assert_eq!(domain.as_ref().map(Domain::as_str), Some("api.example.com"));
    assert_eq!(
        store.allowed_domains().unwrap(),
        [Domain::parse("api.example.com").unwrap()]
    );
    assert_eq!(store.security_events(5).unwrap()[0].1, "false-positive");
    assert!(matches!(
        store.report_false_positive(999, NOW),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn liste_blanche_par_domaine() {
    let store = Store::open_in_memory().unwrap();
    let domain = Domain::parse("ok.example.com").unwrap();
    assert!(store.allow_domain(&domain, NOW).unwrap());
    assert!(!store.allow_domain(&domain, NOW).unwrap());
    assert_eq!(store.allowed_domains().unwrap(), std::slice::from_ref(&domain));
    assert!(store.disallow_domain(&domain).unwrap());
    assert!(!store.disallow_domain(&domain).unwrap());
    assert!(store.allowed_domains().unwrap().is_empty());
}

#[test]
fn appareil_supprime_detections_conservees() {
    let mut store = Store::open_in_memory().unwrap();
    let tv = store.add_device("Salon", DeviceKind::AndroidTv, NOW).unwrap();
    let mut d = detection(DetectionKind::PreRoll, Target::Playback);
    d.device = Some(tv.id);
    let reported = Decision {
        action: Action::Report,
        reason: adzero_core::Reason::NotSupported,
    };
    store
        .record(&DetectionRecord::new(&d, reported, Outcome::NotNeutralized, NOW))
        .unwrap();
    store.remove_device(tv.id).unwrap();
    let (_, record) = &store.recent_detections(1).unwrap()[0];
    assert_eq!(record.device, None);
    assert_eq!(record.kind, DetectionKind::PreRoll);
}

#[test]
fn adresses_des_appareils() {
    let store = Store::open_in_memory().unwrap();
    let tv = store.add_device("Salon", DeviceKind::Tizen, NOW).unwrap();
    let phone = store.add_device("Téléphone", DeviceKind::Iphone, NOW).unwrap();
    let ip: std::net::IpAddr = "192.168.1.20".parse().unwrap();
    store.set_device_address(tv.id, Some(ip)).unwrap();
    assert_eq!(store.device(tv.id).unwrap().unwrap().address, Some(ip));
    // Une adresse IPv4 écrite en IPv6 (::ffff:a.b.c.d) est la même adresse.
    let mapped: std::net::IpAddr = "::ffff:192.168.1.20".parse().unwrap();
    assert!(
        matches!(store.set_device_address(phone.id, Some(mapped)), Err(StoreError::AddressTaken(name)) if name == "Salon")
    );
    store.set_device_address(tv.id, None).unwrap();
    store.set_device_address(phone.id, Some(mapped)).unwrap();
    assert_eq!(store.device(phone.id).unwrap().unwrap().address, Some(ip));
}

#[test]
fn enregistrement_par_lots_tout_ou_rien() {
    let mut store = Store::open_in_memory().unwrap();
    let d = detection(DetectionKind::AdRequest, request("ads.example.com"));
    let blocked = Decision {
        action: Action::BlockRequest,
        reason: adzero_core::Reason::Blocked,
    };
    let reported = Decision {
        action: Action::Report,
        reason: adzero_core::Reason::NotSupported,
    };
    let good = DetectionRecord::new(&d, blocked, Outcome::Neutralized { measured: None }, NOW);
    let bad = DetectionRecord::new(&d, reported, Outcome::Neutralized { measured: None }, NOW);
    assert!(store.record_many(&[good.clone(), bad]).is_err());
    assert_eq!(store.statistics().unwrap().ads_detected, 0);
    assert_eq!(store.record_many(&[good.clone(), good]).unwrap().len(), 2);
    assert_eq!(store.statistics().unwrap().ads_neutralized, 2);
}

#[test]
fn migration_depuis_le_schema_1() {
    let dir = std::env::temp_dir().join(format!("adzero-test-v1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("v1.db");
    let _ = std::fs::remove_file(&path);
    {
        let conn = rusqlite_open(&path);
        conn.execute_batch(include_str!("../migrations/0001_initial.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO devices (id, name, kind, mode, created_at) VALUES (?1, 'Salon', 'apple-tv', 'local', 1)",
            ["00112233445566778899aabbccddeeff"],
        )
        .unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    let devices = store.devices().unwrap();
    assert_eq!(devices[0].name, "Salon");
    assert_eq!(devices[0].address, None);
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Ouvre `path` depuis plusieurs fils au même instant : toutes les ouvertures
/// réussissent et la base est au schéma courant.
fn ouvertures_simultanees(path: &std::path::Path) {
    let threads = 4;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let barrier = barrier.clone();
            let path = path.to_owned();
            std::thread::spawn(move || {
                barrier.wait();
                Store::open(&path).map(|store| store.schema_version().unwrap())
            })
        })
        .collect();
    for handle in handles {
        match handle.join().unwrap() {
            Ok(version) => assert_eq!(version, SCHEMA_VERSION),
            Err(e) => panic!("ouverture simultanée refusée : {e}"),
        }
    }
}

#[test]
fn ouvertures_simultanees_base_neuve_et_ancienne() {
    let dir = std::env::temp_dir().join(format!("adzero-test-race-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for round in 0..20 {
        // Base neuve.
        let path = dir.join(format!("neuve-{round}.db"));
        ouvertures_simultanees(&path);

        // Base au schéma 5 (avant `network_clients`), en WAL.
        let path = dir.join(format!("v5-{round}.db"));
        {
            let conn = rusqlite_open(&path);
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            for sql in [
                include_str!("../migrations/0001_initial.sql"),
                include_str!("../migrations/0002_device_address.sql"),
                include_str!("../migrations/0003_list_sources.sql"),
                include_str!("../migrations/0004_api_clients.sql"),
                include_str!("../migrations/0005_list_signatures.sql"),
            ] {
                conn.execute_batch(sql).unwrap();
            }
            conn.pragma_update(None, "user_version", 5).unwrap();
        }
        ouvertures_simultanees(&path);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sources_de_listes_et_versions() {
    use adzero_rules::ListCategory;
    let mut store = Store::open_in_memory().unwrap();
    store
        .add_list_source("pubs", "https://example.org/pubs.txt", ListCategory::Ads, NOW)
        .unwrap();
    assert!(matches!(
        store.add_list_source("pubs", "https://autre", ListCategory::Ads, NOW),
        Err(StoreError::ListExists(_))
    ));
    for bad in ["", "Pubs", "-x", "a b", &"x".repeat(33)] {
        assert!(matches!(
            store.add_list_source(bad, "https://x", ListCategory::Ads, NOW),
            Err(StoreError::InvalidListName(_))
        ));
    }
    let v1 = "a".repeat(64);
    let v2 = "b".repeat(64);
    store
        .record_list_update("pubs", &v1, Some("\"e1\""), 100, NOW)
        .unwrap();
    store
        .record_list_update("pubs", &v2, None, 120, NOW + 10)
        .unwrap();
    store
        .record_list_check("pubs", Some("délai dépassé"), NOW + 20)
        .unwrap();
    let source = store.list_source("pubs").unwrap().unwrap();
    assert_eq!((source.rules, source.sha256.as_deref()), (120, Some(v2.as_str())));
    assert_eq!(source.last_error.as_deref(), Some("délai dépassé"));
    assert_eq!(source.last_updated, Some(NOW + 10));

    store.record_list_rollback("pubs", &v1, 100, NOW + 30).unwrap();
    let versions = store.list_versions("pubs", 10).unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0], (NOW + 30, v1.clone(), false));
    assert_eq!(versions[1], (NOW + 10, v2.clone(), true));
    assert_eq!(store.list_source("pubs").unwrap().unwrap().etag, None);

    // Liste signée : la clé posée, la version en service est à revérifier.
    store.set_list_public_key("pubs", Some("RWSclé")).unwrap();
    let source = store.list_source("pubs").unwrap().unwrap();
    assert_eq!(source.public_key.as_deref(), Some("RWSclé"));
    assert_eq!((source.sha256, source.signed_at), (None, None));
    store
        .record_signed_list_update("pubs", &v2, None, 120, Some(5_000), NOW + 40)
        .unwrap();
    assert_eq!(store.list_source("pubs").unwrap().unwrap().signed_at, Some(5_000));
    store.set_list_public_key("pubs", None).unwrap();
    assert_eq!(store.list_source("pubs").unwrap().unwrap().public_key, None);
    assert!(store.set_list_public_key("absente", None).is_err());

    store.set_list_source_enabled("pubs", false).unwrap();
    assert!(!store.list_sources().unwrap()[0].enabled);
    store.remove_list_source("pubs").unwrap();
    assert!(store.list_sources().unwrap().is_empty());
    assert!(matches!(
        store.remove_list_source("pubs"),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn appareils_appaires() {
    let store = Store::open_in_memory().unwrap();
    let hash = "a".repeat(64);
    assert!(store.add_api_client("  ", &hash, NOW).is_err());
    assert!(store.add_api_client("iPhone", "court", NOW).is_err());
    let client = store.add_api_client(" iPhone ", &hash, NOW).unwrap();
    assert_eq!(client.name, "iPhone");
    assert!(
        store.add_api_client("Autre", &hash, NOW).is_err(),
        "empreinte unique"
    );

    assert_eq!(store.api_client_seen(&"b".repeat(64), NOW).unwrap(), None);
    assert_eq!(store.api_client_seen(&hash, NOW + 5).unwrap(), Some(client.id));
    assert_eq!(store.api_client_seen(&hash, NOW + 30).unwrap(), Some(client.id));
    assert_eq!(store.api_clients().unwrap()[0].last_seen, Some(NOW + 5));
    store.api_client_seen(&hash, NOW + 70).unwrap();
    assert_eq!(store.api_clients().unwrap()[0].last_seen, Some(NOW + 70));

    store.remove_api_client(client.id).unwrap();
    assert!(store.api_clients().unwrap().is_empty());
    assert!(matches!(
        store.remove_api_client(client.id),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn appareils_vus_sur_le_reseau() {
    let mut store = Store::open_in_memory().unwrap();
    let tv: std::net::IpAddr = "192.168.1.23".parse().unwrap();
    let phone: std::net::IpAddr = "::ffff:192.168.1.40".parse().unwrap();
    store
        .record_network_clients(&[(tv, 10), (phone, 2)], NOW)
        .unwrap();
    store.record_network_clients(&[(tv, 5)], NOW + 60).unwrap();
    let clients = store.network_clients().unwrap();
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0].address, tv, "le plus récent d'abord");
    assert_eq!(
        (clients[0].queries, clients[0].first_seen, clients[0].last_seen),
        (15, NOW, NOW + 60)
    );
    assert_eq!(
        clients[1].address,
        "192.168.1.40".parse::<std::net::IpAddr>().unwrap(),
        "forme canonique"
    );

    store
        .set_network_client_details(tv, Some("a4:5e:60:11:22:33"), Some("lgwebostv.lan"), NOW + 61)
        .unwrap();
    // Un nom cherché sans succès n'efface pas celui déjà connu.
    store
        .set_network_client_details(tv, None, None, NOW + 120)
        .unwrap();
    let c = &store.network_clients().unwrap()[0];
    assert_eq!(
        (c.mac.as_deref(), c.hostname.as_deref(), c.named_at),
        (Some("a4:5e:60:11:22:33"), Some("lgwebostv.lan"), Some(NOW + 120))
    );
    assert_eq!(c.device, None);

    // La même adresse matérielle revue : rien ne change.
    store
        .set_network_client_details(tv, Some("a4:5e:60:11:22:33"), None, NOW + 130)
        .unwrap();
    let c = &store.network_clients().unwrap()[0];
    assert_eq!(
        (c.hostname.as_deref(), c.queries, c.first_seen),
        (Some("lgwebostv.lan"), 15, NOW)
    );

    // Un autre appareil reprend l'adresse (bail DHCP réattribué) : le nom de
    // l'ancien ne lui est pas donné, ses compteurs repartent de zéro.
    store
        .set_network_client_details(tv, Some("02:11:22:33:44:55"), None, NOW + 140)
        .unwrap();
    let c = &store.network_clients().unwrap()[0];
    assert_eq!(
        (c.mac.as_deref(), c.hostname.as_deref(), c.named_at),
        (Some("02:11:22:33:44:55"), None, Some(NOW + 140))
    );
    assert_eq!((c.queries, c.first_seen), (0, c.last_seen));
    store
        .set_network_client_details(tv, Some("02:11:22:33:44:55"), Some("pixel.lan"), NOW + 150)
        .unwrap();
    store.record_network_clients(&[(tv, 3)], NOW + 160).unwrap();
    let c = &store.network_clients().unwrap()[0];
    assert_eq!(
        (c.hostname.as_deref(), c.queries, c.first_seen),
        (Some("pixel.lan"), 3, NOW + 60)
    );

    // Déclaré à cette adresse : l'appareil est relié.
    let device = store
        .add_device("Salon", adzero_core::DeviceKind::Webos, NOW)
        .unwrap();
    store.set_device_address(device.id, Some(tv)).unwrap();
    assert_eq!(store.network_clients().unwrap()[0].device, Some(device.id));

    assert_eq!(store.purge_network_clients_before(NOW + 30).unwrap(), 1);
    assert_eq!(store.network_clients().unwrap().len(), 1);

    // Borne : les plus anciens partent.
    let many: Vec<_> = (0..adzero_storage::MAX_NETWORK_CLIENTS as u32 + 10)
        .map(|i| (std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + i)), 1))
        .collect();
    store.record_network_clients(&many, NOW + 200).unwrap();
    assert_eq!(
        store.network_clients().unwrap().len(),
        adzero_storage::MAX_NETWORK_CLIENTS
    );
}
