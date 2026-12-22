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
    engine.update_lists(fake.clone()).unwrap();
    assert!(blocked(&engine, "c1.example.org"));
    assert_eq!(engine.rollback_list("pubs".into()).unwrap(), 200);
    assert!(blocked(&engine, "a7.example.org"));
    assert!(!blocked(&engine, "c1.example.org"));
    assert!(!engine.lists().unwrap()[0].rolled_back);
    // La source sert encore la version annulée : elle n'est pas réinstallée,
    // et la liste le dit (pas une erreur).
    let updates = engine.update_lists(fake).unwrap();
    assert!(matches!(updates[0].result, ListUpdateResult::Rejected { .. }));
    assert!(engine.lists().unwrap()[0].rolled_back);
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

    /// Un segment TCP de `flow`, en IPv4 ou en IPv6 selon ses adresses.
    fn tcp(flow: &UdpFlow, flags: u8, sequence: u32, acknowledgment: u32, data: &[u8]) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend_from_slice(&flow.source_port.to_be_bytes());
        segment.extend_from_slice(&flow.destination_port.to_be_bytes());
        segment.extend_from_slice(&sequence.to_be_bytes());
        segment.extend_from_slice(&acknowledgment.to_be_bytes());
        segment.extend_from_slice(&[0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]);
        segment.extend_from_slice(data);
        let length = segment.len() as u16;
        let mut packet = match (flow.source, flow.destination) {
            (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
                let total = (20 + length).to_be_bytes();
                let mut p = vec![0x45, 0, total[0], total[1], 0, 1, 0x40, 0, 64, 6, 0, 0];
                p.extend_from_slice(&s.octets());
                p.extend_from_slice(&d.octets());
                p
            }
            (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
                let l = length.to_be_bytes();
                let mut p = vec![0x60, 0, 0, 0, l[0], l[1], 6, 64];
                p.extend_from_slice(&s.octets());
                p.extend_from_slice(&d.octets());
                p
            }
            _ => unreachable!(),
        };
        packet.extend_from_slice(&segment);
        packet
    }

    /// Vérifie que `packet` est un RST correct en réponse à `flow`, et
    /// renvoie (drapeaux, numéro de séquence, accusé de réception).
    fn reset_of(packet: &[u8], flow: &UdpFlow) -> (u8, u32, u32) {
        use adzero_dns::tunnel::checksum;
        let (header, source, destination, pseudo_tail): (usize, &[u8], &[u8], Vec<u8>) = match packet[0] >> 4
        {
            4 => {
                assert_eq!(checksum(&[&packet[..20]]), 0, "somme de l'en-tête IPv4");
                assert_eq!(packet[9], 6);
                assert_eq!(u16::from_be_bytes([packet[2], packet[3]]) as usize, packet.len());
                (20, &packet[12..16], &packet[16..20], vec![0, 6])
            }
            6 => {
                assert_eq!(packet[6], 6);
                assert_eq!(
                    u16::from_be_bytes([packet[4], packet[5]]) as usize,
                    packet.len() - 40
                );
                (40, &packet[8..24], &packet[24..40], vec![0, 0, 0, 6])
            }
            v => panic!("version IP {v}"),
        };
        let ip = |a: &[u8]| -> std::net::IpAddr {
            match a.len() {
                4 => <[u8; 4]>::try_from(a).unwrap().into(),
                _ => <[u8; 16]>::try_from(a).unwrap().into(),
            }
        };
        assert_eq!(ip(source), flow.destination, "le refus vient de l'adresse DNS");
        assert_eq!(ip(destination), flow.source);
        let segment = &packet[header..];
        assert_eq!(segment.len(), 20);
        let length = (segment.len() as u16).to_be_bytes();
        let sum = if header == 20 {
            checksum(&[source, destination, &pseudo_tail, &length, segment])
        } else {
            checksum(&[source, destination, &[0, 0], &length, &pseudo_tail, segment])
        };
        assert_eq!(sum, 0, "somme de contrôle TCP");
        assert_eq!(
            u16::from_be_bytes([segment[0], segment[1]]),
            flow.destination_port
        );
        assert_eq!(u16::from_be_bytes([segment[2], segment[3]]), flow.source_port);
        let word = |at: usize| u32::from_be_bytes(segment[at..at + 4].try_into().unwrap());
        (segment[13], word(4), word(8))
    }

    #[test]
    fn refuse_aussitot_le_dns_sur_tcp() {
        // Après une réponse tronquée (TC), le client redemande en TCP : sans
        // réponse, il attendrait son délai ; un RST le fait passer à la suite.
        let dir = scratch("tunnel-tcp");
        let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
        let v6 = UdpFlow {
            source: "fdad:2e00::2".parse().unwrap(),
            destination: "fdad:2e00::1".parse().unwrap(),
            ..flow()
        };
        for flow in [flow(), v6] {
            let PacketVerdict::Respond { packet } = engine.handle_packet(tcp(&flow, 0x02, 1000, 0, &[]))
            else {
                panic!("un SYN vers le port DNS doit être refusé ({:?})", flow.source);
            };
            assert_eq!(reset_of(&packet, &flow), (0x14, 0, 1001), "RST+ACK du SYN");

            // Un segment avec accusé : RST au numéro accusé.
            let PacketVerdict::Respond { packet } =
                engine.handle_packet(tcp(&flow, 0x18, 5000, 77_777, b"\x00\x1d"))
            else {
                panic!("un segment vers le port DNS doit être refusé");
            };
            assert_eq!(reset_of(&packet, &flow), (0x04, 77_777, 0));

            // Jamais de réponse à un RST, ni à un autre port.
            assert!(matches!(
                engine.handle_packet(tcp(&flow, 0x04, 1, 0, &[])),
                PacketVerdict::Ignore
            ));
            let https = UdpFlow {
                destination_port: 443,
                ..flow
            };
            assert!(matches!(
                engine.handle_packet(tcp(&https, 0x02, 1, 0, &[])),
                PacketVerdict::Ignore
            ));
        }
        // Tronqué ou fragmenté : rien.
        let syn = tcp(&flow(), 0x02, 1, 0, &[]);
        assert!(matches!(
            engine.handle_packet(syn[..30].to_vec()),
            PacketVerdict::Ignore
        ));
        let mut fragment = syn.clone();
        fragment[6] = 0x20;
        assert!(matches!(engine.handle_packet(fragment), PacketVerdict::Ignore));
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

#[test]
fn sans_regle_la_protection_n_est_pas_active() {
    // Première installation : les listes sont ajoutées, pas encore
    // téléchargées. L'écran ne doit pas dire « protection active ».
    let dir = scratch("sans-regle");
    let engine = engine(&dir, "");
    let status = engine.status().unwrap();
    assert_eq!(status.paused_until, None);
    assert!(!status.protection_active, "aucune règle : rien n'est bloqué");

    engine
        .add_list(
            "pubs".into(),
            "https://listes.example/pubs.txt".into(),
            ListKind::Ads,
        )
        .unwrap();
    assert!(!engine.status().unwrap().protection_active);
    let fake = Arc::new(Fake {
        body: Mutex::new(hosts("a", 100)),
        urls: Mutex::default(),
        fail: false,
    });
    engine.update_lists(fake).unwrap();
    assert!(engine.status().unwrap().protection_active);
}

/// Un téléchargeur lent : il prévient quand il commence, puis attend.
struct Slow {
    started: Mutex<std::sync::mpsc::Sender<()>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    body: Vec<u8>,
}

impl ListFetcher for Slow {
    fn fetch(&self, _url: String, _etag: Option<String>) -> Result<FetchResult, FetchError> {
        let _ = self.started.lock().unwrap().send(());
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(60));
        Ok(FetchResult::Body {
            bytes: self.body.clone(),
            etag: None,
        })
    }
}

#[test]
fn un_telechargement_lent_ne_bloque_pas_l_ecran() {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    let dir = scratch("lent");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    engine
        .add_list(
            "lente".into(),
            "https://listes.example/lente.txt".into(),
            ListKind::Ads,
        )
        .unwrap();
    let (started, on_start) = channel();
    let (release, on_release) = channel();
    let slow = Arc::new(Slow {
        started: Mutex::new(started),
        release: Mutex::new(on_release),
        body: hosts("l", 100),
    });
    let updater = {
        let engine = engine.clone();
        let slow = slow.clone();
        std::thread::spawn(move || engine.update_lists(slow))
    };
    on_start.recv_timeout(Duration::from_secs(10)).unwrap();

    // Pendant le téléchargement, les actions de l'écran et la maintenance
    // répondent.
    let (done, on_done) = channel();
    {
        let engine = engine.clone();
        std::thread::spawn(move || {
            engine.allow_domain("cdn.example.com".into()).unwrap();
            engine.pause(5).unwrap();
            engine.resume().unwrap();
            engine.status().unwrap();
            engine.lists().unwrap();
            engine.recent_detections(10).unwrap();
            engine.maintain().unwrap();
            done.send(()).unwrap();
        });
    }
    if on_done.recv_timeout(Duration::from_secs(10)).is_err() {
        release.send(()).unwrap();
        panic!("les appels de l'écran attendent la fin du téléchargement");
    }

    // Une seconde mise à jour n'attend pas la première : elle est refusée.
    let other = Arc::new(Fake {
        body: Mutex::new(hosts("x", 100)),
        urls: Mutex::default(),
        fail: false,
    });
    let second = engine.update_lists(other.clone());
    release.send(()).unwrap();
    assert!(matches!(second, Err(EngineError::Invalid { .. })), "{second:?}");
    assert!(other.urls.lock().unwrap().is_empty());

    let updates = updater.join().unwrap().unwrap();
    assert_eq!(
        updates[0].result,
        ListUpdateResult::Installed {
            rules: 100,
            previous_rules: 0
        }
    );
    assert!(blocked(&engine, "l1.example.org"));
    assert!(engine.update_lists(other).is_ok(), "de nouveau possible");
}

#[test]
fn une_liste_retiree_pendant_son_telechargement_ne_revient_pas() {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    let dir = scratch("retiree-pendant");
    let engine = engine(&dir, "0.0.0.0 ads.example.com\n");
    engine
        .add_list(
            "lente".into(),
            "https://listes.example/lente.txt".into(),
            ListKind::Ads,
        )
        .unwrap();
    let (started, on_start) = channel();
    let (release, on_release) = channel();
    let slow = Arc::new(Slow {
        started: Mutex::new(started),
        release: Mutex::new(on_release),
        body: hosts("l", 100),
    });
    let updater = {
        let engine = engine.clone();
        std::thread::spawn(move || engine.update_lists(slow))
    };
    on_start.recv_timeout(Duration::from_secs(10)).unwrap();
    engine.remove_list("lente".into()).unwrap();
    release.send(()).unwrap();
    let updates = updater.join().unwrap().unwrap();
    assert!(updates.is_empty(), "{updates:?}");
    assert!(engine.lists().unwrap().is_empty());
    assert!(!blocked(&engine, "l1.example.org"));
    assert_eq!(engine.status().unwrap().lists.len(), 1);
}

#[test]
fn la_maintenance_voit_les_listes_changees_par_un_autre_moteur() {
    // L'application iOS et son extension : deux moteurs, une seule base.
    let dir = scratch("deux-moteurs");
    let app = engine(&dir, "0.0.0.0 ads.example.com\n");
    let extension = engine(&dir, "0.0.0.0 ads.example.com\n");

    app.add_list(
        "pubs".into(),
        "https://listes.example/pubs.txt".into(),
        ListKind::Ads,
    )
    .unwrap();
    let fake = Arc::new(Fake {
        body: Mutex::new(hosts("a", 200)),
        urls: Mutex::default(),
        fail: false,
    });
    app.update_lists(fake).unwrap();
    assert!(blocked(&app, "a7.example.org"));
    assert!(extension.maintain().unwrap(), "nouvelle liste : filtre changé");
    assert!(
        blocked(&extension, "a7.example.org"),
        "liste ajoutée par l'application"
    );

    // Désactivée dans l'application pour un faux positif : l'extension cesse
    // de bloquer à sa maintenance suivante.
    app.set_list_enabled("pubs".into(), false).unwrap();
    extension.maintain().unwrap();
    assert!(!blocked(&extension, "a7.example.org"), "liste désactivée");
    assert!(blocked(&extension, "ads.example.com"));

    app.set_list_enabled("pubs".into(), true).unwrap();
    extension.maintain().unwrap();
    assert!(blocked(&extension, "a7.example.org"), "liste réactivée");

    app.remove_list("pubs".into()).unwrap();
    extension.maintain().unwrap();
    assert!(!blocked(&extension, "a7.example.org"), "liste retirée");
    assert_eq!(extension.status().unwrap().lists.len(), 1);
    assert!(!extension.maintain().unwrap(), "rien de nouveau");
}

#[test]
fn une_liste_illisible_ne_fait_pas_echouer_la_maintenance() {
    // L'application ajoute une source ; le fichier que voit l'extension est
    // illisible (ici, octets non UTF-8 ; ailleurs, droits ou fichier retiré
    // entre-temps). La maintenance garde les règles précédentes sans erreur,
    // et la pause, qui finit par une maintenance, réussit.
    let dir = scratch("liste-illisible");
    let app = engine(&dir, "0.0.0.0 ads.example.com\n");
    let extension = engine(&dir, "0.0.0.0 ads.example.com\n");
    app.add_list(
        "pubs".into(),
        "https://listes.example/pubs.txt".into(),
        ListKind::Ads,
    )
    .unwrap();
    let path = app.status().unwrap().lists[1].path.clone();
    std::fs::write(&path, b"0.0.0.0 a1.example.org\n\xff\xfe\n").unwrap();

    assert!(!extension.maintain().unwrap(), "rien de changé, sans erreur");
    assert!(!extension.maintain().unwrap(), "retentée plus tard, sans erreur");
    assert!(blocked(&extension, "ads.example.com"), "règles précédentes");
    assert_eq!(extension.status().unwrap().lists.len(), 1);

    extension.pause(30).unwrap();
    assert!(extension.status().unwrap().paused_until.is_some());
    assert!(!blocked(&extension, "ads.example.com"), "pause appliquée");
    extension.resume().unwrap();
    assert!(blocked(&extension, "ads.example.com"));

    // Le fichier redevient lisible : il est chargé à la maintenance suivante.
    std::fs::write(&path, hosts("a", 5)).unwrap();
    assert!(extension.maintain().unwrap(), "liste chargée");
    assert!(blocked(&extension, "a1.example.org"));
    assert_eq!(extension.status().unwrap().lists.len(), 2);
}
