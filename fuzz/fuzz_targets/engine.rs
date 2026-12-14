//! Le moteur des applications mobiles, de bout en bout : paquet du tunnel,
//! décision, puis réponse du résolveur. Aucune entrée ne doit le faire
//! paniquer ; une réponse étrangère n'est jamais réinjectée.
#![no_main]

use std::sync::{Arc, OnceLock};

use adzero_ffi::{BundledList, Engine, EngineConfig, ListKind, PacketVerdict};
use libfuzzer_sys::fuzz_target;

fn engine() -> &'static Arc<Engine> {
    static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("adzero-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dossier");
        let list = dir.join("pubs.txt");
        std::fs::write(&list, "pubs.exemple.com\n||traqueur.exemple.net^\n").expect("liste");
        Engine::new(EngineConfig {
            database: dir.join("adzero.db").to_string_lossy().into_owned(),
            bundled_lists: vec![BundledList {
                path: list.to_string_lossy().into_owned(),
                kind: ListKind::Ads,
            }],
        })
        .expect("moteur")
    })
}

fuzz_target!(|data: &[u8]| {
    let split = data.first().map_or(0, |b| usize::from(*b) * 4).min(data.len());
    let (packet, response) = data.split_at(split);
    match engine().handle_packet(packet.to_vec()) {
        PacketVerdict::Forward { query } => {
            let _ = query.servfail();
            if let Some(reply) = query.reply(response.to_vec()) {
                assert!(
                    adzero_dns::tunnel::parse_udp(&reply).is_some(),
                    "réponse injectée lisible"
                );
                assert!(
                    reply.len() <= adzero_ffi::tunnel_mtu() as usize,
                    "réponse dans le MTU"
                );
            }
        }
        PacketVerdict::Respond { packet } => {
            assert!(
                adzero_dns::tunnel::parse_udp(&packet).is_some(),
                "réponse lisible"
            );
        }
        PacketVerdict::Ignore => {}
    }
});
