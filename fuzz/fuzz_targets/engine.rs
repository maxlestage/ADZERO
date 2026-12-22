//! Le moteur des applications mobiles, de bout en bout : paquet du tunnel,
//! décision, puis réponse du résolveur. Aucune entrée ne doit le faire
//! paniquer ; une réponse étrangère n'est jamais réinjectée. Ce que le moteur
//! répond de lui-même est un datagramme UDP lisible, ou le refus (RST) bien
//! formé d'un segment TCP adressé au port DNS.
#![no_main]

use std::sync::{Arc, OnceLock};

use adzero_dns::tunnel::{checksum, parse_udp};
use adzero_ffi::{BundledList, Engine, EngineConfig, ListKind, PacketVerdict};
use libfuzzer_sys::fuzz_target;

const DNS_PORT: u16 = 53;
const TCP: u8 = 6;
const RST: u8 = 0x04;
const SYN: u8 = 0x02;
const FIN: u8 = 0x01;
const ACK: u8 = 0x10;

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Un paquet IP lu : adresses, protocole et contenu délimité par la longueur
/// annoncée. `None` si le paquet est illisible.
struct Ip<'a> {
    source: &'a [u8],
    destination: &'a [u8],
    protocol: u8,
    payload: &'a [u8],
}

fn read_ip(packet: &[u8]) -> Option<Ip<'_>> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0F) * 4;
            if header < 20 || packet.len() < header {
                return None;
            }
            let total = usize::from(be16(packet, 2));
            Some(Ip {
                source: &packet[12..16],
                destination: &packet[16..20],
                protocol: packet[9],
                payload: packet.get(header..total)?,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            Some(Ip {
                source: &packet[8..24],
                destination: &packet[24..40],
                protocol: packet[6],
                payload: packet.get(40..40 + usize::from(be16(packet, 4)))?,
            })
        }
        _ => None,
    }
}

/// `reply` est le RST qui refuse le segment TCP `packet`, adressé au port
/// DNS (RFC 9293, port fermé) : même version IP, adresses et ports inversés,
/// longueurs et sommes de contrôle justes, numéros de séquence attendus.
fn assert_reset(packet: &[u8], reply: &[u8]) {
    let input = read_ip(packet).expect("RST : le paquet refusé est un paquet IP lisible");
    let output = read_ip(reply).expect("RST : en-tête IP lisible");
    assert_eq!(packet[0] >> 4, reply[0] >> 4, "RST : même version IP");
    assert_eq!(input.protocol, TCP, "RST : réponse à un segment TCP");
    assert_eq!(output.protocol, TCP, "RST : protocole TCP");
    assert_eq!(output.source, input.destination, "RST : adresses inversées");
    assert_eq!(output.destination, input.source, "RST : adresses inversées");
    let tcp = output.payload;
    assert_eq!(tcp.len(), 20, "RST : en-tête TCP seul");
    if reply[0] >> 4 == 4 {
        assert_eq!(reply[0], 0x45, "RST : en-tête IPv4 sans option");
        assert_eq!(usize::from(be16(reply, 2)), reply.len(), "RST : longueur IPv4");
        assert_eq!(be16(reply, 6) & 0x3FFF, 0, "RST : pas un fragment");
        assert_eq!(checksum(&[&reply[..20]]), 0, "RST : somme de l'en-tête IPv4");
    } else {
        assert_eq!(reply.len(), 40 + 20, "RST : longueur IPv6");
    }
    let length = (tcp.len() as u16).to_be_bytes();
    let sum = if reply[0] >> 4 == 4 {
        checksum(&[output.source, output.destination, &[0, TCP], &length, tcp])
    } else {
        checksum(&[
            output.source,
            output.destination,
            &[0, 0],
            &length,
            &[0, 0, 0, TCP],
            tcp,
        ])
    };
    assert_eq!(sum, 0, "RST : somme de contrôle TCP");

    let segment = input.payload;
    assert!(segment.len() >= 20, "RST : segment refusé lisible");
    let offset = usize::from(segment[12] >> 4) * 4;
    let flags = segment[13];
    assert!(
        (20..=segment.len()).contains(&offset),
        "RST : segment refusé lisible"
    );
    assert_eq!(flags & RST, 0, "jamais de RST en réponse à un RST");
    assert_eq!(be16(segment, 2), DNS_PORT, "RST : seulement vers le port DNS");
    assert_eq!(be16(tcp, 0), be16(segment, 2), "RST : ports inversés");
    assert_eq!(be16(tcp, 2), be16(segment, 0), "RST : ports inversés");
    assert_eq!(tcp[12] >> 4, 5, "RST : longueur de l'en-tête TCP");
    assert_ne!(tcp[13] & RST, 0, "RST : drapeau RST");
    if flags & ACK != 0 {
        assert_eq!(tcp[13], RST, "RST : drapeaux");
        assert_eq!(
            be32(tcp, 4),
            be32(segment, 8),
            "RST : séquence = acquittement reçu"
        );
    } else {
        let consumed =
            (segment.len() - offset) as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        assert_eq!(tcp[13], RST | ACK, "RST : drapeaux");
        assert_eq!(be32(tcp, 4), 0, "RST : séquence nulle");
        assert_eq!(
            be32(tcp, 8),
            be32(segment, 4).wrapping_add(consumed),
            "RST : acquittement du segment reçu"
        );
    }
}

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
                assert!(parse_udp(&reply).is_some(), "réponse injectée lisible");
                assert!(
                    reply.len() <= adzero_ffi::tunnel_mtu() as usize,
                    "réponse dans le MTU"
                );
            }
        }
        PacketVerdict::Respond { packet: reply } => {
            // Un datagramme UDP lisible, ou le refus d'un segment TCP.
            if parse_udp(&reply).is_none() {
                assert_reset(packet, &reply);
            }
        }
        PacketVerdict::Ignore => {}
    }
});
