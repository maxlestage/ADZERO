//! Refus immédiat d'une connexion TCP vers le port DNS du tunnel.
//!
//! Le moteur ne relaie pas le DNS sur TCP. Or un client système qui reçoit
//! une réponse tronquée (bit TC) la redemande en TCP à l'adresse DNS du
//! tunnel. Sans réponse, il attendrait son délai avant d'échouer ; un RST lui
//! dit tout de suite que personne n'écoute, et il passe à la suite.

use adzero_dns::tunnel::checksum;

/// Protocole TCP (IPv4 et IPv6).
const TCP: u8 = 6;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
/// Durée de vie (IPv4) et nombre de sauts (IPv6) du refus.
const TTL: u8 = 64;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Un segment TCP lu dans un paquet IP, avec ses adresses (4 ou 16 octets).
struct Segment<'a> {
    source: &'a [u8],
    destination: &'a [u8],
    tcp: &'a [u8],
}

fn ipv4(packet: &[u8]) -> Option<Segment<'_>> {
    let header = usize::from(packet.first()? & 0x0F) * 4;
    if header < IPV4_HEADER || packet.len() < header {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    // Un fragment n'est jamais traité.
    let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3FFF;
    if packet[9] != TCP || fragment != 0 || total < header || total > packet.len() {
        return None;
    }
    Some(Segment {
        source: &packet[12..16],
        destination: &packet[16..20],
        tcp: &packet[header..total],
    })
}

fn ipv6(packet: &[u8]) -> Option<Segment<'_>> {
    if packet.len() < IPV6_HEADER {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    // En-têtes d'extension : pas lus, donc pas de réponse.
    if packet[6] != TCP || IPV6_HEADER + length > packet.len() {
        return None;
    }
    Some(Segment {
        source: &packet[8..24],
        destination: &packet[24..40],
        tcp: &packet[IPV6_HEADER..IPV6_HEADER + length],
    })
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Le paquet RST qui refuse le segment TCP `packet` adressé au port `port`
/// (RFC 9293, port fermé). `None` pour tout autre paquet : pas du TCP, un
/// autre port, un fragment, un segment illisible, ou déjà un RST (auquel on
/// ne répond jamais).
pub(crate) fn reset(packet: &[u8], port: u16) -> Option<Vec<u8>> {
    let segment = match packet.first()? >> 4 {
        4 => ipv4(packet)?,
        6 => ipv6(packet)?,
        _ => return None,
    };
    let tcp = segment.tcp;
    if tcp.len() < TCP_HEADER {
        return None;
    }
    let offset = usize::from(tcp[12] >> 4) * 4;
    let flags = tcp[13];
    if offset < TCP_HEADER || offset > tcp.len() || flags & RST != 0 {
        return None;
    }
    if u16::from_be_bytes([tcp[2], tcp[3]]) != port {
        return None;
    }
    let (sequence, acknowledgment, reply_flags) = if flags & ACK != 0 {
        (u32_at(tcp, 8), 0, RST)
    } else {
        let length = (tcp.len() - offset) as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        (0, u32_at(tcp, 4).wrapping_add(length), RST | ACK)
    };
    let mut reply = Vec::with_capacity(TCP_HEADER);
    reply.extend_from_slice(&tcp[2..4]);
    reply.extend_from_slice(&tcp[0..2]);
    reply.extend_from_slice(&sequence.to_be_bytes());
    reply.extend_from_slice(&acknowledgment.to_be_bytes());
    reply.extend_from_slice(&[(TCP_HEADER as u8 / 4) << 4, reply_flags, 0, 0, 0, 0, 0, 0]);
    // Retour : la destination du segment devient l'origine du refus.
    let (source, destination) = (segment.destination, segment.source);
    let length = (TCP_HEADER as u16).to_be_bytes();
    let sum = if source.len() == 4 {
        checksum(&[source, destination, &[0, TCP], &length, &reply])
    } else {
        checksum(&[source, destination, &[0, 0], &length, &[0, 0, 0, TCP], &reply])
    };
    reply[16..18].copy_from_slice(&sum.to_be_bytes());

    let mut packet = if source.len() == 4 {
        let total = ((IPV4_HEADER + TCP_HEADER) as u16).to_be_bytes();
        let mut header = vec![0x45, 0, total[0], total[1], 0, 0, 0x40, 0, TTL, TCP, 0, 0];
        header.extend_from_slice(source);
        header.extend_from_slice(destination);
        let sum = checksum(&[&header]);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header
    } else {
        let mut header = vec![0x60, 0, 0, 0, length[0], length[1], TCP, TTL];
        header.extend_from_slice(source);
        header.extend_from_slice(destination);
        header
    };
    packet.extend_from_slice(&reply);
    Some(packet)
}
