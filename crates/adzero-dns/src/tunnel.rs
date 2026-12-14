//! Les paquets IP d'un tunnel (`VpnService` sur Android, Packet Tunnel sur
//! Apple) : lecture d'un datagramme UDP IPv4 ou IPv6, et construction de la
//! réponse, sommes de contrôle comprises.
//!
//! Le tunnel ne reçoit que le trafic vers l'adresse DNS virtuelle d'ADZERO.
//! Ce qui n'est pas un datagramme UDP lisible (fragment, en-têtes
//! d'extension IPv6, TCP) est ignoré : l'application réessaie, puis le système
//! passe au résolveur suivant.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Protocole UDP (IPv4 et IPv6).
const UDP: u8 = 17;
/// Durée de vie (IPv4) et nombre de sauts (IPv6) des réponses.
const TTL: u8 = 64;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;

/// Les deux extrémités d'un échange UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpFlow {
    /// Adresse d'origine.
    pub source: IpAddr,
    /// Adresse de destination.
    pub destination: IpAddr,
    /// Port d'origine.
    pub source_port: u16,
    /// Port de destination.
    pub destination_port: u16,
}

impl UdpFlow {
    /// Le sens retour.
    pub fn reversed(&self) -> UdpFlow {
        UdpFlow {
            source: self.destination,
            destination: self.source,
            source_port: self.destination_port,
            destination_port: self.source_port,
        }
    }
}

/// Un datagramme UDP lu dans un paquet IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    /// Extrémités.
    pub flow: UdpFlow,
    /// Contenu.
    pub payload: &'a [u8],
}

/// Lit un datagramme UDP dans un paquet IPv4 ou IPv6 complet. `None` pour
/// tout autre paquet (TCP, ICMP, fragment, en-têtes d'extension, longueurs
/// incohérentes).
pub fn parse_udp(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    match packet.first()? >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn parse_ipv4(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    let header = usize::from(packet[0] & 0x0F) * 4;
    let total = usize::from(be16(packet, 2)?);
    if header < IPV4_HEADER || total < header || total > packet.len() || packet[9] != UDP {
        return None;
    }
    // Fragment : « fragments suivent » ou décalage non nul.
    if be16(packet, 6)? & 0x3FFF != 0 {
        return None;
    }
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
    parse_udp_header(&packet[header..total], source.into(), destination.into())
}

fn parse_ipv6(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    if packet.len() < IPV6_HEADER || packet[6] != UDP {
        return None;
    }
    let end = IPV6_HEADER + usize::from(be16(packet, 4)?);
    if end > packet.len() {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    parse_udp_header(&packet[IPV6_HEADER..end], source.into(), destination.into())
}

fn parse_udp_header(segment: &[u8], source: IpAddr, destination: IpAddr) -> Option<UdpDatagram<'_>> {
    let length = usize::from(be16(segment, 4)?);
    if length < UDP_HEADER || length > segment.len() {
        return None;
    }
    Some(UdpDatagram {
        flow: UdpFlow {
            source,
            destination,
            source_port: be16(segment, 0)?,
            destination_port: be16(segment, 2)?,
        },
        payload: &segment[UDP_HEADER..length],
    })
}

/// Construit le paquet IP qui porte `payload` de `flow.source` vers
/// `flow.destination`. `None` si les deux adresses ne sont pas de la même
/// famille, ou si le contenu dépasse la taille d'un datagramme.
pub fn build_udp(flow: &UdpFlow, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_length = u16::try_from(UDP_HEADER + payload.len()).ok()?;
    let mut udp = Vec::with_capacity(usize::from(udp_length));
    udp.extend_from_slice(&flow.source_port.to_be_bytes());
    udp.extend_from_slice(&flow.destination_port.to_be_bytes());
    udp.extend_from_slice(&udp_length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    match (flow.source, flow.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = u16::try_from(IPV4_HEADER + udp.len()).ok()?;
            let mut pseudo = Vec::with_capacity(12);
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&[0, UDP]);
            pseudo.extend_from_slice(&udp_length.to_be_bytes());
            set_udp_checksum(&mut udp, &pseudo);

            let mut packet = Vec::with_capacity(usize::from(total));
            packet.extend_from_slice(&[0x45, 0]);
            packet.extend_from_slice(&total.to_be_bytes());
            // Identification 0, « ne pas fragmenter ».
            packet.extend_from_slice(&[0, 0, 0x40, 0, TTL, UDP, 0, 0]);
            packet.extend_from_slice(&source.octets());
            packet.extend_from_slice(&destination.octets());
            let checksum = checksum(&[&packet]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet.extend_from_slice(&udp);
            Some(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&u32::from(udp_length).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, UDP]);
            set_udp_checksum(&mut udp, &pseudo);

            let mut packet = Vec::with_capacity(IPV6_HEADER + udp.len());
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&udp_length.to_be_bytes());
            packet.extend_from_slice(&[UDP, TTL]);
            packet.extend_from_slice(&source.octets());
            packet.extend_from_slice(&destination.octets());
            packet.extend_from_slice(&udp);
            Some(packet)
        }
        _ => None,
    }
}

fn set_udp_checksum(udp: &mut [u8], pseudo: &[u8]) {
    let mut sum = checksum(&[pseudo, udp]);
    // Zéro signifie « pas de somme » en IPv4 et est interdit en IPv6.
    if sum == 0 {
        sum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
}

/// Somme de contrôle Internet (RFC 1071) de la concaténation de `parts`.
pub fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in *part {
            match odd.take() {
                Some(high) => sum += u32::from(u16::from_be_bytes([high, byte])),
                None => odd = Some(byte),
            }
        }
    }
    if let Some(high) = odd {
        sum += u32::from(high) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn flow4() -> UdpFlow {
        UdpFlow {
            source: Ipv4Addr::new(10, 111, 222, 2).into(),
            destination: Ipv4Addr::new(10, 111, 222, 1).into(),
            source_port: 40_000,
            destination_port: 53,
        }
    }

    fn flow6() -> UdpFlow {
        UdpFlow {
            source: "fdad:2e00::2".parse().unwrap(),
            destination: "fdad:2e00::1".parse().unwrap(),
            source_port: 40_001,
            destination_port: 53,
        }
    }

    /// Vérifie la somme UDP comme le ferait le noyau : sur le pseudo-en-tête
    /// et le segment, le complément doit valoir zéro.
    fn udp_checksum_ok(packet: &[u8]) -> bool {
        let (pseudo, segment) = if packet[0] >> 4 == 4 {
            let segment = &packet[20..];
            let mut pseudo = packet[12..20].to_vec();
            pseudo.extend_from_slice(&[0, UDP]);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
            (pseudo, segment)
        } else {
            let segment = &packet[40..];
            let mut pseudo = packet[8..40].to_vec();
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, UDP]);
            (pseudo, segment)
        };
        checksum(&[&pseudo, segment]) == 0
    }

    #[test]
    fn aller_retour_ipv4_et_ipv6() {
        for flow in [flow4(), flow6()] {
            for payload in [&b"requete"[..], &b"impair"[..], &[][..]] {
                let packet = build_udp(&flow, payload).unwrap();
                let datagram = parse_udp(&packet).unwrap();
                assert_eq!(datagram.flow, flow);
                assert_eq!(datagram.payload, payload);
                assert!(udp_checksum_ok(&packet), "{packet:02x?}");
            }
        }
    }

    #[test]
    fn en_tete_ipv4_valide() {
        let packet = build_udp(&flow4(), b"x").unwrap();
        assert_eq!(checksum(&[&packet[..20]]), 0);
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[2], packet[3]])),
            packet.len()
        );
        assert_eq!(packet[8], TTL);
    }

    #[test]
    fn somme_de_controle_rfc1071() {
        // Exemple de la RFC 1071, § 3 : somme 0xddf2, complément 0x220d.
        assert_eq!(
            checksum(&[&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]]),
            0x220d
        );
        // Découpage arbitraire : même résultat.
        assert_eq!(
            checksum(&[&[0x00, 0x01, 0xf2], &[0x03, 0xf4, 0xf5, 0xf6, 0xf7]]),
            0x220d
        );
    }

    #[test]
    fn retour() {
        let reply = build_udp(&flow4().reversed(), b"reponse").unwrap();
        let datagram = parse_udp(&reply).unwrap();
        assert_eq!(datagram.flow.destination_port, 40_000);
        assert_eq!(datagram.flow.source, IpAddr::from(Ipv4Addr::new(10, 111, 222, 1)));
    }

    #[test]
    fn paquets_ignores() {
        let mut tcp = build_udp(&flow4(), b"x").unwrap();
        tcp[9] = 6;
        assert!(parse_udp(&tcp).is_none());
        let mut fragment = build_udp(&flow4(), b"x").unwrap();
        fragment[6] = 0x20; // « fragments suivent »
        assert!(parse_udp(&fragment).is_none());
        let mut short = build_udp(&flow4(), b"xyz").unwrap();
        short.truncate(short.len() - 1);
        assert!(parse_udp(&short).is_none());
        let mut extension = build_udp(&flow6(), b"x").unwrap();
        extension[6] = 0; // en-tête hop-by-hop
        assert!(parse_udp(&extension).is_none());
        assert!(parse_udp(&[]).is_none());
        assert!(parse_udp(&[0x45]).is_none());
        assert!(parse_udp(&[0x20; 40]).is_none());
        let mixed = UdpFlow {
            destination: flow6().destination,
            ..flow4()
        };
        assert!(build_udp(&mixed, b"x").is_none());
    }

    #[test]
    fn rembourrage_apres_le_datagramme_ignore() {
        // Certains liens ajoutent des octets après le paquet IPv4.
        let mut packet = build_udp(&flow4(), b"abc").unwrap();
        packet.extend_from_slice(&[0; 6]);
        assert_eq!(parse_udp(&packet).unwrap().payload, b"abc");
    }
}
