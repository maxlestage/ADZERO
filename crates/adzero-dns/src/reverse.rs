//! Noms des appareils du réseau : requête PTR (DNS inverse) vers le
//! résolveur du réseau (le routeur connaît les noms qu'il a distribués) et
//! lecture de sa réponse. Une réponse illisible ou douteuse ne donne aucun
//! nom ; jamais d'erreur bloquante.

use std::net::IpAddr;

use crate::{CLASS_IN, FLAG_QR, HEADER_LEN, build_query, u16_at};

/// Type PTR.
pub const PTR: u16 = 12;

/// Longueur maximale d'un nom.
const MAX_NAME: usize = 253;
/// Pointeurs de compression suivis au plus pour un nom.
const MAX_JUMPS: usize = 16;

/// Le nom inverse d'une adresse : `23.1.168.192.in-addr.arpa`, ou les
/// quartets de l'adresse IPv6 sous `ip6.arpa`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0xF, byte >> 4));
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// La requête PTR pour `ip`.
pub fn ptr_query(id: u16, ip: IpAddr) -> Vec<u8> {
    build_query(id, &reverse_name(ip), PTR)
}

/// Le nom donné par `response`, réponse à la requête `query` construite par
/// [`ptr_query`] : premier enregistrement PTR de la section réponse, en
/// minuscules, sans point final. `None` si la réponse ne répond pas à cette
/// requête, signale une erreur, ou si le nom n'est pas un nom d'hôte.
pub fn ptr_answer(response: &[u8], query: &[u8]) -> Option<String> {
    if response.len() < HEADER_LEN || query.len() < HEADER_LEN {
        return None;
    }
    let flags = u16_at(response, 2);
    if u16_at(response, 0) != u16_at(query, 0) || flags & FLAG_QR == 0 || flags & 0x000F != 0 {
        return None;
    }
    if u16_at(response, 4) != 1 {
        return None;
    }
    // La question est recopiée telle quelle dans la réponse.
    let question = &query[HEADER_LEN..];
    let end = HEADER_LEN + question.len();
    if !response.get(HEADER_LEN..end)?.eq_ignore_ascii_case(question) {
        return None;
    }
    let mut pos = end;
    for _ in 0..u16_at(response, 6) {
        let (_, after) = read_name(response, pos)?;
        let fixed = response.get(after..after + 10)?;
        let (kind, class) = (
            u16::from_be_bytes([fixed[0], fixed[1]]),
            u16::from_be_bytes([fixed[2], fixed[3]]),
        );
        let rdlength = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let rdata = after + 10;
        response.get(rdata..rdata + rdlength)?;
        if kind == PTR && class == CLASS_IN {
            let (name, name_end) = read_name(response, rdata)?;
            return (name_end <= rdata + rdlength && is_hostname(&name)).then_some(name);
        }
        pos = rdata + rdlength;
    }
    None
}

/// Lit un nom, compressé ou non, à partir de `start` ; renvoie le nom en
/// minuscules et la position qui suit le nom à `start`.
fn read_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut pos = start;
    let mut after = None;
    let mut jumps = 0;
    loop {
        let len = *packet.get(pos)?;
        match len {
            0 => return Some((name, after.unwrap_or(pos + 1))),
            l if l & 0xC0 == 0xC0 => {
                let target = usize::from(u16::from_be_bytes([l & 0x3F, *packet.get(pos + 1)?]));
                after.get_or_insert(pos + 2);
                jumps += 1;
                // Un pointeur renvoie en arrière : pas de boucle possible.
                if jumps > MAX_JUMPS || target >= pos {
                    return None;
                }
                pos = target;
            }
            l if l & 0xC0 != 0 => return None,
            l => {
                let label = packet.get(pos + 1..pos + 1 + usize::from(l))?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
                if name.len() > MAX_NAME {
                    return None;
                }
                pos += 1 + usize::from(l);
            }
        }
    }
}

/// Un nom d'hôte : lettres, chiffres, `-` et `_`, labels de 1 à 63 caractères.
fn is_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Une réponse à `query` avec un PTR vers `target` (encodé tel quel).
    fn answer(query: &[u8], rdata: &[u8]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[6..8].copy_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xC0, 0x0C]); // nom : la question
        out.extend_from_slice(&PTR.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&3600u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn noms_inverses() {
        assert_eq!(
            reverse_name("192.168.1.23".parse().unwrap()),
            "23.1.168.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("::ffff:10.0.0.2".parse().unwrap()),
            "2.0.0.10.in-addr.arpa"
        );
        let v6 = reverse_name("fd00::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0.0.0.0.0."), "{v6}");
        assert!(v6.ends_with("0.0.d.f.ip6.arpa"), "{v6}");
        assert_eq!(v6.split('.').count(), 34);
    }

    #[test]
    fn nom_lu() {
        let query = ptr_query(7, "192.168.1.23".parse().unwrap());
        let response = answer(&query, b"\x09LGwebOSTV\x03lan\x00");
        assert_eq!(ptr_answer(&response, &query).as_deref(), Some("lgwebostv.lan"));

        // Nom compressé : « salon » puis pointeur vers « in-addr.arpa » de la question.
        let arpa = query.windows(8).position(|w| w == b"\x07in-addr").unwrap();
        let mut rdata = b"\x05salon".to_vec();
        rdata.extend_from_slice(&[0xC0, arpa as u8]);
        let response = answer(&query, &rdata);
        assert_eq!(
            ptr_answer(&response, &query).as_deref(),
            Some("salon.in-addr.arpa")
        );
    }

    #[test]
    fn reponses_refusees() {
        let query = ptr_query(7, "192.168.1.23".parse().unwrap());
        let good = answer(&query, b"\x05salon\x00");
        // Autre identifiant, erreur, autre question, nom invalide, boucle de pointeurs.
        let mut other = good.clone();
        other[1] ^= 1;
        assert_eq!(ptr_answer(&other, &query), None);
        let mut nxdomain = good.clone();
        nxdomain[3] |= 3;
        assert_eq!(ptr_answer(&nxdomain, &query), None);
        let mut question = good.clone();
        question[HEADER_LEN + 1] = b'9';
        assert_eq!(ptr_answer(&question, &query), None);
        assert_eq!(ptr_answer(&answer(&query, b"\x05sa lo\x00"), &query), None);
        let looped = answer(&query, &[0xC0, (good.len() - 7 + 2) as u8]);
        assert_eq!(ptr_answer(&looped, &query), None);
        assert_eq!(ptr_answer(&good[..good.len() - 3], &query), None);
        assert_eq!(ptr_answer(&good, &good[..5]), None);
    }
}
