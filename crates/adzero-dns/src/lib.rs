//! # ADZERO DNS
//!
//! Lecture des requêtes DNS (RFC 1035) et construction des réponses dont le
//! filtrage a besoin. Aucune entrée/sortie : le réseau est l'affaire
//! d'`adzero-network`.
//!
//! ## Fail-open
//!
//! Tout ce que cette crate ne sait pas lire avec certitude (plusieurs
//! questions, opcode inhabituel, nom non valide...) est signalé par une
//! [`ParseError`] : l'appelant **transmet alors la requête telle quelle** au
//! résolveur amont. ADZERO ne bloque que ce qu'il a compris.
//!
//! ## Réponse de blocage
//!
//! Pour un domaine bloqué, [`blocked_response`] répond `0.0.0.0` (type A) ou
//! `::` (type AAAA), et une réponse vide sans erreur pour les autres types.
//! L'application reçoit une réponse immédiate et ne réessaie pas, et la durée
//! de cache est courte ([`BLOCK_TTL`]) pour qu'une exception ajoutée par
//! l'utilisateur prenne effet vite.

pub mod reverse;
pub mod tunnel;

use adzero_rules::{Domain, DomainError};
use thiserror::Error;

/// Taille de l'en-tête DNS.
pub const HEADER_LEN: usize = 12;
/// Durée de cache des réponses de blocage, en secondes.
pub const BLOCK_TTL: u32 = 60;
/// Taille maximale d'un message DNS sur UDP sans EDNS.
pub const MAX_UDP_LEN: usize = 512;

/// Types d'enregistrement utilisés.
pub mod qtype {
    /// Adresse IPv4.
    pub const A: u16 = 1;
    /// Adresse IPv6.
    pub const AAAA: u16 = 28;
    /// Liaison de service HTTPS (RFC 9460).
    pub const HTTPS: u16 = 65;
}

/// Classe Internet.
pub const CLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const OPCODE_MASK: u16 = 0x7800;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_CD: u16 = 0x0010;
const RCODE_MASK: u16 = 0x000F;

/// Une requête de mise à jour dynamique (opcode UPDATE, RFC 2136).
fn is_update(query: &[u8]) -> bool {
    query.len() >= HEADER_LEN && (u16_at(query, 2) & OPCODE_MASK) >> 11 == 5
}

/// Les erreurs après lesquelles un client réessaie ou change de résolveur :
/// FORMERR (1), SERVFAIL (2), NOTIMP (4), REFUSED (5).
fn is_retry_error(flags: u16) -> bool {
    matches!(flags & RCODE_MASK, 1 | 2 | 4 | 5)
}
const RCODE_SERVFAIL: u16 = 2;

/// Pourquoi une requête n'a pas été lue.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    /// Le message est plus court que ce qu'il annonce.
    #[error("message tronqué")]
    Truncated,
    /// Le message est une réponse, pas une requête.
    #[error("le message est une réponse")]
    NotAQuery,
    /// Opcode autre que la requête standard.
    #[error("opcode {0} non pris en charge")]
    Opcode(u8),
    /// Nombre de questions différent de 1.
    #[error("{0} questions (1 attendue)")]
    QuestionCount(u16),
    /// Nom mal formé (pointeur de compression invalide, label réservé...).
    #[error("nom mal formé")]
    BadName,
    /// Nom correctement encodé mais qui n'est pas un nom d'hôte valide.
    #[error("nom non valide : {0}")]
    Name(#[from] DomainError),
}

/// Une requête DNS lue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query<'a> {
    /// Identifiant de la requête.
    pub id: u16,
    /// Nom demandé.
    pub name: Domain,
    /// Type demandé.
    pub qtype: u16,
    /// Classe demandée.
    pub qclass: u16,
    flags: u16,
    question: &'a [u8],
}

impl Query<'_> {
    /// La section question brute, telle qu'elle a été reçue.
    pub fn question(&self) -> &[u8] {
        self.question
    }
}

/// Lit une requête standard à une seule question.
pub fn parse_query(packet: &[u8]) -> Result<Query<'_>, ParseError> {
    if packet.len() < HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    let id = u16_at(packet, 0);
    let flags = u16_at(packet, 2);
    if flags & FLAG_QR != 0 {
        return Err(ParseError::NotAQuery);
    }
    let opcode = ((flags & OPCODE_MASK) >> 11) as u8;
    if opcode != 0 {
        return Err(ParseError::Opcode(opcode));
    }
    let qdcount = u16_at(packet, 4);
    if qdcount != 1 {
        return Err(ParseError::QuestionCount(qdcount));
    }
    let (name, end) = read_name(packet, HEADER_LEN)?;
    if packet.len() < end + 4 {
        return Err(ParseError::Truncated);
    }
    // `Domain::parse` retire les espaces autour du texte : un label fait
    // d'espacements (`ads.example.com.<TAB>`) y deviendrait un autre nom que
    // celui demandé. Tout caractère hors d'un nom d'hôte est donc refusé ici,
    // avant toute normalisation.
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    {
        return Err(ParseError::Name(DomainError::Character(c)));
    }
    let name = Domain::parse(&name)?;
    Ok(Query {
        id,
        name,
        qtype: u16_at(packet, end),
        qclass: u16_at(packet, end + 2),
        flags,
        question: &packet[HEADER_LEN..end + 4],
    })
}

/// La section question brute de `packet` (nom, type et classe), dès qu'elle
/// peut être délimitée : une seule question annoncée, nom non compressé et
/// complet. Le nom n'a pas besoin d'être un nom d'hôte valide : une requête
/// transmise sans avoir été comprise (racine, adresse IP, `*`...) a quand
/// même une question à reprendre dans une réponse.
fn raw_question(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < HEADER_LEN || u16_at(packet, 4) != 1 {
        return None;
    }
    let mut pos = HEADER_LEN;
    loop {
        let len = usize::from(*packet.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += len;
    }
    packet.get(HEADER_LEN..pos.checked_add(4)?)
}

/// Lit un nom non compressé à partir de `start` ; renvoie le nom en texte et
/// la position qui suit. Une question de requête n'a aucune raison d'être
/// compressée (rien ne la précède) : un pointeur est refusé.
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), ParseError> {
    let mut name = String::new();
    let mut pos = start;
    loop {
        let len = usize::from(*packet.get(pos).ok_or(ParseError::Truncated)?);
        pos += 1;
        if len == 0 {
            return Ok((name, pos));
        }
        if len & 0xC0 != 0 {
            return Err(ParseError::BadName);
        }
        let label = packet.get(pos..pos + len).ok_or(ParseError::Truncated)?;
        if !label.is_ascii() || label.contains(&b'.') {
            return Err(ParseError::BadName);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| char::from(*b)));
        pos += len;
    }
}

/// La réponse de blocage pour `query`.
pub fn blocked_response(query: &Query<'_>) -> Vec<u8> {
    let answer: &[u8] = match (query.qtype, query.qclass) {
        (qtype::A, CLASS_IN) => &[0; 4],
        (qtype::AAAA, CLASS_IN) => &[0; 16],
        _ => &[],
    };
    let ancount = u16::from(!answer.is_empty());
    let flags = FLAG_QR | (query.flags & (FLAG_RD | FLAG_CD)) | FLAG_RA;
    let mut out = Vec::with_capacity(HEADER_LEN + query.question.len() + 12 + answer.len());
    header(&mut out, query.id, flags, ancount);
    out.extend_from_slice(query.question);
    if ancount == 1 {
        out.extend_from_slice(&[0xC0, HEADER_LEN as u8]); // pointeur vers le nom de la question
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&BLOCK_TTL.to_be_bytes());
        out.extend_from_slice(&(answer.len() as u16).to_be_bytes());
        out.extend_from_slice(answer);
    }
    out
}

/// Une réponse SERVFAIL à `packet`, pour que le client réessaie (résolveur
/// amont injoignable, file d'attente pleine). `None` si `packet` n'a même pas
/// d'en-tête.
pub fn servfail(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < HEADER_LEN {
        return None;
    }
    let flags = u16_at(packet, 2);
    let reply_flags = FLAG_QR | (flags & (OPCODE_MASK | FLAG_RD | FLAG_CD)) | FLAG_RA | RCODE_SERVFAIL;
    let mut out = Vec::with_capacity(packet.len());
    let question = raw_question(packet).unwrap_or(&[]);
    header(&mut out, u16_at(packet, 0), reply_flags, 0);
    if question.is_empty() {
        out[4..6].copy_from_slice(&0u16.to_be_bytes());
    }
    out.extend_from_slice(question);
    Some(out)
}

/// La réponse `response` à `query` réduite à son en-tête et à sa question,
/// avec le drapeau « tronqué » : quand la réponse complète ne tient pas dans
/// le tunnel, le client sait qu'elle existe et peut la redemander autrement.
/// `None` si `response` n'a pas d'en-tête.
pub fn truncated(query: &[u8], response: &[u8]) -> Option<Vec<u8>> {
    if response.len() < HEADER_LEN {
        return None;
    }
    let question = raw_question(query).unwrap_or(&[]);
    let mut out = Vec::with_capacity(HEADER_LEN + question.len());
    header(&mut out, u16_at(response, 0), u16_at(response, 2) | FLAG_TC, 0);
    if question.is_empty() {
        out[4..6].copy_from_slice(&0u16.to_be_bytes());
    }
    out.extend_from_slice(question);
    Some(out)
}

/// Vrai si `response` répond à la requête `query` : même identifiant, drapeau
/// de réponse, et même question (casse ignorée sur le nom seulement), même
/// quand le nom demandé n'est pas un nom d'hôte valide.
///
/// Une réponse d'erreur sans question (FORMERR, SERVFAIL, NOTIMP ou REFUSED,
/// que certains serveurs renvoient sans recopier la question) répond aussi à
/// la requête : elle ne porte aucun nom, et sur ces erreurs le client
/// réessaie ou passe à un autre résolveur. Toute autre réponse sans question
/// est refusée : NOERROR, et NXDOMAIN, qui est une réponse définitive (mise
/// en cache) et pourrait sinon répondre à tort à la question d'un autre
/// client. Seule exception : la réponse à une mise à jour dynamique (opcode
/// UPDATE, RFC 2136 § 3.8), dont la section zone peut être vide quel que soit
/// le code de retour ; elle doit porter le même opcode.
pub fn is_response_to(response: &[u8], query: &[u8]) -> bool {
    if response.len() < HEADER_LEN || query.len() < HEADER_LEN {
        return false;
    }
    let flags = u16_at(response, 2);
    if u16_at(response, 0) != u16_at(query, 0) || flags & FLAG_QR == 0 {
        return false;
    }
    match raw_question(query) {
        // Réponse à une mise à jour dynamique (RFC 2136, § 3.8) : sa section
        // zone peut être vide, quel que soit le code de retour.
        Some(_) if u16_at(response, 4) == 0 && is_update(query) => {
            flags & OPCODE_MASK == u16_at(query, 2) & OPCODE_MASK
        }
        Some(_) if u16_at(response, 4) == 0 => is_retry_error(flags),
        Some(question) => {
            let (name, type_class) = question.split_at(question.len() - 4);
            u16_at(response, 4) == 1
                && response
                    .get(HEADER_LEN..HEADER_LEN + question.len())
                    .is_some_and(|r| {
                        let (r_name, r_type_class) = r.split_at(name.len());
                        r_name.eq_ignore_ascii_case(name) && r_type_class == type_class
                    })
        }
        // Question impossible à délimiter : l'identifiant suffit, avec le même
        // nombre de questions ou aucune (réponse d'erreur sans question, comme
        // celle de [`servfail`]).
        None => {
            let count = u16_at(response, 4);
            count == 0 || count == u16_at(query, 4)
        }
    }
}

/// Vrai si la réponse est tronquée (le client doit réessayer en TCP).
pub fn is_truncated(response: &[u8]) -> bool {
    response.len() >= HEADER_LEN && u16_at(response, 2) & FLAG_TC != 0
}

fn header(out: &mut Vec<u8>, id: u16, flags: u16, ancount: u16) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount
    out.extend_from_slice(&0u16.to_be_bytes()); // arcount
}

fn u16_at(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

/// Construit une requête, pour les tests et les outils de diagnostic.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parse(packet: &[u8]) -> Query<'_> {
        parse_query(packet).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn requete_lue() {
        let packet = build_query(0x1234, "Ads.Example.COM", qtype::AAAA);
        let q = parse(&packet);
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name.as_str(), "ads.example.com");
        assert_eq!(q.qtype, qtype::AAAA);
        assert_eq!(q.qclass, CLASS_IN);
    }

    #[test]
    fn reponse_a_bloquee() {
        let packet = build_query(7, "ads.example.com", qtype::A);
        let q = parse(&packet);
        let r = blocked_response(&q);
        assert_eq!(&r[0..2], &[0, 7]);
        assert_eq!(u16_at(&r, 2), FLAG_QR | FLAG_RD | FLAG_RA); // NOERROR
        assert_eq!(u16_at(&r, 6), 1); // une réponse
        assert!(is_response_to(&r, &packet));
        let answer = &r[packet.len()..];
        assert_eq!(&answer[..2], &[0xC0, 12]);
        assert_eq!(u16_at(answer, 2), qtype::A);
        assert_eq!(&answer[6..10], &BLOCK_TTL.to_be_bytes());
        assert_eq!(u16_at(answer, 10), 4);
        assert_eq!(&answer[12..], &[0, 0, 0, 0]);
    }

    #[test]
    fn reponse_aaaa_et_autres_types() {
        let packet = build_query(8, "ads.example.com", qtype::AAAA);
        let r = blocked_response(&parse(&packet));
        assert_eq!(&r[r.len() - 16..], &[0; 16]);
        let packet = build_query(9, "ads.example.com", qtype::HTTPS);
        let r = blocked_response(&parse(&packet));
        assert_eq!(u16_at(&r, 6), 0); // réponse vide, sans erreur
        assert_eq!(r.len(), packet.len());
        assert_eq!(u16_at(&r, 2) & 0x000F, 0);
    }

    #[test]
    fn refus_et_fail_open() {
        assert_eq!(parse_query(&[0; 5]), Err(ParseError::Truncated));
        let mut packet = build_query(1, "a.example.com", qtype::A);
        packet[2] |= 0x80;
        assert_eq!(parse_query(&packet), Err(ParseError::NotAQuery));
        let mut packet = build_query(1, "a.example.com", qtype::A);
        packet[2] |= 0x28; // opcode 5 (UPDATE)
        assert_eq!(parse_query(&packet), Err(ParseError::Opcode(5)));
        let mut packet = build_query(1, "a.example.com", qtype::A);
        packet[5] = 2;
        assert_eq!(parse_query(&packet), Err(ParseError::QuestionCount(2)));
        let packet = build_query(1, "", qtype::A); // la racine
        assert_eq!(parse_query(&packet), Err(ParseError::Name(DomainError::Empty)));
        let mut packet = build_query(1, "a.example.com", qtype::A);
        packet[12] = 0xC0;
        assert_eq!(parse_query(&packet), Err(ParseError::BadName));
        let packet = build_query(1, "a.example.com", qtype::A);
        assert_eq!(
            parse_query(&packet[..packet.len() - 2]),
            Err(ParseError::Truncated)
        );
        assert_eq!(parse_query(&packet[..20]), Err(ParseError::Truncated));
    }

    #[test]
    fn servfail_garde_la_question() {
        let packet = build_query(42, "x.example.com", qtype::A);
        let r = servfail(&packet).unwrap_or_default();
        assert!(is_response_to(&r, &packet));
        assert_eq!(u16_at(&r, 2) & RCODE_MASK, RCODE_SERVFAIL);
        assert_eq!(r.len(), packet.len());
        // Requête illisible : en-tête seul, sans question.
        let r = servfail(&[0, 9, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0xFF]).unwrap_or_default();
        assert_eq!(r.len(), HEADER_LEN);
        assert_eq!(u16_at(&r, 4), 0);
        assert_eq!(servfail(&[1, 2]), None);
    }

    /// Une requête A dont le nom est fait des labels bruts `labels`.
    fn raw_query(id: u16, labels: &[&[u8]]) -> Vec<u8> {
        let mut out = build_query(id, "", qtype::A);
        out.truncate(HEADER_LEN);
        for label in labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label);
        }
        out.push(0);
        out.extend_from_slice(&qtype::A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    #[test]
    fn espacement_dans_un_label_refuse() {
        // Non-régression : `Domain::parse` retire les espaces autour du texte ;
        // le nom lu doit rester celui demandé, sinon la requête est transmise.
        let cases: [(&[&[u8]], char); 4] = [
            (&[b"ads", b"example", b"com", b"\t"], '\t'),
            (&[b" ads", b"example", b"com"], ' '),
            (&[b"ads", b"example", b"com", b"\r\n"], '\r'),
            (&[b"ads", b"exa mple", b"com"], ' '),
        ];
        for (labels, c) in cases {
            assert_eq!(
                parse_query(&raw_query(3, labels)),
                Err(ParseError::Name(DomainError::Character(c))),
                "{labels:?}"
            );
        }
        assert_eq!(
            parse(&raw_query(3, &[b"Ads", b"example", b"com"])).name.as_str(),
            "ads.example.com"
        );
    }

    #[test]
    fn question_reprise_meme_si_le_nom_est_refuse() {
        // Non-régression : une requête bien formée en DNS mais refusée par
        // `Domain` (racine, adresse IP, `*`, label en « - ») garde sa question
        // dans SERVFAIL et dans la réponse tronquée, sinon les résolveurs
        // clients (glibc, bionic) ignorent la réponse.
        for (name, qt) in [
            ("", 2),
            ("192.168.1.1", qtype::A),
            ("*.example.com", qtype::A),
            ("-a.example.com", qtype::A),
        ] {
            let packet = build_query(5, name, qt);
            assert!(parse_query(&packet).is_err(), "{name}");
            let r = servfail(&packet).unwrap();
            assert_eq!(u16_at(&r, 4), 1, "{name}");
            assert_eq!(r.len(), packet.len(), "{name}");
            assert_eq!(&r[HEADER_LEN..], &packet[HEADER_LEN..], "{name}");
            assert!(is_response_to(&r, &packet), "{name}");
            let mut full = packet.clone();
            full[2] |= 0x80;
            let small = truncated(&packet, &full).unwrap();
            assert_eq!(u16_at(&small, 4), 1, "{name}");
            assert_eq!(small.len(), packet.len(), "{name}");
            assert!(is_response_to(&small, &packet), "{name}");
        }
    }

    #[test]
    fn reponse_tardive_a_une_autre_question_refusee() {
        // Non-régression : une réponse tardive à la requête d'un autre client,
        // de même identifiant, ne répond pas à une requête refusée par `Domain`.
        let secret = build_query(0x1234, "secret.example.com", qtype::A);
        let late = blocked_response(&parse(&secret));
        for name in ["10.0.0.1", "*.example.com", ""] {
            let packet = build_query(0x1234, name, qtype::A);
            assert!(!is_response_to(&late, &packet), "{name}");
            let mut answer = packet.clone();
            answer[2] |= 0x80;
            assert!(is_response_to(&answer, &packet), "{name}");
            let mut other_type = answer.clone();
            let at = other_type.len() - 4;
            other_type[at..at + 2].copy_from_slice(&qtype::AAAA.to_be_bytes());
            assert!(!is_response_to(&other_type, &packet), "{name}");
        }
        // Le type n'est pas comparé sans la casse : 0x0041 (HTTPS) n'est pas
        // 0x0061.
        let https = build_query(6, "a.example.com", qtype::HTTPS);
        let mut wrong = blocked_response(&parse(&https));
        let at = wrong.len() - 3;
        wrong[at] = 0x61;
        assert!(!is_response_to(&wrong, &https));
        // Question vraiment illisible : l'identifiant, et un nombre de
        // questions identique ou nul.
        let unreadable = [0, 9, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0xFF];
        assert!(is_response_to(&servfail(&unreadable).unwrap(), &unreadable));
        let mut late = late;
        late[0..2].copy_from_slice(&[0, 9]);
        assert!(!is_response_to(&late, &unreadable));
    }

    #[test]
    fn erreur_sans_question_acceptee() {
        // Non-régression : un FORMERR, NOTIMP ou REFUSED sans question répond
        // à une requête dont la question est délimitable, même refusée par
        // `Domain` (opcode UPDATE, racine, adresse IP, '*') ; une réponse
        // NOERROR sans question, non.
        let mut update = build_query(0x4321, "example.com", 6); // SOA
        update[2] = (update[2] & 0x87) | (5 << 3); // opcode UPDATE
        assert!(parse_query(&update).is_err());
        let mut queries = vec![update];
        for name in ["", "10.0.0.1", "*.example.com", "a.example.com"] {
            queries.push(build_query(0x4321, name, qtype::A));
        }
        // Mise à jour dynamique : une réponse sans section zone est permise
        // quel que soit le code (RFC 2136 § 3.8), avec le même opcode.
        let update = &queries[0];
        let reply = |rcode: u8, opcode: u8| {
            let mut r = vec![0x43, 0x21, 0x80 | opcode, rcode];
            r.extend_from_slice(&[0; 8]);
            r
        };
        for rcode in [0, 3, 6, 7, 8, 9, 10] {
            assert!(
                is_response_to(&reply(rcode, 5 << 3), update),
                "UPDATE, rcode {rcode}"
            );
            assert!(
                !is_response_to(&reply(rcode, 0), update),
                "autre opcode, rcode {rcode}"
            );
        }
        for query in &queries[1..] {
            let opcode = query[2] & 0x78;
            let error = |rcode: u8| {
                let mut r = vec![0x43, 0x21, 0x80 | opcode, rcode];
                r.extend_from_slice(&[0; 8]);
                r
            };
            for rcode in [1, 2, 4, 5] {
                assert!(is_response_to(&error(rcode), query), "rcode {rcode}");
                // Le drapeau RA (bit de poids fort du 4e octet) n'y change rien.
                assert!(is_response_to(&error(0x80 | rcode), query));
            }
            assert!(!is_response_to(&error(0), query), "NOERROR sans question");
            // NXDOMAIN est une réponse définitive : sans question, refusée.
            assert!(!is_response_to(&error(3), query), "NXDOMAIN sans question");
            for rcode in [6, 7, 8, 9, 10, 11, 15] {
                assert!(
                    !is_response_to(&error(rcode), query),
                    "rcode {rcode} sans question"
                );
            }
            assert!(!is_response_to(&error(0x80), query));
            // Autre identifiant, ou pas une réponse : refusés.
            let mut other_id = error(4);
            other_id[1] = 0x22;
            assert!(!is_response_to(&other_id, query));
            let mut not_response = error(4);
            not_response[2] &= 0x7F;
            assert!(!is_response_to(&not_response, query));
            // Une erreur qui porte une autre question reste refusée.
            let mut other = build_query(0x4321, "secret.example.com", qtype::A);
            other[2] |= 0x80;
            other[3] = 5;
            assert!(!is_response_to(&other, query));
        }
    }

    #[test]
    fn correspondance_des_reponses() {
        let packet = build_query(5, "a.example.com", qtype::A);
        let other = build_query(5, "b.example.com", qtype::A);
        let r = blocked_response(&parse(&other));
        assert!(!is_response_to(&r, &packet));
        assert!(!is_response_to(&packet, &packet)); // pas une réponse
        let upper = build_query(5, "A.EXAMPLE.COM", qtype::A);
        assert!(is_response_to(&blocked_response(&parse(&upper)), &packet));
        assert!(!is_truncated(&r));
    }

    #[test]
    fn reponse_tronquee() {
        let query = build_query(7, "example.com", qtype::A);
        let mut response = query.clone();
        response[2] |= 0x80;
        response.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        let small = truncated(&query, &response).unwrap();
        assert!(is_truncated(&small));
        assert!(is_response_to(&small, &query));
        assert_eq!(small.len(), query.len());
        assert!(truncated(&query, &[0; 4]).is_none());
    }
}
