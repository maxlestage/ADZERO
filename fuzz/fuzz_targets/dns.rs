//! Requêtes et réponses DNS venues du réseau : aucune ne doit faire
//! paniquer, et ce qu'ADZERO répond doit répondre à la requête.
#![no_main]

use adzero_dns::reverse::ptr_answer;
use adzero_dns::{blocked_response, is_response_to, parse_query, servfail, truncated};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let split = data.first().map_or(0, |b| usize::from(*b)).min(data.len());
    let (query, response) = data.split_at(split);
    let _ = truncated(query, response);
    // Une réponse acceptée sans question à une requête lue est une erreur
    // à réessayer (FORMERR, SERVFAIL, NOTIMP, REFUSED) : elle ne porte aucun nom.
    if is_response_to(response, query) && parse_query(query).is_ok() && response[4..6] == [0, 0] {
        assert!(
            matches!(response[3] & 0x0F, 1 | 2 | 4 | 5),
            "réponse sans question acceptée alors qu'elle n'est pas une erreur à réessayer"
        );
    }
    // Nom d'un appareil (DNS inverse) : un nom d'hôte valide, ou rien.
    if let Some(name) = ptr_answer(response, query) {
        assert!(!name.is_empty() && name.len() <= 253);
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)));
    }
    if let Some(answer) = servfail(data) {
        assert_eq!(answer[..2], data[..2], "SERVFAIL : même identifiant");
        assert!(is_response_to(&answer, data), "SERVFAIL : répond à la requête");
        if parse_query(data).is_ok() {
            assert_eq!(answer[4..6], [0, 1], "SERVFAIL : question reprise");
        }
    }
    if let Ok(q) = parse_query(data) {
        let answer = blocked_response(&q);
        assert!(
            is_response_to(&answer, data),
            "réponse de blocage : répond à la requête"
        );
        assert!(!q.name.as_str().is_empty());
        // Le nom filtré est exactement le nom demandé (casse mise à part).
        let mut asked = Vec::new();
        let mut labels = q.question();
        while let Some((&len, rest)) = labels.split_first() {
            if len == 0 {
                break;
            }
            if !asked.is_empty() {
                asked.push(b'.');
            }
            asked.extend_from_slice(&rest[..usize::from(len)]);
            labels = &rest[usize::from(len)..];
        }
        assert!(
            q.name.as_str().as_bytes().eq_ignore_ascii_case(&asked),
            "nom lu différent du nom demandé"
        );
    }
});
