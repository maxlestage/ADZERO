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
    let _ = is_response_to(response, query);
    // Nom d'un appareil (DNS inverse) : un nom d'hôte valide, ou rien.
    if let Some(name) = ptr_answer(response, query) {
        assert!(!name.is_empty() && name.len() <= 253);
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)));
    }
    if let Some(answer) = servfail(data) {
        assert_eq!(answer[..2], data[..2], "SERVFAIL : même identifiant");
        assert!(is_response_to(&answer, data), "SERVFAIL : répond à la requête");
    }
    if let Ok(q) = parse_query(data) {
        let answer = blocked_response(&q);
        assert!(
            is_response_to(&answer, data),
            "réponse de blocage : répond à la requête"
        );
        assert!(!q.name.as_str().is_empty());
    }
});
