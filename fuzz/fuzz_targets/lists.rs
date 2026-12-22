//! Listes de filtrage téléchargées et noms de domaine : aucune entrée ne doit
//! faire paniquer, et les règles de sûreté tiennent (aucune règle d'un seul
//! label, domaines essentiels jamais bloqués, forme canonique stable).
#![no_main]

use adzero_rules::{Domain, ESSENTIAL_DOMAINS, RuleSet, parse_list};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let list = parse_list(&text);
    for rule in &list.rules {
        assert!(
            rule.domain.label_count() >= 2,
            "règle trop large retenue : {}",
            rule.domain
        );
    }
    let mut rules = RuleSet::new();
    rules.add_list(&list);
    for line in text.lines().take(64) {
        // Une règle cosmétique ou de script ne devient jamais le blocage du
        // site entier. Seul le commentaire de fin (après un « # » précédé
        // d'un espacement) peut porter une marque sans écarter la ligne, et
        // un « # » collé au nom n'ouvre jamais de commentaire.
        let code = line
            .char_indices()
            .find(|&(at, c)| c == '#' && line[..at].ends_with(char::is_whitespace))
            .map_or(line, |(at, _)| &line[..at]);
        if code.contains('#') || ["$$", "$@$"].iter().any(|m| code.contains(m)) {
            assert!(
                parse_list(line).rules.is_empty(),
                "règle cosmétique retenue : {line}"
            );
        }
        if let Ok(domain) = Domain::parse(line) {
            assert_eq!(
                Domain::parse(domain.as_str()).as_ref(),
                Ok(&domain),
                "forme canonique stable"
            );
            let _ = rules.check(&domain);
        }
    }
    for essential in ESSENTIAL_DOMAINS {
        let domain = Domain::parse(essential).expect("domaine essentiel");
        assert!(
            !rules.check(&domain).blocks(),
            "{essential} ne doit jamais être bloqué"
        );
    }
});
