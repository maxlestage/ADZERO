//! Budget du cahier des charges (§11) : 10 ms de latence interne au plus pour
//! une décision réseau simple. Mesuré ici avec 200 000 domaines bloqués, la
//! taille des grandes listes publiques.

#![allow(clippy::unwrap_used)]

use std::net::IpAddr;
use std::time::{Duration, Instant};

use adzero_core::Policy;
use adzero_dns::{build_query, qtype};
use adzero_network::{Evaluation, Filter};
use adzero_rules::{ListCategory, RuleSet, parse_list};

#[test]
fn decision_reseau_sous_10_ms() {
    let list: String = (0..200_000)
        .map(|i| format!("0.0.0.0 ads{i}.tracker{}.example\n", i % 97))
        .collect();
    let mut rules = RuleSet::new();
    rules.add_list_as(&parse_list(&list), ListCategory::Ads);
    assert_eq!(rules.blocked_count(), 200_000);
    let filter = Filter::new(rules, &[], None, Policy::DEFAULT);

    let client: IpAddr = "192.168.1.20".parse().unwrap();
    let queries: Vec<Vec<u8>> = (0..10_000)
        .map(|i| {
            let name = if i % 2 == 0 {
                format!("cdn.ads{i}.tracker{}.example", i % 97) // bloqué
            } else {
                format!("www{i}.video.example.com") // transmis
            };
            build_query(i as u16, &name, qtype::A)
        })
        .collect();

    let mut worst = Duration::ZERO;
    let mut blocked = 0;
    let start = Instant::now();
    for q in &queries {
        let t = Instant::now();
        if matches!(filter.evaluate(q, client, 0), Evaluation::Block { .. }) {
            blocked += 1;
        }
        worst = worst.max(t.elapsed());
    }
    let mean = start.elapsed() / queries.len() as u32;
    eprintln!("décision réseau : moyenne {mean:?}, pire {worst:?} (200 000 domaines)");
    assert_eq!(blocked, 5_000);
    assert!(worst < Duration::from_millis(10), "pire cas {worst:?}");
}
