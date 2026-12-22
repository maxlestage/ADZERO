//! Budget du cahier des charges (§11) : 10 ms de latence interne au plus pour
//! une décision réseau simple. Mesuré ici avec 200 000 domaines bloqués, la
//! taille des grandes listes publiques.

#![allow(clippy::unwrap_used)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use adzero_core::Policy;
use adzero_dns::{build_query, qtype};
use adzero_network::{Evaluation, Filter, FilterHandle};
use adzero_rules::{ListCategory, RuleSet, parse_list};

/// Les mesures ne tournent pas en même temps : elles se fausseraient.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn decision_reseau_sous_10_ms() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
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

fn big_filter(seed: u32) -> Filter {
    let list: String = (0..200_000)
        .map(|i| format!("0.0.0.0 ads{i}.v{seed}.tracker{}.example\n", i % 97))
        .collect();
    let mut rules = RuleSet::new();
    rules.add_list_as(&parse_list(&list), ListCategory::Ads);
    Filter::new(rules, &[], None, Policy::DEFAULT)
}

/// Remplacer le filtre (rechargement des listes) ne fait pas attendre les
/// réponses DNS : l'ancien jeu de 200 000 domaines est libéré hors du verrou.
#[test]
fn rechargement_sans_attente_des_reponses() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let handle = FilterHandle::new(big_filter(0));
    let next = big_filter(1);
    let client: IpAddr = "192.168.1.20".parse().unwrap();
    let query = build_query(1, "www.video.example.com", qtype::A);

    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicBool::new(false));
    let reader = {
        let (handle, stop, started) = (handle.clone(), stop.clone(), started.clone());
        std::thread::spawn(move || {
            // Ce qu'attend une réponse : le filtre en service.
            let mut worst = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) {
                let t = Instant::now();
                let filter = handle.get();
                worst = worst.max(t.elapsed());
                let _ = filter.evaluate(&query, client, 0);
                started.store(true, Ordering::Relaxed);
            }
            worst
        })
    };
    while !started.load(Ordering::Relaxed) {
        std::thread::yield_now();
    }
    let t = Instant::now();
    let old = handle.set(next);
    let swap = t.elapsed();
    // Le lecteur a le temps de tourner pendant que l'ancien est libéré.
    std::thread::sleep(Duration::from_millis(20));
    let t = Instant::now();
    drop(old);
    let freed = t.elapsed();
    std::thread::sleep(Duration::from_millis(20));
    stop.store(true, Ordering::Relaxed);
    let worst = reader.join().unwrap();
    eprintln!("rechargement : échange {swap:?}, libération {freed:?}, pire attente du filtre {worst:?}");
    assert!(swap < Duration::from_millis(10), "échange {swap:?}");
    assert!(worst < Duration::from_millis(10), "pire cas {worst:?}");
}
