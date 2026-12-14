//! Charge et endurance de la passerelle (phase 9) : de nombreux clients en
//! parallèle, en UDP et en TCP, moitié bloqués, moitié transmis à un faux
//! résolveur, pendant que la maintenance écrit les détections. Chaque
//! requête doit recevoir la bonne réponse ; la mémoire ne doit pas dériver.
//!
//! `cargo test --release -p adzero-network --test load -- --nocapture`
//! affiche le débit et la latence. Endurance : `ADZERO_LOAD_WAVES=N`
//! (3 par défaut ; une vague fait 24 000 requêtes).

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::{Duration, Instant};

use adzero_dns::{build_query, qtype};
use adzero_network::{Config, FilterHandle, ListFile, Maintenance, Server};
use adzero_rules::ListCategory;
use adzero_storage::Store;

const UPSTREAM_IP: [u8; 4] = [93, 184, 216, 34];
const CLIENTS: usize = 16;
const QUERIES_PER_CLIENT: usize = 1500;

fn answer(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] |= 0x80;
    r[3] = 0x80;
    r[6..8].copy_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    r.extend_from_slice(&UPSTREAM_IP);
    r
}

/// Un faux résolveur amont UDP et TCP, avec plusieurs fils.
fn upstream() -> SocketAddr {
    // UDP et TCP sur le même port : réessayer si le port TCP est déjà pris.
    let (udp, tcp) = (0..50)
        .find_map(|_| {
            let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
            let tcp = TcpListener::bind(udp.local_addr().ok()?).ok()?;
            Some((udp, tcp))
        })
        .unwrap();
    let addr = udp.local_addr().unwrap();
    for _ in 0..4 {
        let udp = udp.try_clone().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&answer(&buf[..n]), from);
            }
        });
    }
    thread::spawn(move || {
        for mut stream in tcp.incoming().flatten() {
            thread::spawn(move || {
                let mut len = [0u8; 2];
                while stream.read_exact(&mut len).is_ok() {
                    let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if stream.read_exact(&mut q).is_err() {
                        return;
                    }
                    let r = answer(&q);
                    let mut framed = (r.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&r);
                    if stream.write_all(&framed).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Mémoire résidente du processus (Linux), en Kio.
fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn check(i: usize, response: &[u8]) {
    assert_eq!(
        u16::from_be_bytes([response[0], response[1]]),
        i as u16,
        "identifiant"
    );
    let last4: [u8; 4] = response[response.len() - 4..].try_into().unwrap();
    if i.is_multiple_of(2) {
        assert_eq!(last4, [0, 0, 0, 0], "requête {i} : bloquée");
    } else {
        assert_eq!(last4, UPSTREAM_IP, "requête {i} : transmise");
    }
}

fn name(client: usize, i: usize) -> String {
    if i.is_multiple_of(2) {
        format!("c{client}.n{i}.ads.example.com")
    } else {
        format!("c{client}.n{i}.video.example.org")
    }
}

/// Une vague de clients ; renvoie les latences (UDP et TCP mêlés).
fn wave(udp_addr: SocketAddr, tcp_addr: SocketAddr) -> Vec<Duration> {
    let handles: Vec<_> = (0..CLIENTS)
        .map(|client| {
            thread::spawn(move || {
                let mut latencies = Vec::with_capacity(QUERIES_PER_CLIENT);
                if client % 4 == 3 {
                    // Un client sur quatre en TCP, sur une seule connexion.
                    let mut stream = TcpStream::connect(tcp_addr).unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    for i in 0..QUERIES_PER_CLIENT {
                        let q = build_query(i as u16, &name(client, i), qtype::A);
                        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&q);
                        let start = Instant::now();
                        stream.write_all(&framed).unwrap();
                        let mut len = [0u8; 2];
                        stream.read_exact(&mut len).unwrap();
                        let mut r = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        stream.read_exact(&mut r).unwrap();
                        latencies.push(start.elapsed());
                        check(i, &r);
                    }
                } else {
                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut buf = [0u8; 4096];
                    for i in 0..QUERIES_PER_CLIENT {
                        let q = build_query(i as u16, &name(client, i), qtype::A);
                        let start = Instant::now();
                        // Une perte UDP reste possible : le client réessaie, comme un vrai.
                        let n = (0..3)
                            .find_map(|_| {
                                socket.send_to(&q, udp_addr).unwrap();
                                socket.recv(&mut buf).ok()
                            })
                            .unwrap_or_else(|| panic!("client {client}, requête {i} : aucune réponse"));
                        latencies.push(start.elapsed());
                        check(i, &buf[..n]);
                    }
                }
                latencies
            })
        })
        .collect();
    handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
}

#[test]
fn charge_et_endurance() {
    let dir = std::env::temp_dir().join(format!("adzero-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ads = dir.join("ads.txt");
    std::fs::write(&ads, "||ads.example.com^\n").unwrap();

    let filter = FilterHandle::default();
    let (records, received) = sync_channel(10_000);
    let maintenance = Maintenance::new(
        Store::open(dir.join("adzero.db")).unwrap(),
        vec![ListFile {
            path: ads,
            category: ListCategory::Ads,
        }],
        filter.clone(),
        received,
    )
    .unwrap();
    let mut config = Config::new("127.0.0.1:0".parse().unwrap(), upstream());
    config.timeout = Duration::from_secs(2);
    let server = Server::start(config, filter, records).unwrap();
    let (udp_addr, tcp_addr) = (server.udp_addr(), server.tcp_addr());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let maintenance = thread::spawn(move || maintenance.run(&flag));

    // Première vague : mise en régime. Les suivantes : la mémoire ne doit pas dériver.
    wave(udp_addr, tcp_addr);
    let rss_before = rss_kib();
    let start = Instant::now();
    let waves: usize = std::env::var("ADZERO_LOAD_WAVES")
        .ok()
        .and_then(|w| w.parse().ok())
        .unwrap_or(3);
    let mut latencies = Vec::new();
    for _ in 0..waves {
        latencies.extend(wave(udp_addr, tcp_addr));
    }
    let elapsed = start.elapsed();
    let rss_after = rss_kib();

    latencies.sort();
    let total = latencies.len();
    let p50 = latencies[total / 2];
    let p99 = latencies[total * 99 / 100];
    println!(
        "{total} requêtes en {:.2} s : {:.0} requêtes/s, latence médiane {p50:?}, 99e centile {p99:?}",
        elapsed.as_secs_f64(),
        total as f64 / elapsed.as_secs_f64()
    );
    if let (Some(before), Some(after)) = (rss_before, rss_after) {
        println!("mémoire : {} Mio puis {} Mio", before / 1024, after / 1024);
        assert!(
            after < before + 64 * 1024,
            "la mémoire dérive : {before} Kio puis {after} Kio"
        );
    }
    assert_eq!(total, waves * CLIENTS * QUERIES_PER_CLIENT);

    stop.store(true, Ordering::SeqCst);
    maintenance.join().unwrap();
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
