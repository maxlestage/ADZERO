//! Tests du serveur DNS avec de vraies sockets et un faux résolveur amont.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::Duration;

use adzero_core::DeviceKind;
use adzero_dns::{build_query, qtype};
use adzero_network::{Config, FilterHandle, ListFile, Maintenance, Server};
use adzero_rules::{Domain, ListCategory};
use adzero_storage::Store;

/// L'adresse que le faux résolveur répond pour tout nom.
const UPSTREAM_IP: [u8; 4] = [93, 184, 216, 34];

/// Un faux résolveur amont (UDP et TCP) qui compte les requêtes reçues.
struct Upstream {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
}

fn answer(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] |= 0x80; // QR
    r[3] = 0x80; // RA, NOERROR
    r[6..8].copy_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    r.extend_from_slice(&UPSTREAM_IP);
    r
}

impl Upstream {
    fn start() -> Upstream {
        // UDP et TCP sur le même port : réessayer si le port TCP est déjà pris.
        let (udp, tcp) = (0..50)
            .find_map(|_| {
                let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
                let tcp = TcpListener::bind(udp.local_addr().ok()?).ok()?;
                Some((udp, tcp))
            })
            .unwrap();
        let addr = udp.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = udp.send_to(&answer(&buf[..n]), from);
            }
        });
        let count = queries.clone();
        thread::spawn(move || {
            for mut stream in tcp.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if stream.read_exact(&mut q).is_ok() {
                    let r = answer(&q);
                    let mut framed = (r.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&r);
                    let _ = stream.write_all(&framed);
                }
            }
        });
        Upstream { addr, queries }
    }

    fn count(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("adzero-net-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Gateway {
    server: Option<Server>,
    maintenance: Maintenance,
    _dir: Dir,
    ads: PathBuf,
}

fn gateway(name: &str, upstream: SocketAddr, store: Store) -> Gateway {
    let dir = Dir::new(name);
    let ads = dir.file("ads.txt", "0.0.0.0 ads.example.com\n");
    let trackers = dir.file("trackers.txt", "||t.example.net^\n");
    let filter = FilterHandle::default();
    let (records, received) = sync_channel(1000);
    let lists = vec![
        ListFile {
            path: ads.clone(),
            category: ListCategory::Ads,
        },
        ListFile {
            path: trackers,
            category: ListCategory::Trackers,
        },
    ];
    let maintenance = Maintenance::new(store, lists, filter.clone(), received).unwrap();
    let mut config = Config::new("127.0.0.1:0".parse().unwrap(), upstream);
    config.timeout = Duration::from_millis(300);
    config.workers = 4;
    let server = Server::start(config, filter, records).unwrap();
    Gateway {
        server: Some(server),
        maintenance,
        _dir: dir,
        ads,
    }
}

impl Gateway {
    fn udp(&self, query: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        socket
            .send_to(query, self.server.as_ref().unwrap().udp_addr())
            .unwrap();
        let mut buf = [0u8; 4096];
        let n = socket.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    fn tcp(&self, queries: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut stream = TcpStream::connect(self.server.as_ref().unwrap().tcp_addr()).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        queries
            .iter()
            .map(|q| {
                let mut framed = (q.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(q);
                stream.write_all(&framed).unwrap();
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).unwrap();
                let mut r = vec![0u8; usize::from(u16::from_be_bytes(len))];
                stream.read_exact(&mut r).unwrap();
                r
            })
            .collect()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            server.stop();
        }
    }
}

fn last4(response: &[u8]) -> [u8; 4] {
    response[response.len() - 4..].try_into().unwrap()
}

fn rcode(response: &[u8]) -> u8 {
    response[3] & 0x0F
}

#[test]
fn udp_bloque_et_transmet() {
    let upstream = Upstream::start();
    let gw = gateway("udp", upstream.addr, Store::open_in_memory().unwrap());

    let r = gw.udp(&build_query(1, "eu.ads.example.com", qtype::A));
    assert_eq!(&r[..2], &[0, 1]);
    assert_eq!(last4(&r), [0, 0, 0, 0]);
    assert_eq!(upstream.count(), 0, "un domaine bloqué ne part pas en amont");

    let r = gw.udp(&build_query(2, "www.example.com", qtype::A));
    assert_eq!(&r[..2], &[0, 2]);
    assert_eq!(last4(&r), UPSTREAM_IP);
    assert_eq!(upstream.count(), 1);
}

#[test]
fn fail_open_requete_incomprise_transmise() {
    let upstream = Upstream::start();
    let gw = gateway("failopen", upstream.addr, Store::open_in_memory().unwrap());
    // Deux questions annoncées : le moteur ne la comprend pas, il la transmet.
    let mut odd = build_query(3, "ads.example.com", qtype::A);
    odd[5] = 2;
    let r = gw.udp(&odd);
    assert_eq!(&r[..2], &[0, 3]);
    assert_eq!(last4(&r), UPSTREAM_IP);
    assert_eq!(upstream.count(), 1);
}

#[test]
fn tcp_bloque_et_transmet_sur_une_connexion() {
    let upstream = Upstream::start();
    let gw = gateway("tcp", upstream.addr, Store::open_in_memory().unwrap());
    let replies = gw.tcp(&[
        build_query(4, "t.example.net", qtype::A),
        build_query(5, "www.example.com", qtype::A),
    ]);
    assert_eq!(last4(&replies[0]), [0, 0, 0, 0]);
    assert_eq!(&replies[1][..2], &[0, 5]);
    assert_eq!(last4(&replies[1]), UPSTREAM_IP);
}

#[test]
fn amont_muet_servfail() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap(); // ne répond jamais
    let gw = gateway(
        "servfail",
        silent.local_addr().unwrap(),
        Store::open_in_memory().unwrap(),
    );
    let r = gw.udp(&build_query(6, "www.example.com", qtype::A));
    assert_eq!(&r[..2], &[0, 6]);
    assert_eq!(rcode(&r), 2);
    // Le blocage, lui, ne dépend pas de l'amont.
    let r = gw.udp(&build_query(7, "ads.example.com", qtype::A));
    assert_eq!(rcode(&r), 0);
    drop(silent);
}

#[test]
fn detections_enregistrees_et_configuration_relue() {
    let upstream = Upstream::start();
    let mut gw = gateway("maintenance", upstream.addr, Store::open_in_memory().unwrap());

    gw.udp(&build_query(1, "ads.example.com", qtype::A));
    gw.udp(&build_query(2, "t.example.net", qtype::A));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(gw.maintenance.flush(), 2);

    assert!(
        gw.maintenance
            .lists()
            .iter()
            .all(|l| l.rules == 1 && l.skipped == 0)
    );

    // Une nouvelle liste sur disque est rechargée sans redémarrage.
    thread::sleep(Duration::from_millis(1100)); // résolution des dates de fichier
    std::fs::write(&gw.ads, "0.0.0.0 ads.example.com\n0.0.0.0 new-ads.example.org\n").unwrap();
    assert!(gw.maintenance.refresh(adzero_core::time::now()).unwrap());
    assert_eq!(
        last4(&gw.udp(&build_query(3, "new-ads.example.org", qtype::A))),
        [0, 0, 0, 0]
    );
    assert!(
        !gw.maintenance.refresh(adzero_core::time::now()).unwrap(),
        "rien n'a changé"
    );

    // Une liste devenue illisible garde sa version précédente.
    std::fs::remove_file(&gw.ads).unwrap();
    gw.maintenance.refresh(adzero_core::time::now()).unwrap();
    assert_eq!(
        last4(&gw.udp(&build_query(4, "ads.example.com", qtype::A))),
        [0, 0, 0, 0]
    );
}

#[test]
fn liste_blanche_exclusion_et_pause_pris_en_compte() {
    let upstream = Upstream::start();
    let dir = Dir::new("db");
    let path = dir.0.join("adzero.db");
    let mut gw = gateway("config", upstream.addr, Store::open(&path).unwrap());
    let admin = Store::open(&path).unwrap(); // la commande `adzero`, en parallèle
    let now = adzero_core::time::now();
    let blocked = |gw: &Gateway, id| last4(&gw.udp(&build_query(id, "ads.example.com", qtype::A))) == [0; 4];

    assert!(blocked(&gw, 1));
    admin
        .allow_domain(&Domain::parse("ads.example.com").unwrap(), now)
        .unwrap();
    assert!(gw.maintenance.refresh(now).unwrap());
    assert!(!blocked(&gw, 2));
    admin
        .disallow_domain(&Domain::parse("ads.example.com").unwrap())
        .unwrap();
    gw.maintenance.refresh(now).unwrap();
    assert!(blocked(&gw, 3));

    // Appareil exclu : reconnu par son adresse.
    let device = admin.add_device("Salon", DeviceKind::Tizen, now).unwrap();
    admin
        .set_device_address(device.id, Some("127.0.0.1".parse().unwrap()))
        .unwrap();
    admin.set_device_excluded(device.id, true).unwrap();
    gw.maintenance.refresh(now).unwrap();
    assert!(!blocked(&gw, 4));
    admin.set_device_excluded(device.id, false).unwrap();
    gw.maintenance.refresh(now).unwrap();
    assert!(blocked(&gw, 5));

    // Pause.
    admin.pause_until(now + 600).unwrap();
    gw.maintenance.refresh(now).unwrap();
    assert!(!blocked(&gw, 6));
    admin.resume().unwrap();
    gw.maintenance.refresh(now).unwrap();
    assert!(blocked(&gw, 7));

    // Les blocages sont attribués à l'appareil.
    thread::sleep(Duration::from_millis(100));
    gw.maintenance.flush();
    let history = admin.recent_detections(10).unwrap();
    assert!(history.iter().any(|(_, r)| r.device == Some(device.id)));
    assert!(admin.statistics().unwrap().ads_neutralized >= 3);
}

#[test]
fn arret_propre_avec_la_boucle_de_maintenance() {
    let upstream = Upstream::start();
    let mut gw = gateway("stop", upstream.addr, Store::open_in_memory().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let maintenance = std::mem::replace(
        &mut gw.maintenance,
        Maintenance::new(
            Store::open_in_memory().unwrap(),
            Vec::new(),
            FilterHandle::default(),
            sync_channel(1).1,
        )
        .unwrap(),
    );
    let flag = stop.clone();
    let handle = thread::spawn(move || maintenance.run(&flag));
    gw.udp(&build_query(1, "ads.example.com", qtype::A));
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    gw.server.take().unwrap().stop();
}

#[test]
fn appareils_du_reseau_enregistres() {
    let upstream = Upstream::start();
    let dir = Dir::new("clients-db");
    let path = dir.0.join("adzero.db");
    let mut gw = gateway("clients", upstream.addr, Store::open(&path).unwrap());
    let admin = Store::open(&path).unwrap();
    let log = adzero_network::discovery::ClientLog::default();
    gw.maintenance.clients = Some(log.clone());
    // Le serveur note ses clients du réseau local (pas la boucle locale des essais).
    assert!(!gw.udp(&build_query(1, "example.org", qtype::A)).is_empty());
    log.note("192.168.1.23".parse().unwrap());
    log.note("192.168.1.23".parse().unwrap());
    let now = adzero_core::time::now();
    gw.maintenance.flush_clients(now).unwrap();
    let clients = admin.network_clients().unwrap();
    assert_eq!(clients.len(), 1, "127.0.0.1 n'est pas un appareil du réseau");
    assert_eq!(
        (clients[0].address.to_string().as_str(), clients[0].queries),
        ("192.168.1.23", 2)
    );
}
