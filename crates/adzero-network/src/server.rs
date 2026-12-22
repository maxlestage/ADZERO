//! Le serveur DNS : UDP et TCP sur le même port, transmission au résolveur
//! amont, réponses de blocage.
//!
//! Le serveur n'utilise que la bibliothèque standard : un fil de réception
//! UDP, un groupe de fils de transmission, un fil d'écoute TCP et un fil par
//! connexion TCP (nombre borné). Pour un réseau domestique, c'est léger et
//! prévisible.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use adzero_core::time::now;
use adzero_dns::{is_response_to, servfail};
use adzero_storage::DetectionRecord;

use crate::filter::{Evaluation, FilterHandle};

/// Intervalle auquel les fils vérifient la demande d'arrêt.
const POLL: Duration = Duration::from_millis(100);
/// Taille maximale d'un message DNS.
const MAX_MESSAGE: usize = 65_535;
/// Requêtes UDP en attente de transmission au-delà desquelles on répond SERVFAIL.
const QUEUE: usize = 1024;
/// Inactivité au bout de laquelle une connexion TCP cliente est fermée.
const TCP_IDLE: Duration = Duration::from_secs(10);

/// Délai d'attente d'une réponse amont par défaut.
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration du serveur.
#[derive(Debug, Clone)]
pub struct Config {
    /// Adresse d'écoute, UDP et TCP (par exemple `0.0.0.0:53`).
    pub listen: SocketAddr,
    /// Résolveur amont (par exemple le routeur, `192.168.1.1:53`).
    pub upstream: SocketAddr,
    /// Délai d'attente d'une réponse amont.
    pub timeout: Duration,
    /// Nombre de fils de transmission UDP.
    pub workers: usize,
    /// Nombre maximal de connexions TCP simultanées.
    pub max_tcp: usize,
    /// Les appareils du réseau local qui interrogent le serveur.
    pub clients: crate::discovery::ClientLog,
}

impl Config {
    /// Une configuration avec les valeurs par défaut : délai de 2 s, 16 fils,
    /// 64 connexions TCP.
    pub fn new(listen: SocketAddr, upstream: SocketAddr) -> Config {
        Config {
            listen,
            upstream,
            timeout: DEFAULT_TIMEOUT,
            workers: 16,
            max_tcp: 64,
            clients: crate::discovery::ClientLog::default(),
        }
    }
}

/// Le serveur en marche.
pub struct Server {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

struct Shared {
    config: Config,
    filter: FilterHandle,
    records: SyncSender<DetectionRecord>,
    stop: Arc<AtomicBool>,
}

impl Shared {
    /// Enregistre une détection sans jamais ralentir le DNS : si la file est
    /// pleine, la détection est perdue, la requête ne l'est pas.
    fn record(&self, record: DetectionRecord) {
        let _ = self.records.try_send(record);
    }
}

impl Server {
    /// Démarre le serveur. `records` reçoit les détections à enregistrer.
    ///
    /// UDP et TCP écoutent sur le même port ; avec le port 0, le système en
    /// choisit un (utile aux tests).
    pub fn start(
        config: Config,
        filter: FilterHandle,
        records: SyncSender<DetectionRecord>,
    ) -> io::Result<Server> {
        let (udp, tcp) = bind_pair(config.listen)?;
        udp.set_read_timeout(Some(POLL))?;
        let udp_addr = udp.local_addr()?;
        tcp.set_nonblocking(true)?;
        let tcp_addr = tcp.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Shared {
            config,
            filter,
            records,
            stop: stop.clone(),
        });
        let (jobs, queue) = sync_channel::<(Vec<u8>, SocketAddr)>(QUEUE);
        let queue = Arc::new(Mutex::new(queue));

        let mut threads = Vec::new();
        for i in 0..shared.config.workers.max(1) {
            let (shared, queue, socket) = (shared.clone(), queue.clone(), udp.try_clone()?);
            threads.push(spawn(format!("adzero-dns-{i}"), move || {
                udp_worker(&shared, &queue, &socket)
            })?);
        }
        {
            let shared = shared.clone();
            threads.push(spawn("adzero-dns-udp".to_owned(), move || {
                udp_receiver(&shared, &udp, &jobs)
            })?);
        }
        threads.push(spawn("adzero-dns-tcp".to_owned(), move || {
            tcp_listener(&shared, &tcp)
        })?);

        Ok(Server {
            udp_addr,
            tcp_addr,
            stop,
            threads,
        })
    }

    /// L'adresse UDP effective.
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// L'adresse TCP effective.
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Arrête le serveur et attend la fin de ses fils.
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

fn spawn(name: String, f: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name).spawn(f)
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

// ---- UDP -----------------------------------------------------------------

fn udp_receiver(shared: &Shared, socket: &UdpSocket, jobs: &SyncSender<(Vec<u8>, SocketAddr)>) {
    let mut buf = vec![0u8; MAX_MESSAGE];
    while !shared.stop.load(Ordering::Relaxed) {
        let (len, client) = match socket.recv_from(&mut buf) {
            Ok(received) => received,
            Err(e) if is_timeout(&e) => continue,
            // Erreur passagère (ICMP « port inaccessible » sous Windows...) : on continue.
            Err(_) => continue,
        };
        let packet = &buf[..len];
        shared.config.clients.note(client.ip());
        match shared.filter.get().evaluate(packet, client.ip(), now()) {
            Evaluation::Block { response, record } => {
                let _ = socket.send_to(&response, client);
                shared.record(record);
            }
            evaluation => {
                if let Evaluation::ForwardAndRecord(record) = evaluation {
                    shared.record(record);
                }
                if let Err(TrySendError::Full(_)) = jobs.try_send((packet.to_vec(), client)) {
                    // Saturé : le client réessaiera.
                    if let Some(reply) = servfail(packet) {
                        let _ = socket.send_to(&reply, client);
                    }
                }
            }
        }
    }
}

fn udp_worker(shared: &Shared, queue: &Mutex<Receiver<(Vec<u8>, SocketAddr)>>, socket: &UdpSocket) {
    let mut upstream = None;
    let mut buf = vec![0u8; MAX_MESSAGE];
    while !shared.stop.load(Ordering::Relaxed) {
        let job = queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(POLL);
        let (packet, client) = match job {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let reply =
            forward_udp(&mut upstream, &shared.config, &packet, &mut buf).or_else(|| servfail(&packet));
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, client);
        }
    }
}

/// Transmet `packet` au résolveur amont et attend la réponse correspondante.
/// La socket amont est gardée d'une requête à l'autre ; les réponses tardives
/// à une requête précédente sont ignorées.
fn forward_udp(
    upstream: &mut Option<UdpSocket>,
    config: &Config,
    packet: &[u8],
    buf: &mut [u8],
) -> Option<Vec<u8>> {
    if upstream.is_none() {
        let local: IpAddr = if config.upstream.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind((local, 0)).ok()?;
        socket.connect(config.upstream).ok()?;
        *upstream = Some(socket);
    }
    let socket = upstream.as_ref()?;
    if socket.send(packet).is_err() {
        *upstream = None;
        return None;
    }
    let deadline = Instant::now() + config.timeout;
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())?;
        socket.set_read_timeout(Some(left)).ok()?;
        match socket.recv(buf) {
            Ok(len) if is_response_to(&buf[..len], packet) => return Some(buf[..len].to_vec()),
            Ok(_) => continue,
            Err(e) if is_timeout(&e) => return None,
            Err(_) => {
                *upstream = None;
                return None;
            }
        }
    }
}

// ---- TCP -----------------------------------------------------------------

fn tcp_listener(shared: &Arc<Shared>, listener: &TcpListener) {
    let active = Arc::new(AtomicUsize::new(0));
    while !shared.stop.load(Ordering::Relaxed) {
        let (stream, client) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(e) if is_timeout(&e) => {
                thread::sleep(POLL / 2);
                continue;
            }
            Err(_) => continue,
        };
        let Some(slot) = Slot::acquire(&active, shared.config.max_tcp) else {
            continue; // connexion refusée : le client réessaiera
        };
        let shared = shared.clone();
        let spawned = spawn("adzero-dns-tcp-conn".to_owned(), move || {
            let _slot = slot;
            let _ = tcp_connection(&shared, stream, client.ip());
        });
        if spawned.is_err() {
            // Le fil n'a pas démarré : la connexion est abandonnée, et la
            // place rendue avec la fermeture détruite sans avoir tourné.
            thread::sleep(POLL);
        }
    }
}

/// Une place parmi les connexions TCP simultanées, rendue quand elle est
/// détruite : à la fin de la connexion, si son fil panique, ou si le fil n'a
/// jamais démarré (sa fermeture est alors détruite sans avoir tourné).
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// Une place, s'il en reste une sur `max`.
    fn acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
        if active.fetch_add(1, Ordering::SeqCst) >= max {
            active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(active.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn tcp_connection(shared: &Shared, mut stream: TcpStream, client: IpAddr) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(shared.config.timeout))?;
    let mut idle = Instant::now();
    while !shared.stop.load(Ordering::Relaxed) {
        // Attendre un message sans rien consommer, pour pouvoir vérifier
        // l'arrêt ; puis le lire en entier avec le délai normal.
        stream.set_read_timeout(Some(POLL))?;
        match stream.peek(&mut [0u8; 1]) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(e) if is_timeout(&e) => {
                if idle.elapsed() > TCP_IDLE {
                    return Ok(());
                }
                continue;
            }
            Err(e) => return Err(e),
        }
        stream.set_read_timeout(Some(shared.config.timeout))?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut packet = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut packet)?;

        shared.config.clients.note(client);
        let reply = match shared.filter.get().evaluate(&packet, client, now()) {
            Evaluation::Block { response, record } => {
                shared.record(record);
                Some(response)
            }
            evaluation => {
                if let Evaluation::ForwardAndRecord(record) = evaluation {
                    shared.record(record);
                }
                forward_tcp(&shared.config, &packet)
                    .ok()
                    .or_else(|| servfail(&packet))
            }
        };
        if let Some(reply) = reply {
            write_message(&mut stream, &reply)?;
        }
        idle = Instant::now();
    }
    Ok(())
}

fn forward_tcp(config: &Config, packet: &[u8]) -> io::Result<Vec<u8>> {
    let mut upstream = TcpStream::connect_timeout(&config.upstream, config.timeout)?;
    upstream.set_read_timeout(Some(config.timeout))?;
    upstream.set_write_timeout(Some(config.timeout))?;
    write_message(&mut upstream, packet)?;
    let mut len = [0u8; 2];
    upstream.read_exact(&mut len)?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    upstream.read_exact(&mut reply)?;
    if is_response_to(&reply, packet) {
        Ok(reply)
    } else {
        Err(io::Error::new(ErrorKind::InvalidData, "réponse amont inattendue"))
    }
}

fn write_message(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let len = u16::try_from(message.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "message trop long"))?;
    let mut framed = Vec::with_capacity(message.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed)
}

/// Ouvre UDP et TCP sur le même port. Avec le port 0, le système choisit le
/// port UDP, qui peut être déjà pris en TCP : on réessaie avec un autre.
fn bind_pair(listen: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
    let attempts = if listen.port() == 0 { 32 } else { 1 };
    let mut last = None;
    for _ in 0..attempts {
        let udp = UdpSocket::bind(listen)?;
        match TcpListener::bind(udp.local_addr()?) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrInUse)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn places_tcp_rendues_meme_sans_fil() {
        let active = Arc::new(AtomicUsize::new(0));
        let first = Slot::acquire(&active, 2).unwrap();
        let second = Slot::acquire(&active, 2).unwrap();
        assert!(Slot::acquire(&active, 2).is_none(), "plus de place");
        assert_eq!(active.load(Ordering::SeqCst), 2);

        // Le fil n'a pas pu démarrer : sa fermeture est détruite sans avoir
        // tourné, la place est rendue.
        let never_run = move || {
            let _slot = first;
        };
        drop(never_run);
        assert_eq!(active.load(Ordering::SeqCst), 1);

        // Une connexion qui panique rend aussi sa place.
        let panicked = thread::spawn(move || {
            let _slot = second;
            panic!("connexion interrompue");
        })
        .join();
        assert!(panicked.is_err());
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(Slot::acquire(&active, 2).is_some());
    }
}
