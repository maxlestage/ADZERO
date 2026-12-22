//! Le transport HTTP/1.1 de l'API et du centre de contrôle.
//!
//! Un serveur volontairement petit : en-têtes analysés par `httparse`,
//! corps de taille connue seulement (`Content-Length`, 64 Kio au plus ; un
//! corps découpé est refusé, ce qui ferme la porte aux requêtes ambiguës),
//! connexions persistantes bornées (200 requêtes au plus). Un fil par
//! connexion, 64 connexions au plus.
//!
//! Délais de lecture, tenus par le socket lui-même ([`Timed`], qui règle
//! avant chaque lecture le délai au temps restant) et donc aussi à
//! l'intérieur d'une lecture TLS, qui attend un enregistrement complet :
//! - 15 s au plus pour chaque lecture du socket, attente d'une requête
//!   comprise (une connexion inactive est fermée sans réponse) ;
//! - 15 s pour la poignée de main TLS entière ;
//! - 30 s pour recevoir une requête entière (en-têtes et corps), à partir de
//!   son premier octet : le premier reçu du socket après la requête
//!   précédente (en TLS, un octet chiffré), ou le premier déjà là s'il est
//!   arrivé plus tôt. Passé ce délai, la connexion répond 408 si un début de
//!   requête a été lu, et se ferme sans réponse sinon (en TLS, tant qu'un
//!   enregistrement est inachevé, il n'y a rien à lire).
//!
//! Un client qui envoie un octet de temps en temps ne fait donc pas durer une
//! requête plus de 45 s (15 s d'attente du premier octet, puis 30 s). Les
//! écritures sont bornées à 15 s par appel.
//!
//! Sur le port du centre de contrôle (`serve_control`), une même adresse a
//! 16 connexions au plus : un seul appareil ne peut pas occuper toutes les
//! places. L'API locale (`serve`, 127.0.0.1 ou ::1) n'a pas cette limite,
//! puisque tous ses clients partagent la même adresse.
//!
//! Sur le port du centre de contrôle, le premier octet décide : `0x16`
//! ouvre une session TLS (le centre de contrôle et l'API) ; du texte, c'est
//! du HTTP en clair, qui ne sert que la page d'installation, le profil et
//! le certificat de l'autorité, et renvoie tout le reste vers HTTPS.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use adzero_core::time::now;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::assets::{Asset, Assets};
use crate::certs::{Authority, CertError, SERVER_RENEW_AFTER, is_local_network};
use crate::{Api, MAX_BODY, Request, Response};

const MAX_HEAD: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;
/// Connexions simultanées d'une même adresse, sur le réseau (centre de
/// contrôle) seulement.
const MAX_CONNECTIONS_PER_PEER: usize = 16;
const MAX_REQUESTS_PER_CONNECTION: usize = 200;
/// Délai de chaque lecture, et de la poignée de main TLS entière.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Délai pour recevoir une requête entière, à partir de son premier octet.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// Corps trop grand lu et jeté (pour que le client reçoive la réponse 413)
/// jusqu'à cette taille ; au-delà, la connexion est coupée.
const MAX_DRAIN: usize = 1024 * 1024;

/// D'où vient une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// HTTP sur l'adresse locale (127.0.0.1, ::1).
    Local,
    /// HTTPS sur le réseau local.
    Https,
    /// HTTP en clair sur le port du centre de contrôle : installation seulement.
    Setup,
}

/// Le certificat du serveur, renouvelé en mémoire.
pub(crate) struct Tls {
    authority: Authority,
    ip: IpAddr,
    host: Option<String>,
    current: RwLock<(Arc<ServerConfig>, i64)>,
}

impl Tls {
    pub(crate) fn new(authority: Authority, ip: IpAddr, host: Option<String>) -> Result<Tls, CertError> {
        let issued = now();
        let config = server_config(&authority, ip, host.as_deref(), issued)?;
        Ok(Tls {
            authority,
            ip,
            host,
            current: RwLock::new((config, issued)),
        })
    }

    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }

    fn config(&self) -> Arc<ServerConfig> {
        let at = now();
        {
            let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
            if at - current.1 < SERVER_RENEW_AFTER {
                return current.0.clone();
            }
        }
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        if at - current.1 >= SERVER_RENEW_AFTER
            && let Ok(config) = server_config(&self.authority, self.ip, self.host.as_deref(), at)
        {
            *current = (config, at);
        }
        current.0.clone()
    }
}

fn server_config(
    authority: &Authority,
    ip: IpAddr,
    host: Option<&str>,
    at: i64,
) -> Result<Arc<ServerConfig>, CertError> {
    let (chain, key) = authority.issue_server(ip, host, at)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Ce que partagent les connexions.
pub(crate) struct Shared {
    pub(crate) api: Mutex<Api>,
    pub(crate) assets: Arc<Assets>,
    pub(crate) tls: Option<Tls>,
    /// L'adresse publiée du centre de contrôle (`https://…`).
    pub(crate) origin: Option<String>,
}

/// Les connexions en cours, au total et par adresse.
#[derive(Default)]
struct Connections {
    total: usize,
    per_peer: HashMap<IpAddr, usize>,
}

/// Places d'une même adresse : 16 sur le réseau (centre de contrôle),
/// toutes en local, où les clients partagent l'adresse 127.0.0.1 ou ::1.
fn per_peer_limit(shared: &Shared) -> usize {
    if shared.tls.is_some() {
        MAX_CONNECTIONS_PER_PEER
    } else {
        MAX_CONNECTIONS
    }
}

/// Boucle d'acceptation, jusqu'à `stop`.
pub(crate) fn accept_loop(listener: TcpListener, shared: Arc<Shared>, stop: Arc<AtomicBool>) {
    let active = Arc::new(Mutex::new(Connections::default()));
    let per_peer = per_peer_limit(&shared);
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let guard = if peer_allowed(&shared, peer) {
                    Active::take(&active, peer.ip().to_canonical(), per_peer)
                } else {
                    None
                };
                let Some(guard) = guard else {
                    drop(stream);
                    continue;
                };
                let shared = shared.clone();
                let spawned = thread::Builder::new()
                    .name("adzero-http".to_owned())
                    .spawn(move || {
                        let _guard = guard;
                        connection(&shared, stream);
                    });
                if spawned.is_err() {
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(100)),
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Une place de connexion, rendue à la fin de la connexion.
struct Active {
    connections: Arc<Mutex<Connections>>,
    peer: IpAddr,
}

impl Active {
    /// Prend une place pour `peer`, s'il en reste : au total, et pour lui
    /// (`per_peer` au plus).
    fn take(connections: &Arc<Mutex<Connections>>, peer: IpAddr, per_peer: usize) -> Option<Active> {
        let mut state = connections.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = state.per_peer.get(&peer).copied().unwrap_or(0);
        if state.total >= MAX_CONNECTIONS || mine >= per_peer {
            return None;
        }
        state.total += 1;
        state.per_peer.insert(peer, mine + 1);
        Some(Active {
            connections: connections.clone(),
            peer,
        })
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        let mut state = self.connections.lock().unwrap_or_else(PoisonError::into_inner);
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_peer.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_peer.remove(&self.peer);
            }
        }
    }
}

/// Un socket dont les lectures s'arrêtent à une échéance, même octet par
/// octet : celle de la poignée de main TLS, puis celle de chaque requête,
/// armée par le premier octet reçu pour elle. Le délai de lecture est réglé
/// avant chaque lecture au temps qui reste ; une lecture TLS, qui boucle sur
/// le socket jusqu'à un enregistrement complet, est donc bornée elle aussi.
struct Timed {
    sock: TcpStream,
    /// Temps accordé à une requête, à partir de son premier octet.
    window: Duration,
    /// L'échéance en cours, s'il y en a une.
    deadline: Option<Instant>,
}

impl Timed {
    fn new(sock: TcpStream, window: Duration) -> Timed {
        Timed {
            sock,
            window,
            deadline: None,
        }
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = match self.deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                left.min(TIMEOUT)
            }
            None => TIMEOUT,
        };
        self.sock.set_read_timeout(Some(timeout))?;
        match self.sock.read(buf) {
            Ok(n) => {
                if n > 0 && self.deadline.is_none() {
                    // Premier octet d'une requête : son échéance part d'ici.
                    self.deadline = Some(Instant::now() + self.window);
                }
                Ok(n)
            }
            // Délai de lecture écoulé (`WouldBlock` sous Linux).
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::ErrorKind::TimedOut.into()),
            Err(e) => Err(e),
        }
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// L'échéance d'une requête, tenue par le flux qui la porte.
pub(crate) trait Deadline {
    /// Une nouvelle requête est attendue : pas d'échéance avant son premier
    /// octet.
    fn next_request(&mut self) {}

    /// Un premier octet de la requête est lu (il a pu arriver plus tôt, avec
    /// la requête précédente ou la poignée de main) : son échéance part
    /// d'ici, si elle ne court pas déjà.
    fn request_started(&mut self) {}
}

impl Deadline for Timed {
    fn next_request(&mut self) {
        self.deadline = None;
    }

    fn request_started(&mut self) {
        let window = self.window;
        self.deadline.get_or_insert_with(|| Instant::now() + window);
    }
}

impl Deadline for StreamOwned<ServerConnection, Timed> {
    fn next_request(&mut self) {
        self.sock.next_request();
    }

    fn request_started(&mut self) {
        self.sock.request_started();
    }
}

impl Deadline for Memory<'_> {}

/// Sur le réseau, seuls les appareils du réseau local sont servis.
fn peer_allowed(shared: &Shared, peer: SocketAddr) -> bool {
    shared.tls.is_none() || is_local_network(peer.ip()) || peer.ip().to_canonical().is_loopback()
}

fn connection(shared: &Shared, stream: TcpStream) {
    connection_within(shared, stream, REQUEST_DEADLINE);
}

/// Sert une connexion ; chaque requête doit arriver entière en `window`.
fn connection_within(shared: &Shared, stream: TcpStream, window: Duration) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(TIMEOUT)).is_err()
    {
        return;
    }
    let _ = stream.set_nodelay(true);
    let Some(tls) = &shared.tls else {
        serve_stream(shared, Scheme::Local, &mut Timed::new(stream, window));
        return;
    };
    let mut first = [0u8; 1];
    match stream.peek(&mut first) {
        Ok(1) if first[0] == 0x16 => {
            let Ok(mut conn) = ServerConnection::new(tls.config()) else {
                return;
            };
            let mut sock = Timed::new(stream, window);
            sock.deadline = Some(Instant::now() + TIMEOUT);
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            let mut tls_stream = StreamOwned::new(conn, sock);
            serve_stream(shared, Scheme::Https, &mut tls_stream);
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.conn.complete_io(&mut tls_stream.sock);
        }
        Ok(1) => serve_stream(shared, Scheme::Setup, &mut Timed::new(stream, window)),
        _ => {}
    }
}

/// Une requête lue.
pub(crate) struct Incoming {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) authorization: Option<String>,
    pub(crate) body: Vec<u8>,
    keep_alive: bool,
}

/// Une réponse à écrire.
pub(crate) struct Outgoing {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
    close: bool,
}

impl Outgoing {
    pub(crate) fn new(status: u16, content_type: &str, body: Vec<u8>) -> Outgoing {
        Outgoing {
            status,
            headers: vec![
                ("Content-Type", content_type.to_owned()),
                ("X-Content-Type-Options", "nosniff".to_owned()),
                ("Referrer-Policy", "no-referrer".to_owned()),
            ],
            body,
            close: false,
        }
    }

    pub(crate) fn json(response: &Response) -> Outgoing {
        let mut out = Outgoing::new(
            response.status,
            "application/json; charset=utf-8",
            serde_json::to_vec(&response.body).unwrap_or_default(),
        );
        out.headers.push(("Cache-Control", "no-store".to_owned()));
        out
    }

    pub(crate) fn header(mut self, name: &'static str, value: impl Into<String>) -> Outgoing {
        self.headers.push((name, value.into()));
        self
    }

    fn closing(mut self) -> Outgoing {
        self.close = true;
        self
    }
}

enum ReadError {
    /// Rien reçu (connexion fermée ou inactive) : fermer sans répondre.
    Closed,
    /// Requête refusée : répondre puis fermer.
    Reject(u16, &'static str),
}

/// Un flux en mémoire : lit `input`, garde ce qui est écrit.
pub(crate) struct Memory<'a> {
    input: &'a [u8],
    pub(crate) output: Vec<u8>,
}

impl<'a> Memory<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Memory<'a> {
        Memory {
            input,
            output: Vec::new(),
        }
    }
}

impl Read for Memory<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Memory<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sert les requêtes d'une connexion jusqu'à sa fin.
pub(crate) fn serve_stream<S: Read + Write + Deadline>(shared: &Shared, scheme: Scheme, stream: &mut S) {
    let mut buf = Vec::with_capacity(4096);
    for served in 1..=MAX_REQUESTS_PER_CONNECTION {
        stream.next_request();
        let incoming = match read_request(stream, &mut buf) {
            Ok(incoming) => incoming,
            Err(ReadError::Closed) => return,
            Err(ReadError::Reject(status, message)) => {
                let out = Outgoing::json(&Response::error(status, message)).closing();
                let _ = write_response(stream, &out, false);
                return;
            }
        };
        let head_only = incoming.method == "HEAD";
        let mut out = crate::serve_request(shared, scheme, &incoming);
        if !incoming.keep_alive || served == MAX_REQUESTS_PER_CONNECTION {
            out.close = true;
        }
        if write_response(stream, &out, head_only).is_err() || out.close {
            return;
        }
    }
}

fn read_more<S: Read>(stream: &mut S, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut chunk = [0u8; 8192];
    let n = stream.read(&mut chunk)?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

fn read_request<S: Read + Deadline>(stream: &mut S, buf: &mut Vec<u8>) -> Result<Incoming, ReadError> {
    read_request_within(stream, buf, REQUEST_DEADLINE)
}

/// Le temps écoulé depuis le premier octet de la requête dépasse-t-il
/// `deadline` ?
fn late(started: Option<Instant>, deadline: Duration) -> bool {
    started.is_some_and(|at| at.elapsed() > deadline)
}

/// Lit une requête, qui doit arriver entière en `deadline` à partir de son
/// premier octet (l'attente de ce premier octet est bornée par le délai de
/// lecture). Contrôlé ici entre deux lectures ; sur une connexion, [`Timed`]
/// le tient aussi à l'intérieur de chaque lecture.
fn read_request_within<S: Read + Deadline>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    deadline: Duration,
) -> Result<Incoming, ReadError> {
    let mut started = (!buf.is_empty()).then(Instant::now);
    if started.is_some() {
        stream.request_started();
    }
    loop {
        if !buf.is_empty() {
            let mut headers = [httparse::EMPTY_HEADER; 48];
            let mut request = httparse::Request::new(&mut headers);
            match request.parse(buf) {
                Ok(httparse::Status::Complete(len)) => {
                    let head = parse_head(&request)?;
                    buf.drain(..len);
                    return read_body(stream, buf, head, started.unwrap_or_else(Instant::now), deadline);
                }
                Ok(httparse::Status::Partial) => {}
                Err(httparse::Error::TooManyHeaders) => {
                    return Err(ReadError::Reject(431, "trop d'en-têtes"));
                }
                Err(_) => return Err(ReadError::Reject(400, "requête HTTP invalide")),
            }
        }
        if buf.len() >= MAX_HEAD {
            return Err(ReadError::Reject(431, "en-têtes trop grands"));
        }
        if late(started, deadline) {
            return Err(ReadError::Reject(408, "requête trop lente"));
        }
        match read_more(stream, buf) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(_) => {
                started.get_or_insert_with(Instant::now);
                stream.request_started();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) if buf.is_empty() => return Err(ReadError::Closed),
            Err(_) => return Err(ReadError::Reject(408, "requête trop lente")),
        }
    }
}

struct Head {
    method: String,
    target: String,
    authorization: Option<String>,
    length: usize,
    keep_alive: bool,
}

fn parse_head(request: &httparse::Request<'_, '_>) -> Result<Head, ReadError> {
    let method = request.method.unwrap_or_default().to_owned();
    let target = request.path.unwrap_or_default().to_owned();
    let http11 = request.version == Some(1);
    let mut length: Option<usize> = None;
    let mut authorization = None;
    let mut close = !http11;
    for header in request.headers.iter() {
        let value =
            std::str::from_utf8(header.value).map_err(|_| ReadError::Reject(400, "en-tête illisible"))?;
        if header.name.eq_ignore_ascii_case("content-length") {
            let n: usize = value
                .trim()
                .parse()
                .map_err(|_| ReadError::Reject(400, "Content-Length invalide"))?;
            if length.is_some_and(|previous| previous != n) {
                return Err(ReadError::Reject(400, "Content-Length contradictoires"));
            }
            length = Some(n);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ReadError::Reject(
                501,
                "corps découpé non pris en charge : utiliser Content-Length",
            ));
        } else if header.name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.to_owned());
        } else if header.name.eq_ignore_ascii_case("connection") {
            let value = value.to_ascii_lowercase();
            if value.contains("close") {
                close = true;
            } else if value.contains("keep-alive") {
                close = false;
            }
        }
    }
    if !target.starts_with('/') {
        return Err(ReadError::Reject(400, "chemin de requête invalide"));
    }
    Ok(Head {
        method,
        target,
        authorization,
        length: length.unwrap_or(0),
        keep_alive: !close,
    })
}

fn read_body<S: Read>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    head: Head,
    started: Instant,
    deadline: Duration,
) -> Result<Incoming, ReadError> {
    let started = Some(started);
    if head.length > MAX_BODY {
        // Lire et jeter le corps pour que le client voie la réponse.
        if head.length <= MAX_DRAIN {
            while buf.len() < head.length && !late(started, deadline) {
                match read_more(stream, buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        return Err(ReadError::Reject(413, "corps de requête trop grand"));
    }
    while buf.len() < head.length {
        if late(started, deadline) {
            return Err(ReadError::Reject(408, "corps de requête trop lent"));
        }
        match read_more(stream, buf) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadError::Reject(408, "corps de requête trop lent")),
        }
    }
    let body: Vec<u8> = buf.drain(..head.length).collect();
    Ok(Incoming {
        method: head.method,
        target: head.target,
        authorization: head.authorization,
        body,
        keep_alive: head.keep_alive,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn write_response<S: Write>(stream: &mut S, out: &Outgoing, head_only: bool) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", out.status, reason(out.status));
    for (name, value) in &out.headers {
        // Une valeur ne peut pas ouvrir un nouvel en-tête.
        if value.contains(['\r', '\n']) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", out.body.len()));
    head.push_str(if out.close {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });
    let mut bytes = head.into_bytes();
    if !head_only {
        bytes.extend_from_slice(&out.body);
    }
    stream.write_all(&bytes)?;
    stream.flush()
}

/// Une ressource statique.
pub(crate) fn asset(asset: &Asset, csp: Option<&str>) -> Outgoing {
    let mut out =
        Outgoing::new(200, asset.content_type, asset.body.to_vec()).header("Cache-Control", "no-cache");
    if let Some(csp) = csp {
        out = out
            .header("Content-Security-Policy", csp)
            .header("X-Frame-Options", "DENY");
    }
    out
}

/// La requête du traitement pour une requête reçue.
pub(crate) fn api_request<'a>(incoming: &'a Incoming, path: &'a str, query: &'a str) -> Request<'a> {
    Request {
        method: &incoming.method,
        path,
        query,
        authorization: incoming.authorization.as_deref(),
        body: &incoming.body,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Un client qui envoie un octet à la fois, sans jamais finir.
    struct Trickle {
        sent: usize,
    }

    impl Deadline for Trickle {}
    impl Deadline for &[u8] {}

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            const START: &[u8] = b"GET / HTTP/1.1\r\nX-Lent: ";
            thread::sleep(Duration::from_millis(5));
            buf[0] = START.get(self.sent).copied().unwrap_or(b'a');
            self.sent += 1;
            Ok(1)
        }
    }

    /// Un octet de temps en temps ne garde pas la connexion : la requête
    /// entière a une échéance, pas seulement chaque lecture.
    #[test]
    fn une_requete_au_compte_gouttes_est_coupee() {
        let begin = Instant::now();
        let mut buf = Vec::new();
        let result = read_request_within(&mut Trickle { sent: 0 }, &mut buf, Duration::from_millis(200));
        assert!(matches!(result, Err(ReadError::Reject(408, _))));
        assert!(begin.elapsed() < Duration::from_secs(5), "{:?}", begin.elapsed());
        assert!(buf.len() < MAX_HEAD);

        // Même échéance pour le corps.
        let head = Head {
            method: "POST".to_owned(),
            target: "/".to_owned(),
            authorization: None,
            length: MAX_BODY,
            keep_alive: true,
        };
        let begin = Instant::now();
        let result = read_body(
            &mut Trickle { sent: 100 },
            &mut Vec::new(),
            head,
            Instant::now(),
            Duration::from_millis(200),
        );
        assert!(matches!(result, Err(ReadError::Reject(408, _))));
        assert!(begin.elapsed() < Duration::from_secs(5));
    }

    /// Une requête complète passe, même lue en plusieurs fois.
    #[test]
    fn une_requete_normale_passe() {
        let mut input: &[u8] = b"POST /api/v1/x HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
        let incoming = read_request_within(&mut input, &mut Vec::new(), REQUEST_DEADLINE)
            .ok()
            .unwrap();
        assert_eq!(incoming.method, "POST");
        assert_eq!(incoming.body, b"{}");
    }

    /// La poignée de main TLS a une échéance, même si le client envoie un
    /// octet de temps en temps.
    #[test]
    fn la_poignee_de_main_a_une_echeance() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let sender = thread::spawn(move || {
            for _ in 0..100 {
                if client.write_all(&[0x16]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let mut timed = Timed::new(server, REQUEST_DEADLINE);
        timed.deadline = Some(Instant::now() + Duration::from_millis(200));
        let begin = Instant::now();
        let mut byte = [0u8; 1];
        let error = loop {
            match timed.read(&mut byte) {
                Ok(0) => panic!("connexion fermée par le client"),
                Ok(_) => {}
                Err(e) => break e,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(begin.elapsed() < Duration::from_secs(1), "{:?}", begin.elapsed());
        drop(timed);
        sender.join().unwrap();
    }

    /// Sur le réseau, une adresse ne prend pas toutes les places.
    #[test]
    fn places_par_adresse() {
        let connections = Arc::new(Mutex::new(Connections::default()));
        let greedy: IpAddr = "192.168.1.66".parse().unwrap();
        let limit = MAX_CONNECTIONS_PER_PEER;
        let mut taken: Vec<Active> = (0..limit)
            .map(|_| Active::take(&connections, greedy, limit).unwrap())
            .collect();
        assert!(
            Active::take(&connections, greedy, limit).is_none(),
            "une adresse au-delà de sa part"
        );
        let other = Active::take(&connections, "192.168.1.20".parse().unwrap(), limit);
        assert!(other.is_some(), "un autre appareil doit garder sa place");
        // Une place rendue se reprend.
        taken.pop();
        assert!(Active::take(&connections, greedy, limit).is_some());
        drop(taken);
        drop(other);
        let state = connections.lock().unwrap();
        assert_eq!(state.total, 0);
        assert!(state.per_peer.is_empty());
    }

    fn shared(tls: Option<Tls>) -> Shared {
        let store = adzero_storage::Store::open_in_memory().unwrap();
        Shared {
            api: Mutex::new(Api::new(store, adzero_compatibility::Matrix::builtin(), None).unwrap()),
            assets: Arc::new(Assets::new()),
            tls,
            origin: None,
        }
    }

    fn authority(name: &str) -> Authority {
        let dir = std::env::temp_dir().join(format!("adzero-http-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Authority::load_or_create(&dir, now()).unwrap()
    }

    /// La limite par adresse ne vaut que sur le réseau : l'API locale, où
    /// tous les clients partagent 127.0.0.1, garde toutes ses places.
    #[test]
    fn limite_par_adresse_sur_le_reseau_seulement() {
        assert_eq!(per_peer_limit(&shared(None)), MAX_CONNECTIONS);
        let published: IpAddr = "192.168.77.1".parse().unwrap();
        let tls = Tls::new(authority("limite"), published, None).unwrap();
        assert_eq!(per_peer_limit(&shared(Some(tls))), MAX_CONNECTIONS_PER_PEER);

        let connections = Arc::new(Mutex::new(Connections::default()));
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let taken: Vec<Active> = (0..MAX_CONNECTIONS)
            .map(|_| Active::take(&connections, local, MAX_CONNECTIONS).unwrap())
            .collect();
        assert!(Active::take(&connections, local, MAX_CONNECTIONS).is_none());
        drop(taken);
    }

    /// Envoie une requête en HTTPS à un serveur dont l'échéance par requête
    /// est de 500 ms : `first` dans un premier enregistrement TLS (s'il
    /// n'est pas vide), puis `rest` dans un second, octet par octet, 100 ms
    /// par octet. Rend la durée de la connexion côté serveur et la réponse
    /// déchiffrée.
    fn trickle_tls(name: &str, first: &[u8], rest: &[u8]) -> (Duration, String) {
        use rustls::pki_types::{CertificateDer, ServerName};
        use rustls::{ClientConfig, ClientConnection, RootCertStore};

        let authority = authority(name);
        let ca = authority.der().to_vec();
        let published: IpAddr = "192.168.77.1".parse().unwrap();
        let shared = Arc::new(shared(Some(Tls::new(authority, published, None).unwrap())));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let begin = Instant::now();
            connection_within(&shared, stream, Duration::from_millis(500));
            begin.elapsed()
        });

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca)).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut conn =
            ClientConnection::new(Arc::new(config), ServerName::IpAddress(published.into())).unwrap();
        let mut sock = TcpStream::connect(addr).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut sock).unwrap();
        }
        if !first.is_empty() {
            conn.writer().write_all(first).unwrap();
            conn.complete_io(&mut sock).unwrap();
        }
        conn.writer().write_all(rest).unwrap();
        let mut record = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut record).unwrap();
        }
        // Bien plus long que l'échéance, au compte-gouttes.
        assert!(record.len() > 40);

        // Ce que répond le serveur, lu au fil de l'eau.
        let reader = {
            let mut sock = sock.try_clone().unwrap();
            thread::spawn(move || {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = sock.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                raw
            })
        };
        // Envoyé jusqu'au bout, ou jusqu'à ce que le serveur lâche.
        for byte in &record {
            if server.is_finished() || sock.write_all(&[*byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let elapsed = server.join().unwrap();
        let _ = sock.shutdown(std::net::Shutdown::Both);
        let raw = reader.join().unwrap();

        let mut input: &[u8] = &raw;
        while !input.is_empty() {
            if conn.read_tls(&mut input).is_err() || conn.process_new_packets().is_err() {
                break;
            }
        }
        let mut plain = Vec::new();
        let _ = conn.reader().read_to_end(&mut plain);
        (elapsed, String::from_utf8_lossy(&plain).into_owned())
    }

    /// En HTTPS aussi, une requête envoyée au compte-gouttes est coupée à
    /// son échéance, même au milieu d'un enregistrement TLS : la lecture
    /// rustls, qui attend l'enregistrement entier, ne la prolonge pas.
    #[test]
    fn une_requete_tls_au_compte_gouttes_est_coupee() {
        // Un début de requête lu, la suite au compte-gouttes : 408.
        let (elapsed, answer) = trickle_tls(
            "compte-gouttes",
            b"G",
            b"ET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(elapsed < Duration::from_secs(3), "connexion gardée {elapsed:?}");
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");

        // Rien de lisible encore (un seul enregistrement, inachevé) : la
        // connexion est fermée sans réponse.
        let (elapsed, answer) = trickle_tls(
            "compte-gouttes-entier",
            b"",
            b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(elapsed < Duration::from_secs(3), "connexion gardée {elapsed:?}");
        assert!(answer.is_empty(), "{answer}");
    }
}
