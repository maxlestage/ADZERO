//! Le transport HTTP/1.1 de l'API et du centre de contrôle.
//!
//! Un serveur volontairement petit : en-têtes analysés par `httparse`,
//! corps de taille connue seulement (`Content-Length`, 64 Kio au plus ; un
//! corps découpé est refusé, ce qui ferme la porte aux requêtes ambiguës),
//! connexions persistantes bornées, délais partout. Un fil par connexion,
//! 64 connexions au plus.
//!
//! Sur le port du centre de contrôle, le premier octet décide : `0x16`
//! ouvre une session TLS (le centre de contrôle et l'API) ; du texte, c'est
//! du HTTP en clair, qui ne sert que la page d'installation, le profil et
//! le certificat de l'autorité, et renvoie tout le reste vers HTTPS.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::Duration;

use adzero_core::time::now;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::assets::{Asset, Assets};
use crate::certs::{Authority, CertError, SERVER_RENEW_AFTER, is_local_network};
use crate::{Api, MAX_BODY, Request, Response};

const MAX_HEAD: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_REQUESTS_PER_CONNECTION: usize = 200;
const TIMEOUT: Duration = Duration::from_secs(15);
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

/// Boucle d'acceptation, jusqu'à `stop`.
pub(crate) fn accept_loop(listener: TcpListener, shared: Arc<Shared>, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if !peer_allowed(&shared, peer) || active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let shared = shared.clone();
                let guard = Active(active.clone());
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

struct Active(Arc<AtomicUsize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Sur le réseau, seuls les appareils du réseau local sont servis.
fn peer_allowed(shared: &Shared, peer: SocketAddr) -> bool {
    shared.tls.is_none() || is_local_network(peer.ip()) || peer.ip().to_canonical().is_loopback()
}

fn connection(shared: &Shared, stream: TcpStream) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(TIMEOUT)).is_err()
    {
        return;
    }
    let _ = stream.set_nodelay(true);
    let Some(tls) = &shared.tls else {
        let mut stream = stream;
        serve_stream(shared, Scheme::Local, &mut stream);
        return;
    };
    let mut first = [0u8; 1];
    match stream.peek(&mut first) {
        Ok(1) if first[0] == 0x16 => {
            let Ok(conn) = ServerConnection::new(tls.config()) else {
                return;
            };
            let mut tls_stream = StreamOwned::new(conn, stream);
            serve_stream(shared, Scheme::Https, &mut tls_stream);
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.conn.complete_io(&mut tls_stream.sock);
        }
        Ok(1) => {
            let mut stream = stream;
            serve_stream(shared, Scheme::Setup, &mut stream);
        }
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
pub(crate) fn serve_stream<S: Read + Write>(shared: &Shared, scheme: Scheme, stream: &mut S) {
    let mut buf = Vec::with_capacity(4096);
    for served in 1..=MAX_REQUESTS_PER_CONNECTION {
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

fn read_request<S: Read>(stream: &mut S, buf: &mut Vec<u8>) -> Result<Incoming, ReadError> {
    loop {
        if !buf.is_empty() {
            let mut headers = [httparse::EMPTY_HEADER; 48];
            let mut request = httparse::Request::new(&mut headers);
            match request.parse(buf) {
                Ok(httparse::Status::Complete(len)) => {
                    let head = parse_head(&request)?;
                    buf.drain(..len);
                    return read_body(stream, buf, head);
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
        match read_more(stream, buf) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(_) => {}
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

fn read_body<S: Read>(stream: &mut S, buf: &mut Vec<u8>, head: Head) -> Result<Incoming, ReadError> {
    if head.length > MAX_BODY {
        // Lire et jeter le corps pour que le client voie la réponse.
        if head.length <= MAX_DRAIN {
            while buf.len() < head.length {
                match read_more(stream, buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        return Err(ReadError::Reject(413, "corps de requête trop grand"));
    }
    while buf.len() < head.length {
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
