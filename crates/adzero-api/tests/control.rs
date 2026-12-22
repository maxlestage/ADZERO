//! Le centre de contrôle : appairage, autorité limitée au réseau local, et
//! un vrai échange HTTPS (et HTTP d'installation) avec la passerelle.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use adzero_api::certs::Authority;
use adzero_api::{Api, Request, Response, new_pairing_code, serve, serve_control_at};
use adzero_compatibility::Matrix;
use adzero_storage::Store;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};

const NOW: i64 = 1_800_000_000;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("adzero-control-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn call(api: &mut Api, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> Response {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let authorization = token.map(|t| format!("Bearer {t}"));
    api.handle(
        &Request {
            method,
            path,
            query: "",
            authorization: authorization.as_deref(),
            body: body.as_bytes(),
        },
        NOW,
    )
}

#[test]
fn appairage() {
    let mut api = Api::new(Store::open_in_memory().unwrap(), Matrix::builtin(), None).unwrap();

    // Ni jeton principal ni appareil : l'API n'est pas configurée.
    assert_eq!(
        call(&mut api, "GET", "/api/v1/status", Some("x"), None).status,
        503
    );
    // Sans code en cours, l'appairage échoue.
    let pair = |code: &str| json!({ "code": code, "name": "iPhone de Camille" });
    assert_eq!(
        call(&mut api, "POST", "/api/v1/pair", None, Some(pair("AAAA-AAAA"))).status,
        403
    );

    // Cinq essais manqués effacent le code, même le bon ne marche plus.
    let code = new_pairing_code(api.store_mut(), NOW).unwrap();
    assert_eq!(code.code.len(), 9);
    assert_eq!(code.expires_at, NOW + 600);
    for _ in 0..5 {
        assert_eq!(
            call(&mut api, "POST", "/api/v1/pair", None, Some(pair("ZZZZ-ZZZZ"))).status,
            403
        );
    }
    assert_eq!(
        call(&mut api, "POST", "/api/v1/pair", None, Some(pair(&code.code))).status,
        403
    );

    // Un code expiré ne marche pas.
    let code = new_pairing_code(api.store_mut(), NOW - 601).unwrap();
    assert_eq!(
        call(&mut api, "POST", "/api/v1/pair", None, Some(pair(&code.code))).status,
        403
    );

    // Nom invalide : refusé sans consommer le code.
    let code = new_pairing_code(api.store_mut(), NOW).unwrap();
    let bad = json!({ "code": code.code, "name": " " });
    assert_eq!(
        call(&mut api, "POST", "/api/v1/pair", None, Some(bad)).status,
        400
    );

    // Le bon code, en minuscules et sans tiret, une seule fois.
    let typed = code.code.replace('-', "").to_lowercase();
    let paired = call(&mut api, "POST", "/api/v1/pair", None, Some(pair(&typed)));
    assert_eq!(paired.status, 201, "{}", paired.body);
    let token = paired.body["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    assert_eq!(paired.body["client"]["name"], "iPhone de Camille");
    assert_eq!(
        call(&mut api, "POST", "/api/v1/pair", None, Some(pair(&typed))).status,
        403
    );

    // Le jeton de l'appareil ouvre l'API ; un mauvais jeton reçoit 401.
    assert_eq!(
        call(&mut api, "GET", "/api/v1/status", Some(&token), None).status,
        200
    );
    assert_eq!(
        call(&mut api, "GET", "/api/v1/status", Some("faux"), None).status,
        401
    );
    assert_eq!(call(&mut api, "GET", "/api/v1/status", None, None).status, 401);

    // Un appareil appairé en appaire un autre.
    let second = call(&mut api, "POST", "/api/v1/pairing", Some(&token), None);
    assert_eq!(second.status, 201);
    let code = second.body["code"].as_str().unwrap().to_owned();
    let other = call(
        &mut api,
        "POST",
        "/api/v1/pair",
        None,
        Some(json!({ "code": code, "name": "iPad" })),
    );
    assert_eq!(other.status, 201);
    let other_token = other.body["token"].as_str().unwrap().to_owned();

    let clients = call(&mut api, "GET", "/api/v1/clients", Some(&token), None).body;
    let clients = clients["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 2);
    assert_eq!(clients[0]["current"], true);
    assert_eq!(clients[1]["current"], false);

    // Révocation : l'iPad perd l'accès aussitôt, l'iPhone le garde.
    let ipad = clients[1]["id"].as_str().unwrap().to_owned();
    let removed = call(
        &mut api,
        "DELETE",
        &format!("/api/v1/clients/{ipad}"),
        Some(&token),
        None,
    );
    assert_eq!(removed.status, 200);
    assert_eq!(
        call(&mut api, "GET", "/api/v1/status", Some(&other_token), None).status,
        401
    );
    assert_eq!(
        call(&mut api, "GET", "/api/v1/status", Some(&token), None).status,
        200
    );
    assert_eq!(
        call(
            &mut api,
            "DELETE",
            &format!("/api/v1/clients/{ipad}"),
            Some(&token),
            None
        )
        .status,
        404
    );
    assert_eq!(call(&mut api, "GET", "/api/v1/pair", None, None).status, 401);
}

fn verifier(authority: &Authority) -> Arc<WebPkiServerVerifier> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(authority.der().to_vec())).unwrap();
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap()
}

#[test]
fn autorite_limitee_au_reseau_local() {
    let dir = scratch("autorite");
    let now = UnixTime::now().as_secs() as i64;
    let authority = Authority::load_or_create(&dir, now).unwrap();
    let verify = |authority: &Authority, ip: &str, name: &str| {
        let (chain, _) = authority
            .issue_server(ip.parse().unwrap(), Some("passerelle.local"), now)
            .unwrap();
        verifier(authority).verify_server_cert(
            &chain[0],
            &[],
            &ServerName::try_from(name.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
    };
    assert!(verify(&authority, "192.168.1.10", "192.168.1.10").is_ok());
    assert!(verify(&authority, "192.168.1.10", "passerelle.local").is_ok());
    assert!(verify(&authority, "192.168.1.10", "192.168.1.11").is_err());
    // Une adresse publique : la contrainte de noms de l'autorité la refuse.
    let refused = verify(&authority, "8.8.8.8", "8.8.8.8");
    assert!(
        refused.is_err(),
        "l'autorité ne doit garantir que le réseau local"
    );

    // Rechargée, l'autorité est la même : les appareils gardent leur confiance.
    let again = Authority::load_or_create(&dir, now + 3600).unwrap();
    assert_eq!(again.fingerprint(), authority.fingerprint());
    let (chain, _) = again
        .issue_server("10.0.0.2".parse().unwrap(), None, now)
        .unwrap();
    assert!(
        verifier(&authority)
            .verify_server_cert(
                &chain[0],
                &[],
                &ServerName::try_from("10.0.0.2").unwrap(),
                &[],
                UnixTime::now()
            )
            .is_ok()
    );

    // La clé n'est lisible que par la passerelle.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("ca-key.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "clé lisible par d'autres : {mode:o}");
    }

    let profile = authority.mobileconfig(Some(("https://192.168.1.10:8443/", b"png")));
    assert!(profile.contains("<string>com.apple.security.root</string>"));
    assert!(profile.contains("<string>com.apple.webClip.managed</string>"));
    assert!(profile.contains("<string>https://192.168.1.10:8443/</string>"));
    assert!(!authority.mobileconfig(None).contains("webClip"));
}

/// OpenSSL (celui de curl) accepte l'autorité pour un serveur du réseau
/// local, mais refuse un certificat de courriel ou de signature de logiciel
/// émis avec sa clé. Sauté si `openssl` n'est pas installé.
#[test]
fn autorite_reservee_aux_serveurs_tls_selon_openssl() {
    use rcgen::{
        CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose, SanType,
    };
    use std::process::Command;

    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("sauté : openssl absent");
        return;
    }
    let dir = scratch("openssl");
    let now = UnixTime::now().as_secs() as i64;
    let authority = Authority::load_or_create(&dir, now).unwrap();
    let pem = |der: &[u8], name: &str| {
        let path = dir.join(name);
        let body = adzero_pem(der);
        std::fs::write(&path, body).unwrap();
        path
    };
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, authority.pem()).unwrap();
    let verify = |cert: &std::path::Path, extra: &[&str]| {
        Command::new("openssl")
            .arg("verify")
            .arg("-CAfile")
            .arg(&ca)
            .args(extra)
            .arg(cert)
            .output()
            .unwrap()
            .status
            .success()
    };
    let (chain, _) = authority
        .issue_server("192.168.1.10".parse().unwrap(), Some("passerelle.local"), now)
        .unwrap();
    let server = pem(&chain[0], "server.pem");
    assert!(verify(
        &server,
        &["-purpose", "sslserver", "-verify_ip", "192.168.1.10"]
    ));

    // Avec la clé de l'autorité : un certificat de courriel et un de
    // signature de logiciel, pour des usages que l'autorité ne couvre pas.
    let key = KeyPair::from_pem(&std::fs::read_to_string(dir.join("ca-key.pem")).unwrap()).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, authority.common_name());
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "ADZERO");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let issuer = Issuer::new(ca_params, &key);
    let issue = |eku: ExtendedKeyUsagePurpose, san: Option<SanType>, name: &str| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "Banque");
        params.subject_alt_names = san.into_iter().collect();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&KeyPair::generate().unwrap(), &issuer).unwrap();
        pem(cert.der(), name)
    };
    let mail = issue(
        ExtendedKeyUsagePurpose::EmailProtection,
        Some(SanType::Rfc822Name(
            "direction@banque.example".try_into().unwrap(),
        )),
        "mail.pem",
    );
    assert!(
        !verify(&mail, &["-purpose", "smimesign"]),
        "courriel signé accepté"
    );
    let code = issue(ExtendedKeyUsagePurpose::CodeSigning, None, "code.pem");
    assert!(
        !verify(&code, &["-purpose", "codesign"]),
        "logiciel signé accepté"
    );
}

fn adzero_pem(der: &[u8]) -> String {
    use std::fmt::Write as _;
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                text.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.as_bytes().chunks(64) {
        let _ = writeln!(out, "{}", String::from_utf8_lossy(line));
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Une réponse HTTP lue en entier : statut, en-têtes (minuscules), corps.
fn parse(raw: &[u8]) -> (u16, String, Vec<u8>) {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head, raw[split + 4..].to_vec())
}

fn plain(addr: SocketAddr, path: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    parse(&raw)
}

/// Lit une réponse de taille connue sur une connexion persistante.
fn read_response<S: Read>(stream: &mut S) -> (u16, String, Vec<u8>) {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        raw.push(byte[0]);
    }
    let (status, head, _) = parse(&raw);
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).unwrap();
    (status, head, body)
}

fn tls_client(
    ca: &[u8],
    addr: SocketAddr,
    name: &str,
) -> Result<StreamOwned<ClientConnection, TcpStream>, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from(name.to_owned()).unwrap())?;
    let mut stream = StreamOwned::new(conn, TcpStream::connect(addr).unwrap());
    // Termine la poignée de main tout de suite, pour en voir l'échec.
    stream.conn.complete_io(&mut stream.sock).map_err(|e| {
        e.into_inner()
            .and_then(|e| e.downcast::<rustls::Error>().ok())
            .map_or(rustls::Error::HandshakeNotComplete, |e| *e)
    })?;
    Ok(stream)
}

#[test]
fn echange_https() {
    let dir = scratch("https");
    let db = dir.join("adzero.db");
    let store = Store::open(&db).unwrap();
    let published: IpAddr = "192.168.77.1".parse().unwrap();

    // Le centre de contrôle refuse une adresse publique ou de bouclage.
    let control_dir = dir.join("control");
    assert!(adzero_api::serve_control("8.8.8.8:8443".parse().unwrap(), &db, &control_dir).is_err());
    assert!(adzero_api::serve_control("127.0.0.1:0".parse().unwrap(), &db, &control_dir).is_err());

    let server = serve_control_at("127.0.0.1:0".parse().unwrap(), published, &db, &control_dir).unwrap();
    let addr = server.addr();
    let info = server.control().unwrap().clone();
    assert_eq!(info.origin, format!("https://192.168.77.1:{}", addr.port()));

    // En clair : la page d'installation, le profil, le certificat, et rien d'autre.
    let (status, head, body) = plain(addr, "/");
    assert_eq!(status, 200);
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains(&info.fingerprint), "empreinte affichée");
    assert!(page.contains(&format!("{}/", info.origin)));
    assert!(head.contains("content-security-policy: default-src 'none'"));
    let (status, head, profile) = plain(addr, "/adzero.mobileconfig");
    assert_eq!(status, 200);
    assert!(head.contains("content-type: application/x-apple-aspen-config"));
    assert!(
        String::from_utf8(profile)
            .unwrap()
            .contains("com.apple.security.root")
    );
    let (status, _, ca) = plain(addr, "/adzero-ca.crt");
    assert_eq!(status, 200);
    let (status, _, body) = plain(addr, "/api/v1/health");
    assert_eq!(status, 403, "l'API ne répond pas en clair");
    assert!(String::from_utf8_lossy(&body).contains("HTTPS"));
    let (status, head, _) = plain(addr, "/index.html?x=1");
    assert_eq!(status, 308);
    assert!(head.contains(&format!("location: {}/index.html?x=1", info.origin)));
    assert_eq!(
        plain(addr, "/app.css").0,
        200,
        "la page d'installation a besoin du style"
    );
    for file in ["/icon.svg", "/icons/apple-touch-icon.png"] {
        assert_eq!(
            plain(addr, file).0,
            200,
            "{file} : la page d'installation en a besoin"
        );
    }
    // Tout le reste est renvoyé vers HTTPS, fichiers du centre compris.
    for file in [
        "/app.js",
        "/manifest.webmanifest",
        "/icons/icon-192.png",
        "/sw.js",
    ] {
        let (status, head, _) = plain(addr, file);
        assert_eq!(status, 308, "{file} servi en clair");
        assert!(head.contains(&format!("location: {}{file}", info.origin)));
    }
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "POST /index.html HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    assert_eq!(
        parse(&raw).0,
        308,
        "en clair, une écriture est aussi renvoyée vers HTTPS"
    );

    // HTTPS avec l'autorité téléchargée : le centre et l'API, sur une
    // connexion persistante.
    let mut tls = tls_client(&ca, addr, "192.168.77.1").unwrap();
    write!(tls, "GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (status, head, body) = read_response(&mut tls);
    assert_eq!(status, 200);
    assert!(head.contains("connection: keep-alive"));
    assert!(!head.contains("access-control-allow-origin"));
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["status"], "ok");

    write!(tls, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (status, head, body) = read_response(&mut tls);
    assert_eq!(status, 200);
    assert!(head.contains("content-type: text/html"));
    assert!(head.contains("x-frame-options: deny"));
    let index = String::from_utf8(body).unwrap();
    assert!(index.contains("manifest.webmanifest") && !index.contains("{{VERSION}}"));

    write!(tls, "GET /sw.js HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (status, _, body) = read_response(&mut tls);
    assert_eq!(status, 200);
    let sw = String::from_utf8(body).unwrap();
    assert!(!sw.contains("{{") && sw.contains("\"app.js?v=") && sw.contains("adzero-control-"));
    // La page charge le script de sa version, celui que le service worker garde.
    let script = index
        .split("src=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(script.starts_with("app.js?v="), "{script}");
    assert!(
        sw.contains(&format!("\"{script}\"")),
        "{script} absent du service worker"
    );
    write!(tls, "GET /{script} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let (status, head, _) = read_response(&mut tls);
    assert_eq!(status, 200);
    assert!(head.contains("content-type: text/javascript"));

    // Sans appareil appairé ni jeton : 503 ; puis appairage par le réseau.
    write!(tls, "GET /api/v1/status HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(read_response(&mut tls).0, 503);
    let code = new_pairing_code(&store, adzero_core::time::now()).unwrap();
    let body = json!({ "code": code.code, "name": "iPhone" }).to_string();
    write!(
        tls,
        "POST /api/v1/pair HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let (status, _, body) = read_response(&mut tls);
    assert_eq!(status, 201);
    let token = serde_json::from_slice::<Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    write!(
        tls,
        "GET /api/v1/status HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    assert_eq!(read_response(&mut tls).0, 200);

    // Corps découpé : refusé (pas de requêtes ambiguës).
    write!(
        tls,
        "POST /api/v1/allowlist HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    )
    .unwrap();
    let (status, head, _) = read_response(&mut tls);
    assert_eq!(status, 501);
    assert!(head.contains("connection: close"));

    // Une autre adresse que celle du certificat : la poignée de main échoue.
    assert!(tls_client(&ca, addr, "192.168.77.2").is_err());
    server.stop();
}

#[test]
fn centre_de_controle_en_local() {
    let dir = scratch("local");
    let db = dir.join("adzero.db");
    let server = serve("127.0.0.1:0".parse().unwrap(), &db).unwrap();
    assert!(server.control().is_none());
    let (status, head, body) = plain(server.addr(), "/");
    assert_eq!(status, 200);
    assert!(head.contains("content-security-policy"));
    assert!(String::from_utf8(body).unwrap().contains("Appairer cet appareil"));
    // Pas de page d'installation ni d'autorité sur l'API locale.
    assert_eq!(plain(server.addr(), "/adzero.mobileconfig").0, 404);
    assert_eq!(plain(server.addr(), "/setup").0, 404);
    let (status, _, _) = plain(server.addr(), "/icons/splash-1179x2556.png");
    assert_eq!(status, 200);
    server.stop();
}
