//! Tests de la commande `adzero` (le vrai binaire).

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Output};

struct Db(PathBuf);

impl Db {
    fn new(name: &str) -> Db {
        let dir = std::env::temp_dir().join(format!("adzero-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Db(dir)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_adzero"))
            // Pas de téléchargement du catalogue pendant les essais.
            .env("ADZERO_CATALOG", "0")
            .arg("--db")
            .arg(self.0.join("adzero.db"))
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?} : {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "{args:?} aurait dû échouer");
        String::from_utf8(out.stderr).unwrap()
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn appareils() {
    let db = Db::new("appareils");
    db.ok(&["init"]);
    assert!(
        db.ok(&["device", "add", "Salon", "--kind", "apple-tv"])
            .contains("mode local")
    );
    assert!(
        db.ok(&["device", "add", "Télévision", "--kind", "webos"])
            .contains("mode gateway")
    );
    db.ok(&["device", "exclude", "salon"]);
    let list = db.ok(&["device", "list"]);
    assert!(list.contains("Salon") && list.contains("exclu"));
    assert!(db.ok(&["status"]).contains("2 (1 exclus)"));
    db.ok(&["device", "remove", "Télévision"]);
    assert!(!db.ok(&["device", "list"]).contains("Télévision"));
    assert!(
        db.fails(&["device", "add", "X", "--kind", "grille-pain"])
            .contains("apple-tv")
    );
    assert!(
        db.fails(&["device", "remove", "inconnu"])
            .contains("aucun appareil")
    );
}

#[test]
fn regles_et_liste_blanche() {
    let db = Db::new("regles");
    let list = db.file(
        "liste.txt",
        "0.0.0.0 ads.example.com\n||t.example.net^$third-party\n",
    );
    assert!(
        db.ok(&["rules", "lint", &list])
            .contains("1 règles retenues, 1 lignes écartées")
    );
    let check = |host: &str| db.ok(&["rules", "check", host, "--list", &list]);
    assert!(check("eu.ads.example.com").contains("bloqué"));
    assert!(check("t.example.net").contains("aucune règle"));
    db.ok(&["allow", "add", "ads.example.com"]);
    assert!(check("eu.ads.example.com").contains("autorisé (liste blanche"));
    db.ok(&["allow", "remove", "ads.example.com"]);
    assert!(check("eu.ads.example.com").contains("bloqué"));
    assert!(
        db.fails(&["allow", "add", "pas un domaine"])
            .contains("caractère invalide")
    );
}

#[test]
fn compatibilite_et_plateformes() {
    let db = Db::new("compat");
    let fiche = db.ok(&["compat", "--platform", "netflix", "--device", "android-tv"]);
    assert!(fiche.contains("Compatibilité inconnue"));
    assert!(fiche.contains("Aucun test documenté"));
    db.ok(&["platform", "allow", "youtube"]);
    assert!(db.ok(&["platform", "list"]).contains("liste blanche"));
    assert!(db.fails(&["platform", "allow", "inconnue"]).contains("inconnue"));
}

#[test]
fn pause_et_reprise() {
    let db = Db::new("pause");
    db.ok(&["pause", "10"]);
    assert!(db.ok(&["status"]).contains("en pause"));
    db.ok(&["resume"]);
    assert!(db.ok(&["status"]).contains("active"));
    db.fails(&["pause", "0"]);
}

#[test]
fn serve_bloque_et_historise() {
    use std::io::{BufRead, BufReader};
    use std::net::UdpSocket;
    use std::process::Stdio;
    use std::time::Duration;

    let db = Db::new("serve");
    let ads = db.file("ads.txt", "0.0.0.0 ads.example.com\n");
    db.ok(&[
        "device",
        "add",
        "Salon",
        "--kind",
        "tizen",
        "--address",
        "127.0.0.1",
    ]);
    assert!(db.ok(&["device", "list"]).contains("127.0.0.1"));
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = silent.local_addr().unwrap().to_string();

    let mut child = Command::new(env!("CARGO_BIN_EXE_adzero"))
        // Pas de téléchargement du catalogue pendant les essais.
        .env("ADZERO_CATALOG", "0")
        .arg("--db")
        .arg(db.0.join("adzero.db"))
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            &upstream,
            "--ads",
            &ads,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let addr = lines
        .by_ref()
        .map_while(Result::ok)
        .find_map(|l| {
            l.split(" sur ")
                .nth(1)
                .and_then(|r| r.split(' ').next())
                .map(str::to_owned)
        })
        .unwrap();

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    socket
        .send_to(&adzero_dns::build_query(9, "x.ads.example.com", 1), &addr)
        .unwrap();
    let mut buf = [0u8; 512];
    let n = socket.recv(&mut buf).unwrap();
    assert_eq!(&buf[n - 4..n], &[0, 0, 0, 0]);

    // Arrêt comme le ferait systemd : SIGTERM, puis les dernières détections
    // sont écrites avant la sortie.
    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}");
    assert!(
        lines
            .map_while(Result::ok)
            .any(|l| l.contains("arrêté proprement"))
    );
    let history = db.ok(&["history"]);
    assert!(history.contains("Requête publicitaire"), "{history}");
    assert!(history.contains("x.ads.example.com"));
    assert!(db.ok(&["stats"]).contains("Publicités neutralisées   1"));
}

#[test]
fn serve_refuse_une_configuration_absurde() {
    let db = Db::new("serve-err");
    assert!(db.fails(&["serve"]).contains("ADZERO_UPSTREAM"));
    assert!(
        db.fails(&["serve", "--upstream", "192.168.1.1"])
            .contains("aucune liste")
    );
    let ads = db.file("ads.txt", "ads.example.com\n");
    let err = db.fails(&[
        "serve",
        "--listen",
        "127.0.0.1:5353",
        "--upstream",
        "127.0.0.1:5353",
        "--ads",
        &ads,
    ]);
    assert!(err.contains("ADZERO lui-même"));
    assert!(
        db.fails(&["serve", "--upstream", "routeur", "--ads", &ads])
            .contains("n'est pas une adresse")
    );
    assert!(
        db.fails(&["serve", "--upstream", "192.168.1.1", "--ads", "/inexistant.txt"])
            .contains("/inexistant.txt")
    );
}

/// Un serveur HTTP local minimal qui sert toujours le contenu de `body`.
fn http_server(body: std::sync::Arc<std::sync::Mutex<String>>) -> String {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/liste.txt", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            let body = body.lock().unwrap().clone();
            let mut out = stream;
            let _ = write!(
                out,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

#[test]
fn listes_telechargees() {
    let db = Db::new("lists");
    let body = std::sync::Arc::new(std::sync::Mutex::new(
        "0.0.0.0 a.example.com\n0.0.0.0 b.example.com\n".to_owned(),
    ));
    let url = http_server(body.clone());

    assert!(
        db.fails(&["lists", "add", "clair", "http://example.org/l.txt"])
            .contains("HTTPS")
    );
    db.ok(&["lists", "add", "pubs", &url]);
    assert!(db.ok(&["lists", "list"]).contains("jamais téléchargée"));
    assert!(db.ok(&["lists", "update"]).contains("pubs : installée, 2 règles"));
    assert!(db.ok(&["lists", "update", "pubs"]).contains("pubs : à jour"));
    assert!(
        db.fails(&["lists", "rollback", "pubs"])
            .contains("pas de version précédente")
    );

    *body.lock().unwrap() =
        "0.0.0.0 a.example.com\n0.0.0.0 b.example.com\n0.0.0.0 c.example.com\n".to_owned();
    assert!(
        db.ok(&["lists", "update"])
            .contains("nouvelle version, 3 règles (avant : 2)")
    );
    let list = db.ok(&["lists", "list"]);
    assert!(
        list.contains("3 règles") && list.contains("mise à jour à l'instant"),
        "{list}"
    );

    *body.lock().unwrap() = "<html>\n<body>\nErreur\n</body>\n</html>\n".to_owned();
    let err = db.run(&["lists", "update"]);
    assert!(!err.status.success());
    assert!(String::from_utf8_lossy(&err.stdout).contains("version refusée"));

    assert!(db.ok(&["lists", "rollback", "pubs"]).contains("2 règles"));
    assert!(db.ok(&["lists", "history", "pubs"]).contains("(annulée)"));
    db.ok(&["lists", "disable", "pubs"]);
    assert!(db.ok(&["lists", "list"]).contains("inactive"));
    db.ok(&["lists", "remove", "pubs"]);
    assert!(!db.0.join("lists").join("pubs.txt").exists());
}

#[test]
fn serve_avec_une_liste_telechargee() {
    use std::io::{BufRead, BufReader};
    use std::net::UdpSocket;
    use std::process::Stdio;
    use std::time::Duration;

    let db = Db::new("serve-lists");
    let body = std::sync::Arc::new(std::sync::Mutex::new("||pixel.example.net^\n".to_owned()));
    let url = http_server(body);
    db.ok(&["lists", "add", "traqueurs", &url, "--category", "trackers"]);
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = silent.local_addr().unwrap().to_string();

    let mut child = Command::new(env!("CARGO_BIN_EXE_adzero"))
        // Pas de téléchargement du catalogue pendant les essais.
        .env("ADZERO_CATALOG", "0")
        .arg("--db")
        .arg(db.0.join("adzero.db"))
        .args(["serve", "--listen", "127.0.0.1:0", "--upstream", &upstream])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok);
    let addr = lines
        .by_ref()
        .find_map(|l| {
            l.split(" sur ")
                .nth(1)
                .and_then(|r| r.split(' ').next())
                .map(str::to_owned)
        })
        .unwrap();
    // Le premier téléchargement a lieu au démarrage ; la passerelle relit le fichier.
    assert!(lines.any(|l| l.contains("traqueurs : installée, 1 règles")));

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut blocked = false;
    for attempt in 0..20u16 {
        socket
            .send_to(&adzero_dns::build_query(attempt, "pixel.example.net", 1), &addr)
            .unwrap();
        let mut buf = [0u8; 512];
        if let Ok(n) = socket.recv(&mut buf)
            && buf[n - 4..n] == [0, 0, 0, 0]
        {
            blocked = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        blocked,
        "la liste téléchargée doit être appliquée sans redémarrage"
    );
}

#[test]
fn serve_avec_l_api_locale() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::process::Stdio;

    let db = Db::new("serve-api");
    let ads = db.file("ads.txt", "0.0.0.0 ads.example.com\n");
    let token = db.ok(&["api", "token"]).trim().to_owned();
    assert_eq!(token.len(), 64);
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = silent.local_addr().unwrap().to_string();
    assert!(
        db.fails(&[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            &upstream,
            "--ads",
            &ads,
            "--api",
            "0.0.0.0:0",
        ])
        .contains("adresse locale")
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_adzero"))
        // Pas de téléchargement du catalogue pendant les essais.
        .env("ADZERO_CATALOG", "0")
        .arg("--db")
        .arg(db.0.join("adzero.db"))
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            &upstream,
            "--ads",
            &ads,
            "--api",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let api = lines
        .by_ref()
        .map_while(Result::ok)
        .find_map(|l| {
            l.strip_prefix("API locale sur http://")
                .and_then(|r| r.split('/').next())
                .map(str::to_owned)
        })
        .unwrap();
    let get = |path: &str, token: &str| -> String {
        let mut stream = TcpStream::connect(&api).unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    };
    let status = get("/api/v1/status", &token);
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert!(status.contains("\"engine\":\"local\""));
    assert!(get("/api/v1/status", "faux").starts_with("HTTP/1.1 401"));

    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    assert!(child.wait().unwrap().success());
}

#[test]
fn appareils_vus_sur_le_reseau() {
    let db = Db::new("vus");
    assert!(db.ok(&["device", "discovered"]).contains("Aucun appareil vu"));
}

#[test]
fn diagnostic() {
    let db = Db::new("doctor");
    let none = "/inexistant/adzero.env";
    let out = db.fails(&["doctor", "--config", none, "--listen", "127.0.0.1:9"]);
    assert!(out.contains("problème(s) à corriger"), "{out}");
    let report = db.run(&["doctor", "--config", none, "--listen", "127.0.0.1:9", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let ids: Vec<&str> = json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for id in [
        "clock",
        "protection",
        "lists",
        "network",
        "upstream",
        "listen",
        "upgrade",
    ] {
        assert!(ids.contains(&id), "{id} absent : {ids:?}");
    }
    assert!(json["errors"].as_u64().unwrap() >= 2);
}
