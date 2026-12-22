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
    // La source sert encore la version annulée : retour arrière en vigueur,
    // ce n'est pas un échec (code de sortie nul, message clair).
    *body.lock().unwrap() =
        "0.0.0.0 a.example.com\n0.0.0.0 b.example.com\n0.0.0.0 c.example.com\n".to_owned();
    let held = db.ok(&["lists", "update"]);
    assert!(held.contains("retour arrière en vigueur"), "{held}");
    assert!(db.ok(&["lists", "list"]).contains("retour arrière en vigueur"));
    db.ok(&["lists", "disable", "pubs"]);
    assert!(db.ok(&["lists", "list"]).contains("inactive"));
    let removed = db.ok(&["lists", "remove", "pubs"]);
    // Le service en marche ne la retire qu'au rechargement suivant : dit.
    assert!(
        removed.contains("prochain rechargement") && removed.contains("redémarrage"),
        "{removed}"
    );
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

#[test]
fn diagnostic_lit_la_configuration_comme_systemd() {
    let db = Db::new("doctor-env");
    let config = db.file(
        "adzero.env",
        "ADZERO_UPSTREAM='127.0.0.1:9'\nADZERO_LISTEN='127.0.0.1:9'\nADZERO_AUTO_UPGRADE=n\n\
         ADZERO_DISCOVERY=peut-être\n",
    );
    let report = db.run(&["doctor", "--config", &config, "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let check = |id: &str| {
        json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("{id} absent : {json}"))
            .clone()
    };
    // Entre guillemets simples, l'adresse est lue (comme le fait systemd).
    let upstream = check("upstream");
    assert!(
        !upstream["summary"]
            .as_str()
            .unwrap()
            .contains("Aucun résolveur amont"),
        "{upstream}"
    );
    // « n » coupe la mise à jour automatique, pour doctor comme pour upgrade.
    let upgrade = check("upgrade");
    assert_eq!(upgrade["level"], "warning", "{upgrade}");
    assert!(
        upgrade["summary"].as_str().unwrap().contains("coupée"),
        "{upgrade}"
    );
    // Une valeur illisible empêche le service de démarrer : signalée.
    let config = check("config");
    assert_eq!(config["level"], "error", "{config}");
    assert!(config["summary"].as_str().unwrap().contains("ADZERO_DISCOVERY"));
}

#[test]
fn reglages_vides_comme_absents() {
    // `ADZERO_DISCOVERY=` dans adzero.env : systemd transmet des valeurs
    // vides. Le service démarre (valeurs par défaut), et doctor le dit.
    let db = Db::new("vides");
    let out = Command::new(env!("CARGO_BIN_EXE_adzero"))
        .env("ADZERO_CATALOG", "")
        .env("ADZERO_DISCOVERY", "")
        .env_remove("ADZERO_UPSTREAM")
        .arg("--db")
        .arg(db.0.join("adzero.db"))
        .arg("serve")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Il va jusqu'au contrôle du résolveur amont, après les réglages.
    assert!(stderr.contains("résolveur amont manquant"), "{stderr}");
    assert!(!stderr.contains("invalid value"), "{stderr}");

    let config = db.file(
        "adzero.env",
        "ADZERO_LISTEN=127.0.0.1:9\nADZERO_CATALOG=\nADZERO_DISCOVERY=\nADZERO_AUTO_UPGRADE=\n",
    );
    let report = Command::new(env!("CARGO_BIN_EXE_adzero"))
        .env("ADZERO_CATALOG", "")
        .env("ADZERO_DISCOVERY", "")
        .env("ADZERO_AUTO_UPGRADE", "")
        .arg("--db")
        .arg(db.0.join("adzero.db"))
        .args(["doctor", "--config", &config, "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let checks = json["checks"].as_array().unwrap();
    assert!(!checks.iter().any(|c| c["id"] == "config"), "{json}");
    let upgrade = checks.iter().find(|c| c["id"] == "upgrade").unwrap();
    let summary = upgrade["summary"].as_str().unwrap();
    assert!(
        !summary.contains("coupée") && !summary.contains("illisible"),
        "{upgrade}"
    );
}

#[test]
fn diagnostic_des_listes_locales_avec_le_catalogue_jamais_telecharge() {
    let db = Db::new("doctor-local");
    db.ok(&["lists", "add", "pubs", "https://listes.example/pubs.txt"]);
    // Un démarrage du service avec une liste locale note leur nombre (il
    // échoue ensuite : le fichier n'existe pas).
    let missing = db.0.join("absente.txt").to_string_lossy().into_owned();
    db.fails(&["serve", "--upstream", "192.168.1.1", "--ads", &missing]);
    let lists = |config: &str| {
        let report = db.run(&["doctor", "--config", config, "--listen", "127.0.0.1:9", "--json"]);
        let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
        json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "lists")
            .unwrap()
            .clone()
    };
    let config = db.file("absente.env", &format!("ADZERO_ADS={missing}\n"));
    let check = lists(&config);
    assert_eq!(check["level"], "error", "{check}");
    assert!(check["summary"].as_str().unwrap().contains(&missing), "{check}");

    let present = db.file("pubs.txt", "ads.example.com\n");
    let config = db.file("presente.env", &format!("ADZERO_ADS={present}\n"));
    let check = lists(&config);
    assert_eq!(check["level"], "warning", "{check}");
    assert!(
        !check["summary"].as_str().unwrap().contains("introuvables"),
        "{check}"
    );
}

/// Un serveur HTTP local qui note les chemins demandés et répond 404.
fn recording_server() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/miroir/", listener.local_addr().unwrap());
    let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = paths.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) > 0 {
                if let Some(path) = line.split_whitespace().nth(1) {
                    seen.lock().unwrap().push(path.to_owned());
                }
                // Le reste de l'en-tête, jusqu'à la ligne vide.
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
            }
            let mut out = stream;
            let _ = write!(
                out,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    (url, paths)
}

#[test]
fn mise_a_jour_lit_la_configuration_du_service() {
    let db = Db::new("upgrade-env");
    let run = |config: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_adzero"))
            .env_remove("ADZERO_AUTO_UPGRADE")
            .env_remove("ADZERO_UPGRADE_URL")
            .env_remove("ADZERO_UPGRADE_KEY")
            .arg("upgrade")
            .args(["--config", config])
            .args(args)
            .output()
            .unwrap()
    };

    // Coupée dans le fichier, en toutes lettres : rien n'est installé, et
    // la commande dit comment installer quand même.
    let off = db.file("off.env", "ADZERO_AUTO_UPGRADE=non\n");
    let out = run(&off, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("désactivée"), "{stdout}");
    assert!(stdout.contains("sudo adzero upgrade --auto 1"), "{stdout}");
    assert!(stdout.contains(&off), "{stdout}");

    // Vide (dans le fichier et dans l'environnement, comme le transmet
    // systemd) : comme absente, la mise à jour est active ; ici, faute de
    // clé, rien n'est installé.
    let empty = db.file(
        "vide.env",
        "ADZERO_AUTO_UPGRADE=\nADZERO_UPGRADE_KEY=/inexistant/miroir.pub\n",
    );
    let out = Command::new(env!("CARGO_BIN_EXE_adzero"))
        .env("ADZERO_AUTO_UPGRADE", "")
        .env_remove("ADZERO_UPGRADE_URL")
        .env_remove("ADZERO_UPGRADE_KEY")
        .args(["upgrade", "--config", &empty])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("/inexistant/miroir.pub"), "{stdout}");
    assert!(!stdout.contains("désactivée"), "{stdout}");

    // La clé du fichier, pas celle par défaut.
    let missing = db.file("cle.env", "ADZERO_UPGRADE_KEY=/inexistant/miroir.pub\n");
    let out = run(&missing, &["--check"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("/inexistant/miroir.pub"), "{stdout}");

    // L'adresse du fichier (miroir), pas les publications d'ADZERO.
    db.ok(&["signature", "keygen", &db.0.join("miroir").to_string_lossy()]);
    let (url, paths) = recording_server();
    let mirror = db.file(
        "miroir.env",
        &format!(
            "ADZERO_UPGRADE_URL={url}\nADZERO_UPGRADE_KEY='{}'\n",
            db.0.join("miroir.pub").display()
        ),
    );
    let out = run(&mirror, &["--check"]);
    assert!(!out.status.success());
    assert!(
        paths.lock().unwrap().iter().any(|p| p == "/miroir/latest.json"),
        "{:?} ; {}",
        paths.lock().unwrap(),
        String::from_utf8_lossy(&out.stderr)
    );

    // Une valeur illisible n'est pas prise pour « oui ».
    let bad = db.file("illisible.env", "ADZERO_AUTO_UPGRADE=peut-être\n");
    let out = run(&bad, &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("ADZERO_AUTO_UPGRADE"));
}

#[test]
fn cles_au_nom_demande() {
    let db = Db::new("keygen");
    let name = db.0.join("publication-2026.12");
    db.ok(&["signature", "keygen", &name.to_string_lossy()]);
    assert!(db.0.join("publication-2026.12.key").is_file());
    assert!(db.0.join("publication-2026.12.pub").is_file());
    assert!(!db.0.join("publication-2026.key").exists());
    // Une clé d'un autre nom ne bloque pas celle demandée.
    let other = db.0.join("autre.1");
    std::fs::write(db.0.join("autre.key"), "").unwrap();
    db.ok(&["signature", "keygen", &other.to_string_lossy()]);
    assert!(db.0.join("autre.1.key").is_file());
}
