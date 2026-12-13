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

    std::thread::sleep(Duration::from_millis(1500)); // écriture par lots
    let _ = child.kill();
    let _ = child.wait();
    let history = db.ok(&["history"]);
    assert!(history.contains("Requête publicitaire"), "{history}");
    assert!(history.contains("x.ads.example.com"));
    assert!(db.ok(&["stats"]).contains("Publicités neutralisées   1"));
}

#[test]
fn serve_refuse_une_configuration_absurde() {
    let db = Db::new("serve-err");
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
