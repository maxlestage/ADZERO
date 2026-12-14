//! Compatibilité avec l'outil minisign : les fichiers de `fixtures/` ont été
//! produits par `minisign 0.11` (`-G -W`, puis `-S`). La clé de test n'a
//! aucune autre utilité. Si `minisign` est installé, les signatures d'ADZERO
//! sont aussi vérifiées par lui, et les siennes par ADZERO.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use adzero_security::{PublicKey, SecretKey, SignatureError, trusted_comment, verify};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(fixture(name)).unwrap()
}

#[test]
fn signature_de_minisign_verifiee() {
    let key = PublicKey::parse(&read("test.pub")).unwrap();
    assert_eq!(key.id(), "249BB4E6D3E95692");
    let data = std::fs::read(fixture("liste.txt")).unwrap();
    let verified = verify(&key, &data, &read("liste.txt.minisig")).unwrap();
    assert_eq!(verified.timestamp, Some(1_765_700_000));
    assert_eq!(
        verified.trusted_comment,
        "timestamp:1765700000\tfile:liste.txt\thashed"
    );

    let mut altered = data.clone();
    altered[0] = b'1';
    assert_eq!(
        verify(&key, &altered, &read("liste.txt.minisig")),
        Err(SignatureError::Invalid)
    );
}

#[test]
fn cle_secrete_de_minisign_lue() {
    let secret = SecretKey::parse(&read("test.key")).unwrap();
    let public = PublicKey::parse(&read("test.pub")).unwrap();
    assert_eq!(secret.public_key(), public);
    // Même contenu, même clé, même commentaire : même signature (Ed25519 est déterministe).
    let data = std::fs::read(fixture("liste.txt")).unwrap();
    let ours = secret
        .sign(&data, "timestamp:1765700000\tfile:liste.txt\thashed")
        .unwrap();
    let theirs = read("liste.txt.minisig");
    assert_eq!(
        ours.lines().skip(1).collect::<Vec<_>>(),
        theirs.lines().skip(1).collect::<Vec<_>>()
    );
}

fn minisign() -> bool {
    Command::new("minisign")
        .arg("-v")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn interoperabilite_avec_l_outil() {
    if !minisign() {
        // En CI, l'outil est installé : son absence est une erreur.
        assert!(
            std::env::var_os("ADZERO_REQUIRE_MINISIGN").is_none(),
            "minisign absent alors que ADZERO_REQUIRE_MINISIGN est défini"
        );
        eprintln!("minisign absent : essai sauté");
        return;
    }
    let dir = std::env::temp_dir().join(format!("adzero-minisign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let data = b"0.0.0.0 pubs.example.com\n";
    std::fs::write(dir.join("liste.txt"), data).unwrap();

    // Clé et signature d'ADZERO, vérifiées par minisign.
    let secret = SecretKey::generate().unwrap();
    std::fs::write(dir.join("adzero.pub"), secret.public_key().to_file()).unwrap();
    std::fs::write(dir.join("adzero.key"), secret.to_file()).unwrap();
    std::fs::write(
        dir.join("liste.txt.minisig"),
        secret
            .sign(data, &trusted_comment(1_800_000_000, "liste.txt"))
            .unwrap(),
    )
    .unwrap();
    let status = Command::new("minisign")
        .args(["-Vq", "-p"])
        .arg(dir.join("adzero.pub"))
        .arg("-m")
        .arg(dir.join("liste.txt"))
        .status()
        .unwrap();
    assert!(status.success(), "minisign refuse la signature d'ADZERO");

    // La clé secrète d'ADZERO, utilisée par minisign, vérifiée par ADZERO.
    std::fs::remove_file(dir.join("liste.txt.minisig")).unwrap();
    let status = Command::new("minisign")
        .args(["-S", "-s"])
        .arg(dir.join("adzero.key"))
        .arg("-m")
        .arg(dir.join("liste.txt"))
        .args(["-t", "timestamp:1800000001\tfile:liste.txt"])
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "minisign ne lit pas la clé secrète d'ADZERO");
    let sig = std::fs::read_to_string(dir.join("liste.txt.minisig")).unwrap();
    assert_eq!(
        verify(&secret.public_key(), data, &sig).unwrap().timestamp,
        Some(1_800_000_001)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
