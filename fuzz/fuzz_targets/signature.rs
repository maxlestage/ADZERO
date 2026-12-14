//! Fichiers de signature et clés venus du réseau : aucun ne doit faire
//! paniquer, et seule la vraie signature du contenu signé est acceptée.
//!
//! Entrée : contenu, octet nul, fichier `.minisig` (puis clé lue telle quelle).
#![no_main]

use adzero_security::{PublicKey, SecretKey, verify};
use libfuzzer_sys::fuzz_target;

const PUBLIC: &str = include_str!("../../crates/adzero-security/tests/fixtures/test.pub");
const SIGNED: &[u8] = include_bytes!("../../crates/adzero-security/tests/fixtures/liste.txt");

fuzz_target!(|input: &[u8]| {
    if let Ok(text) = std::str::from_utf8(input) {
        let _ = PublicKey::parse(text);
        let _ = SecretKey::parse(text);
    }
    let Some(split) = input.iter().position(|&b| b == 0) else {
        return;
    };
    let (data, signature) = (&input[..split], &input[split + 1..]);
    let Ok(signature) = std::str::from_utf8(signature) else {
        return;
    };
    let key = PublicKey::parse(PUBLIC).expect("clé de test");
    if verify(&key, data, signature).is_ok() {
        assert_eq!(data, SIGNED, "signature acceptée pour un autre contenu");
    }
});
