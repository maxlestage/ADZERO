//! Manifeste de publication (`latest.json`) : aucun ne fait paniquer ; un
//! manifeste accepté ne désigne que des fichiers de paquet simples.
#![no_main]

use adzero_update::release::{parse_manifest, parse_version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_version(text);
    }
    if let Ok(manifest) = parse_manifest(data) {
        assert!(parse_version(&manifest.version).is_some());
        for (arch, package) in &manifest.packages {
            assert_eq!(package.file, format!("adzero_{}_{arch}.deb", manifest.version));
            assert!(!package.file.contains(['/', '?', '#', '\\']));
            assert_eq!(package.sha256.len(), 64);
        }
    }
});
