//! Mise à jour du logiciel de la passerelle : un manifeste signé
//! (`latest.json` et `latest.json.minisig`) désigne la dernière version et
//! ses paquets ; un paquet n'est rendu que s'il est plus récent que la
//! version en service, que son empreinte est celle du manifeste et que sa
//! propre signature est valide. L'installation est l'affaire de l'appelant
//! (`dpkg`).

use std::collections::BTreeMap;

use adzero_security::{MAX_SIGNATURE_BYTES, PublicKey, verify};
use serde::Deserialize;
use thiserror::Error;

use crate::fetch::{Fetched, Fetcher, check_url};
use crate::sha256_hex;

/// Adresse par défaut des publications : la dernière version publiée du
/// dépôt (GitHub Releases).
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/maxlestage/ADZERO/releases/latest/download/";

/// Nom du manifeste, à l'adresse des publications.
pub const MANIFEST: &str = "latest.json";

/// Taille maximale du manifeste.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Le manifeste d'une publication.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Version publiée (`0.11.0`).
    pub version: String,
    /// Paquet par architecture Debian (`amd64`, `arm64`).
    pub packages: BTreeMap<String, ManifestPackage>,
}

/// Un paquet du manifeste.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPackage {
    /// Nom du fichier, à l'adresse des publications.
    pub file: String,
    /// Empreinte SHA-256, en hexadécimal.
    pub sha256: String,
}

/// Ce que donne une vérification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upgrade {
    /// La version en service est la dernière (ou plus récente).
    UpToDate {
        /// Dernière version publiée.
        latest: String,
    },
    /// Une version plus récente, vérifiée : son paquet est prêt à installer.
    Ready {
        /// Sa version.
        version: String,
        /// Nom du fichier.
        file: String,
        /// Le paquet, vérifié.
        package: Vec<u8>,
    },
}

/// Une mise à jour impossible ou refusée ; rien n'est installé.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpgradeError {
    /// Téléchargement impossible.
    #[error("téléchargement : {0}")]
    Fetch(String),
    /// Signature absente, invalide ou d'une autre clé.
    #[error("signature refusée : {0}")]
    Signature(String),
    /// Manifeste illisible ou incohérent.
    #[error("manifeste refusé : {0}")]
    Manifest(String),
    /// Paquet différent de celui du manifeste.
    #[error("paquet refusé : {0}")]
    Package(String),
}

/// Une version `a.b.c` (chiffres seulement).
pub fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.').map(|p| {
        (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse().ok())
            .flatten()
    });
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// Lit et contrôle un manifeste (déjà authentifié).
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, UpgradeError> {
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|e| UpgradeError::Manifest(e.to_string()))?;
    if parse_version(&manifest.version).is_none() {
        return Err(UpgradeError::Manifest(format!(
            "version « {} » illisible",
            manifest.version
        )));
    }
    for (arch, package) in &manifest.packages {
        // Un nom de fichier simple : ni chemin, ni paramètre, ni autre version.
        let expected = format!("adzero_{}_{arch}.deb", manifest.version);
        if package.file != expected {
            return Err(UpgradeError::Manifest(format!(
                "« {} » au lieu de « {expected} »",
                package.file
            )));
        }
        if !matches!(arch.as_str(), "amd64" | "arm64") {
            return Err(UpgradeError::Manifest(format!(
                "architecture « {arch} » inconnue"
            )));
        }
        if package.sha256.len() != 64
            || !package
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(UpgradeError::Manifest(format!(
                "empreinte de {} illisible",
                package.file
            )));
        }
    }
    Ok(manifest)
}

/// L'architecture Debian de ce programme.
pub fn debian_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

fn download(fetcher: &dyn Fetcher, url: &str, max: usize) -> Result<Vec<u8>, UpgradeError> {
    match fetcher.fetch(url, None) {
        Ok(Fetched::Body { bytes, .. }) if bytes.len() > max => {
            Err(UpgradeError::Fetch(format!("{url} : plus de {max} octets")))
        }
        Ok(Fetched::Body { bytes, .. }) => Ok(bytes),
        Ok(Fetched::NotModified) => Err(UpgradeError::Fetch(format!("{url} : réponse inattendue"))),
        Err(e) => Err(UpgradeError::Fetch(format!("{url} : {e}"))),
    }
}

fn check_signature(
    fetcher: &dyn Fetcher,
    key: &PublicKey,
    url: &str,
    data: &[u8],
) -> Result<(), UpgradeError> {
    let signature = download(fetcher, &format!("{url}.minisig"), MAX_SIGNATURE_BYTES)?;
    let signature =
        String::from_utf8(signature).map_err(|_| UpgradeError::Signature("illisible".to_owned()))?;
    verify(key, data, &signature).map_err(|e| UpgradeError::Signature(format!("{url} : {e}")))?;
    Ok(())
}

/// Cherche une version plus récente que `current` à l'adresse `base_url`
/// (terminée par `/`) et, s'il y en a une, télécharge et vérifie son paquet
/// pour `arch`.
pub fn check_upgrade(
    fetcher: &dyn Fetcher,
    base_url: &str,
    key: &PublicKey,
    current: &str,
    arch: &str,
    max_package_bytes: usize,
) -> Result<Upgrade, UpgradeError> {
    if !base_url.ends_with('/') {
        return Err(UpgradeError::Fetch(format!(
            "« {base_url} » : l'adresse doit finir par /"
        )));
    }
    check_url(base_url).map_err(UpgradeError::Fetch)?;
    let current_version = parse_version(current)
        .ok_or_else(|| UpgradeError::Manifest(format!("version en service « {current} »")))?;
    let manifest_url = format!("{base_url}{MANIFEST}");
    let bytes = download(fetcher, &manifest_url, MAX_MANIFEST_BYTES)?;
    // Authentifié avant d'être lu.
    check_signature(fetcher, key, &manifest_url, &bytes)?;
    let manifest = parse_manifest(&bytes)?;
    let latest = parse_version(&manifest.version).unwrap_or_default();
    if latest <= current_version {
        return Ok(Upgrade::UpToDate {
            latest: manifest.version,
        });
    }
    let package = manifest.packages.get(arch).ok_or_else(|| {
        UpgradeError::Manifest(format!(
            "pas de paquet {arch} dans la version {}",
            manifest.version
        ))
    })?;
    let package_url = format!("{base_url}{}", package.file);
    let bytes = download(fetcher, &package_url, max_package_bytes)?;
    let sha256 = sha256_hex(&bytes);
    if sha256 != package.sha256 {
        return Err(UpgradeError::Package(format!(
            "{} : empreinte {} au lieu de {}",
            package.file,
            &sha256[..12],
            &package.sha256[..12]
        )));
    }
    check_signature(fetcher, key, &package_url, &bytes)?;
    Ok(Upgrade::Ready {
        version: manifest.version,
        file: package.file.clone(),
        package: bytes,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::HashMap;

    use adzero_security::{SecretKey, trusted_comment};

    /// Des fichiers servis par adresse.
    struct Files(HashMap<String, Vec<u8>>);

    impl Fetcher for Files {
        fn fetch(&self, url: &str, _etag: Option<&str>) -> Result<Fetched, String> {
            self.0
                .get(url)
                .map(|b| Fetched::Body {
                    bytes: b.clone(),
                    etag: None,
                })
                .ok_or_else(|| "réponse HTTP 404".to_owned())
        }
    }

    const BASE: &str = "https://exemple.org/publications/";

    fn publish(key: &SecretKey, version: &str, deb: &[u8]) -> Files {
        let file = format!("adzero_{version}_amd64.deb");
        let manifest = format!(
            r#"{{"version":"{version}","packages":{{"amd64":{{"file":"{file}","sha256":"{}"}}}}}}"#,
            sha256_hex(deb)
        );
        let sign = |data: &[u8], name: &str| key.sign(data, &trusted_comment(1, name)).unwrap().into_bytes();
        Files(HashMap::from([
            (format!("{BASE}latest.json"), manifest.clone().into_bytes()),
            (
                format!("{BASE}latest.json.minisig"),
                sign(manifest.as_bytes(), "latest.json"),
            ),
            (format!("{BASE}{file}"), deb.to_vec()),
            (format!("{BASE}{file}.minisig"), sign(deb, &file)),
        ]))
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("0.11.0"), Some((0, 11, 0)));
        assert!(parse_version("0.11.0") > parse_version("0.9.12"));
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1.2.-3",
            "1..3",
            "v1.2.3",
            "1.2.3-rc1",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn mise_a_jour_verifiee() {
        let key = SecretKey::generate().unwrap();
        let public = key.public_key();
        let files = publish(&key, "0.12.0", b"paquet");
        let check =
            |files: &Files, current: &str| check_upgrade(files, BASE, &public, current, "amd64", 1 << 20);

        assert_eq!(
            check(&files, "0.11.0"),
            Ok(Upgrade::Ready {
                version: "0.12.0".into(),
                file: "adzero_0.12.0_amd64.deb".into(),
                package: b"paquet".to_vec()
            })
        );
        // Jamais de retour à une version plus ancienne ou égale.
        assert_eq!(
            check(&files, "0.12.0"),
            Ok(Upgrade::UpToDate {
                latest: "0.12.0".into()
            })
        );
        assert_eq!(
            check(&files, "1.0.0"),
            Ok(Upgrade::UpToDate {
                latest: "0.12.0".into()
            })
        );
        // Pas de paquet pour cette architecture.
        assert!(matches!(
            check_upgrade(&files, BASE, &public, "0.11.0", "arm64", 1 << 20),
            Err(UpgradeError::Manifest(_))
        ));
    }

    #[test]
    fn falsifications_refusees() {
        let key = SecretKey::generate().unwrap();
        let other = SecretKey::generate().unwrap();
        let public = key.public_key();
        let check = |files: &Files| check_upgrade(files, BASE, &public, "0.11.0", "amd64", 1 << 20);

        // Manifeste signé par une autre clé.
        let files = publish(&other, "0.12.0", b"paquet");
        assert!(matches!(check(&files), Err(UpgradeError::Signature(_))));

        // Paquet remplacé : empreinte différente de celle du manifeste.
        let mut files = publish(&key, "0.12.0", b"paquet");
        files
            .0
            .insert(format!("{BASE}adzero_0.12.0_amd64.deb"), b"autre".to_vec());
        assert!(matches!(check(&files), Err(UpgradeError::Package(_))));

        // Manifeste modifié après signature.
        let mut files = publish(&key, "0.12.0", b"paquet");
        let manifest = files.0.get_mut(&format!("{BASE}latest.json")).unwrap();
        *manifest = String::from_utf8(manifest.clone())
            .unwrap()
            .replace("0.12.0", "9.0.0")
            .into_bytes();
        assert!(matches!(check(&files), Err(UpgradeError::Signature(_))));

        // Signature du paquet absente.
        let mut files = publish(&key, "0.12.0", b"paquet");
        files.0.remove(&format!("{BASE}adzero_0.12.0_amd64.deb.minisig"));
        assert!(matches!(check(&files), Err(UpgradeError::Fetch(_))));

        // Paquet trop grand.
        let files = publish(&key, "0.12.0", &[0; 2048]);
        assert!(matches!(
            check_upgrade(&files, BASE, &public, "0.11.0", "amd64", 1024),
            Err(UpgradeError::Fetch(_))
        ));
    }

    #[test]
    fn manifestes_incoherents() {
        let sha = "a".repeat(64);
        let ok = format!(
            r#"{{"version":"1.0.0","packages":{{"arm64":{{"file":"adzero_1.0.0_arm64.deb","sha256":"{sha}"}}}}}}"#
        );
        assert!(parse_manifest(ok.as_bytes()).is_ok());
        for bad in [
            ok.replace("adzero_1.0.0_arm64.deb", "../../etc/passwd"),
            ok.replace("adzero_1.0.0_arm64.deb", "adzero_0.1.0_arm64.deb"),
            ok.replace("\"arm64\"", "\"mips\"").replace("_arm64", "_mips"),
            ok.replace(&sha, "zz"),
            ok.replace("1.0.0", "1.0"),
            ok.replace('}', ",\"autre\":1}"),
            "pas du json".to_owned(),
        ] {
            assert!(parse_manifest(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
