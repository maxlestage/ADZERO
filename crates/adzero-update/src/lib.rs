//! # ADZERO UPDATE — listes de filtrage
//!
//! Mise à jour des listes téléchargées, séparée de celle du logiciel (§14) :
//! une règle se corrige sans reconstruire les applications.
//!
//! ## Une nouvelle version n'entre en service que si elle est saine
//!
//! Avant d'être installée, une version téléchargée est lue et validée
//! ([`validate`]) : texte UTF-8, au moins une règle, pas plus de lignes
//! illisibles que de règles (une page d'erreur HTML est refusée), et pas de
//! chute brutale du nombre de règles (une liste tronquée est refusée).
//!
//! Une liste Adblock (en-tête `[Adblock ...]` ou `! Title:`) est faite
//! surtout de règles pour le navigateur (cosmétiques, chemins, options),
//! qu'un filtre DNS ne peut pas appliquer : ses lignes écartées ne comptent
//! pas comme illisibles. Seules ses règles de domaine entier servent. Une
//! version refusée ne remplace rien : la version en service reste, et le refus
//! est noté dans le journal de sécurité.
//!
//! ## Listes signées
//!
//! Une source peut exiger une signature minisign faite avec sa clé publique
//! ([`ListSource::public_key`], posée par `adzero lists key`). Chaque nouvelle
//! version est alors accompagnée de `<adresse>.minisig` ([`signature_url`]) :
//! sans signature valide, ou signée plus tôt que la version en service
//! (rejeu d'une vieille liste), elle est refusée et la version en service
//! reste.
//!
//! ## Retour arrière
//!
//! L'installation est atomique (écriture complète, puis renommage) et la
//! version précédente est gardée à côté ; [`rollback`] la remet en service.
//! La passerelle relit les fichiers modifiés d'elle-même.

mod catalog;
mod fetch;
mod files;
pub mod release;

use std::io;

use adzero_core::time::UnixSeconds;
use adzero_rules::{ParsedList, parse_list};
use adzero_security::{MAX_SIGNATURE_BYTES, PublicKey};
use adzero_storage::{ListSource, Store, StoreError};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use catalog::{CatalogList, OFFERED_SETTING, Profile, add_catalog, catalog};
#[cfg(feature = "http")]
pub use fetch::HttpFetcher;
pub use fetch::{Fetched, Fetcher, MAX_LIST_BYTES, check_url};
pub use files::ListDir;

/// Une version téléchargée refusée.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Rejection {
    /// Le contenu n'est pas du texte UTF-8.
    #[error("le contenu n'est pas du texte UTF-8")]
    NotText,
    /// Aucune règle utilisable.
    #[error("aucune règle utilisable")]
    Empty,
    /// Plus de lignes illisibles que de règles : probablement pas une liste.
    #[error("{skipped} lignes illisibles pour {rules} règles : ce n'est probablement pas une liste")]
    Unreadable {
        /// Règles retenues.
        rules: usize,
        /// Lignes écartées.
        skipped: usize,
    },
    /// Signature absente du fichier, invalide, d'une autre clé ou sans heure.
    #[error("signature refusée : {0}")]
    Signature(String),
    /// Version signée plus tôt que celle en service : rejeu d'une vieille liste.
    #[error("signée avant la version en service ({} s plus tôt) : rejeu probable d'une ancienne version", current - signed_at)]
    Replayed {
        /// Heure signée de la version téléchargée.
        signed_at: i64,
        /// Heure signée de la version en service.
        current: i64,
    },
    /// Le nombre de règles a chuté de plus de moitié.
    #[error("{after} règles contre {before} dans la version en service : liste probablement tronquée")]
    Shrunk {
        /// Règles de la version en service.
        before: u64,
        /// Règles de la version téléchargée.
        after: u64,
    },
}

/// Une version en service compte au moins autant de règles pour que la
/// protection contre les chutes s'applique (une petite liste peut varier).
const SHRINK_MIN_RULES: u64 = 100;

/// Valide une version téléchargée ; `previous_rules` est le nombre de règles
/// de la version en service (0 pour une première installation, ou pour
/// accepter une chute voulue).
pub fn validate(bytes: &[u8], previous_rules: u64) -> Result<ParsedList, Rejection> {
    let text = std::str::from_utf8(bytes).map_err(|_| Rejection::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let parsed = parse_list(text);
    let rules = parsed.rules.len();
    if rules == 0 {
        return Err(Rejection::Empty);
    }
    if !is_adblock(text) && parsed.skipped.len() > rules {
        return Err(Rejection::Unreadable {
            rules,
            skipped: parsed.skipped.len(),
        });
    }
    let after = rules as u64;
    if previous_rules >= SHRINK_MIN_RULES && after * 2 < previous_rules {
        return Err(Rejection::Shrunk {
            before: previous_rules,
            after,
        });
    }
    Ok(parsed)
}

/// Une liste au format Adblock : son en-tête le dit (première ligne
/// `[Adblock ...]`, ou un champ `! Title:` parmi les premières lignes). Une
/// page d'erreur HTML n'en a pas.
fn is_adblock(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    if first.starts_with("[Adblock") || first.starts_with("[uBlock") || first.starts_with("[AdGuard") {
        return true;
    }
    std::iter::once(first)
        .chain(lines.take(40))
        .take_while(|l| l.starts_with('!') || l.starts_with('['))
        .any(|l| {
            l.strip_prefix('!')
                .is_some_and(|f| f.trim_start().starts_with("Title:"))
        })
}

/// L'empreinte SHA-256, en hexadécimal.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// L'adresse de la signature d'une liste : `.minisig` ajouté au chemin,
/// avant les paramètres éventuels.
pub fn signature_url(url: &str) -> String {
    match url.find(['?', '#']) {
        Some(at) => format!("{}.minisig{}", &url[..at], &url[at..]),
        None => format!("{url}.minisig"),
    }
}

/// Vérifie la signature d'une version téléchargée ; renvoie son heure signée.
/// `Err(Ok(_))` : version refusée ; `Err(Err(_))` : signature introuvable.
fn check_signature(
    fetcher: &dyn Fetcher,
    source: &ListSource,
    key: &str,
    bytes: &[u8],
) -> Result<i64, Result<Rejection, String>> {
    let key = PublicKey::parse(key).map_err(|e| Err(format!("clé publique de la source : {e}")))?;
    let signature = match fetcher.fetch(&signature_url(&source.url), None) {
        Ok(Fetched::Body { bytes, .. }) => bytes,
        Ok(Fetched::NotModified) => return Err(Err("signature : réponse inattendue".to_owned())),
        Err(e) => return Err(Err(format!("signature introuvable : {e}"))),
    };
    let refuse = |why: String| Err(Ok(Rejection::Signature(why)));
    if signature.len() > MAX_SIGNATURE_BYTES {
        return refuse("fichier de signature trop grand".to_owned());
    }
    let Ok(signature) = std::str::from_utf8(&signature) else {
        return refuse("fichier de signature illisible".to_owned());
    };
    let verified = match adzero_security::verify(&key, bytes, signature) {
        Ok(verified) => verified,
        Err(e) => return refuse(e.to_string()),
    };
    let Some(signed_at) = verified.timestamp.and_then(|t| i64::try_from(t).ok()) else {
        return refuse("heure de signature absente du commentaire de confiance".to_owned());
    };
    if let Some(current) = source.signed_at
        && signed_at < current
    {
        return Err(Ok(Rejection::Replayed { signed_at, current }));
    }
    Ok(signed_at)
}

/// Le résultat de la mise à jour d'une source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// Une nouvelle version est en service.
    Installed {
        /// Ses règles.
        rules: u64,
        /// Les règles de la version remplacée.
        previous_rules: u64,
        /// Son empreinte.
        sha256: String,
    },
    /// Rien n'a changé depuis la version en service.
    Unchanged,
    /// La version téléchargée a été refusée ; la version en service reste.
    Rejected(Rejection),
    /// Le téléchargement ou l'installation a échoué ; la version en service reste.
    Failed(String),
}

/// Une erreur de mise à jour.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// Erreur de la base.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Erreur de fichier.
    #[error("fichier de liste : {0}")]
    Io(#[from] io::Error),
}

/// Met à jour la source `source` : télécharge, valide, installe.
///
/// Avec `force`, la protection contre une chute du nombre de règles est
/// levée (pour une liste réduite volontairement par son auteur).
pub fn update(
    store: &mut Store,
    dir: &ListDir,
    fetcher: &dyn Fetcher,
    source: &ListSource,
    force: bool,
    now: UnixSeconds,
) -> Result<UpdateOutcome, StoreError> {
    let fail = |store: &mut Store, message: String| -> Result<UpdateOutcome, StoreError> {
        store.record_list_check(&source.name, Some(&message), now)?;
        Ok(UpdateOutcome::Failed(message))
    };
    if let Err(e) = check_url(&source.url) {
        return fail(store, e);
    }
    let installed = dir.has_current(&source.name);
    // L'étiquette n'a de sens que si la version qu'elle désigne est sur disque.
    let etag = source.etag.as_deref().filter(|_| installed);
    let (bytes, etag) = match fetcher.fetch(&source.url, etag) {
        Ok(Fetched::NotModified) => {
            store.record_list_check(&source.name, None, now)?;
            return Ok(UpdateOutcome::Unchanged);
        }
        // La borne vaut pour tout téléchargeur, y compris celui de l'application.
        Ok(Fetched::Body { bytes, .. }) if bytes.len() > MAX_LIST_BYTES as usize => {
            return fail(
                store,
                format!("liste trop grande : plus de {MAX_LIST_BYTES} octets"),
            );
        }
        Ok(Fetched::Body { bytes, etag }) => (bytes, etag),
        Err(e) => return fail(store, e),
    };
    let sha256 = sha256_hex(&bytes);
    if installed && source.sha256.as_deref() == Some(sha256.as_str()) {
        store.record_list_check(&source.name, None, now)?;
        return Ok(UpdateOutcome::Unchanged);
    }
    let reject = |store: &mut Store, rejection: Rejection| -> Result<UpdateOutcome, StoreError> {
        let message = format!("version refusée : {rejection}");
        store.record_list_check(&source.name, Some(&message), now)?;
        store.log_security_event("list-rejected", &format!("{} : {rejection}", source.name), now)?;
        Ok(UpdateOutcome::Rejected(rejection))
    };
    // La signature d'abord : un contenu non authentifié n'est même pas lu.
    let signed_at = match source.public_key.as_deref() {
        None => None,
        Some(key) => match check_signature(fetcher, source, key, &bytes) {
            Ok(signed_at) => Some(signed_at),
            Err(Ok(rejection)) => return reject(store, rejection),
            Err(Err(message)) => return fail(store, message),
        },
    };
    let previous_rules = if installed { source.rules } else { 0 };
    let parsed = match validate(&bytes, if force { 0 } else { previous_rules }) {
        Ok(parsed) => parsed,
        Err(rejection) => return reject(store, rejection),
    };
    if let Err(e) = dir.install(&source.name, &bytes) {
        return fail(store, format!("installation impossible : {e}"));
    }
    let rules = parsed.rules.len() as u64;
    store.record_signed_list_update(&source.name, &sha256, etag.as_deref(), rules, signed_at, now)?;
    Ok(UpdateOutcome::Installed {
        rules,
        previous_rules,
        sha256,
    })
}

/// Remet en service la version précédente de `source`. Renvoie ses règles et
/// son empreinte, ou `None` s'il n'y a pas de version précédente.
///
/// Un second retour arrière revient à la version annulée.
pub fn rollback(
    store: &mut Store,
    dir: &ListDir,
    source: &ListSource,
    now: UnixSeconds,
) -> Result<Option<(u64, String)>, UpdateError> {
    if !dir.rollback(&source.name)? {
        return Ok(None);
    }
    let bytes = std::fs::read(dir.current(&source.name))?;
    let rules = parse_list(&String::from_utf8_lossy(&bytes)).rules.len() as u64;
    let sha256 = sha256_hex(&bytes);
    store.record_list_rollback(&source.name, &sha256, rules, now)?;
    store.log_security_event(
        "list-rollback",
        &format!("{} : retour à {}", source.name, &sha256[..12]),
        now,
    )?;
    Ok(Some((rules, sha256)))
}

/// Met à jour toutes les sources actives. Renvoie le résultat de chacune.
pub fn update_all(
    store: &mut Store,
    dir: &ListDir,
    fetcher: &dyn Fetcher,
    now: UnixSeconds,
) -> Result<Vec<(String, UpdateOutcome)>, StoreError> {
    let sources = store.list_sources()?;
    let mut outcomes = Vec::with_capacity(sources.len());
    for source in sources.into_iter().filter(|s| s.enabled) {
        let outcome = update(store, dir, fetcher, &source, false, now)?;
        outcomes.push((source.name, outcome));
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| format!("0.0.0.0 ads{i}.example.com\n"))
            .collect::<String>()
            .into_bytes()
    }

    #[test]
    fn validation() {
        assert_eq!(validate(&list(10), 0).map(|p| p.rules.len()), Ok(10));
        assert_eq!(validate(b"\xff\xfe", 0), Err(Rejection::NotText));
        assert_eq!(validate(b"# rien\n", 0), Err(Rejection::Empty));
        let html = b"<html>\n<body>\n<h1>404</h1>\nads.example.com\n</body>\n</html>\n";
        assert!(matches!(
            validate(html, 0),
            Err(Rejection::Unreadable { rules: 1, skipped: 5 })
        ));
        assert_eq!(
            validate(&list(49), 100),
            Err(Rejection::Shrunk {
                before: 100,
                after: 49
            })
        );
        assert!(validate(&list(50), 100).is_ok());
        assert!(
            validate(&list(5), 99).is_ok(),
            "petite liste : pas de protection contre les chutes"
        );
        let bom = [b"\xef\xbb\xbf".as_slice(), &list(3)].concat();
        assert!(validate(&bom, 0).is_ok());

        // Liste Adblock régionale : surtout des règles de navigateur ; seules
        // ses règles de domaine servent, le reste n'est pas « illisible ».
        let adblock = "[Adblock Plus 2.0]\n! Title: Liste régionale\n##.pub\nexemple.fr##.bandeau\n\
                       /ads/banner.\n||pub.exemple.fr^$third-party\n||regie.exemple.fr^\n";
        assert_eq!(validate(adblock.as_bytes(), 0).map(|p| p.rules.len()), Ok(1));
        let titled = "! Title: Liste\n! Version: 1\n##.pub\n##.bandeau\n||regie.exemple.fr^\n";
        assert!(validate(titled.as_bytes(), 0).is_ok());
        // Sans règle de domaine, elle reste refusée.
        assert_eq!(
            validate(b"[Adblock Plus 2.0]\n##.pub\n", 0),
            Err(Rejection::Empty)
        );
        // Le titre doit être dans l'en-tête : une page qui le cite plus loin n'en est pas une.
        let page = "<html>\n<body>\n! Title: x\nads.example.com\n</body>\n</html>\n";
        assert!(matches!(
            validate(page.as_bytes(), 0),
            Err(Rejection::Unreadable { .. })
        ));
    }

    #[test]
    fn empreinte() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
