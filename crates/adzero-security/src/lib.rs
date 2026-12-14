//! # ADZERO SECURITY — signatures
//!
//! Signatures Ed25519 au format [minisign] : une liste de filtrage ou un
//! paquet publié par ADZERO est accompagné d'un fichier `.minisig`, vérifié
//! avec une clé publique connue d'avance. Le format est celui de l'outil
//! `minisign` : on peut signer avec lui ou avec `adzero signature sign`, et
//! vérifier avec l'un ou l'autre.
//!
//! ## Ce qui est signé
//!
//! - L'empreinte BLAKE2b-512 du fichier (signatures « préhachées », celles
//!   de minisign depuis 0.8 ; l'ancien format est refusé).
//! - Un commentaire de confiance (`trusted comment`), signé avec la
//!   signature : il porte l'heure de la signature (`timestamp:`), qui
//!   permet de refuser une version plus ancienne que celle en service
//!   (rejeu d'une vieille liste signée).
//!
//! ## Clés
//!
//! La clé secrète est écrite **sans chiffrement** (comme `minisign -W`) : à
//! garder hors du dépôt, par exemple dans un secret de la CI. Une clé
//! chiffrée par minisign (mot de passe) est refusée ici : signer alors avec
//! `minisign -S`.
//!
//! [minisign]: https://jedisct1.github.io/minisign/

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;

/// Taille maximale d'un fichier de signature (quelques centaines d'octets en
/// pratique) : au-delà, ce n'en est pas un.
pub const MAX_SIGNATURE_BYTES: usize = 4096;

/// Taille maximale d'un commentaire de confiance.
pub const MAX_TRUSTED_COMMENT: usize = 1024;

const ALG_ED25519: [u8; 2] = *b"Ed";
const ALG_PREHASHED: [u8; 2] = *b"ED";
const ALG_CHECKSUM: [u8; 2] = *b"B2";
const KDF_NONE: [u8; 2] = [0, 0];
const KDF_SCRYPT: [u8; 2] = *b"Sc";

const PUBLIC_KEY_LEN: usize = 2 + 8 + 32;
const SIGNATURE_LEN: usize = 2 + 8 + 64;
const SECRET_KEY_LEN: usize = 2 + 2 + 2 + 32 + 8 + 8 + 8 + 64 + 32;

const UNTRUSTED: &str = "untrusted comment: ";
const TRUSTED: &str = "trusted comment: ";

/// Une signature ou une clé refusée.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignatureError {
    /// Le texte n'a pas la forme attendue.
    #[error("format invalide : {0}")]
    Malformed(&'static str),
    /// Algorithme non pris en charge (ancien format non préhaché, autre algorithme).
    #[error("algorithme non pris en charge : {0}")]
    Unsupported(&'static str),
    /// La signature a été faite avec une autre clé.
    #[error("signée avec la clé {found}, la clé attendue est {expected}")]
    OtherKey {
        /// Identifiant de la clé attendue.
        expected: String,
        /// Identifiant de la clé de la signature.
        found: String,
    },
    /// La signature ne correspond pas au contenu (ou au commentaire de confiance).
    #[error("signature invalide : le contenu a été modifié ou la signature ne lui correspond pas")]
    Invalid,
    /// Clé secrète chiffrée par mot de passe.
    #[error("clé secrète chiffrée : signer avec `minisign -S`")]
    Encrypted,
    /// Commentaire de confiance trop long ou sur plusieurs lignes.
    #[error("commentaire de confiance invalide (une ligne, {MAX_TRUSTED_COMMENT} octets au plus)")]
    Comment,
}

fn decode<const N: usize>(line: &str, what: &'static str) -> Result<[u8; N], SignatureError> {
    let bytes = STANDARD
        .decode(line.trim())
        .map_err(|_| SignatureError::Malformed(what))?;
    bytes.try_into().map_err(|_| SignatureError::Malformed(what))
}

fn key_id_hex(id: &[u8; 8]) -> String {
    format!("{:016X}", u64::from_le_bytes(*id))
}

/// Lignes utiles d'un fichier : sans fin de ligne Windows ni lignes vides finales.
fn lines(text: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = text.lines().map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    lines
}

/// Une clé publique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    id: [u8; 8],
    key: VerifyingKey,
}

impl PublicKey {
    /// Lit une clé publique : la ligne en base64 (`RWS...`) ou le fichier
    /// `.pub` de minisign entier.
    pub fn parse(text: &str) -> Result<PublicKey, SignatureError> {
        let lines = lines(text);
        let line = match lines.as_slice() {
            [line] => line,
            [comment, line] if comment.starts_with(UNTRUSTED) => line,
            _ => return Err(SignatureError::Malformed("clé publique")),
        };
        let bytes: [u8; PUBLIC_KEY_LEN] = decode(line, "clé publique")?;
        if bytes[..2] != ALG_ED25519 {
            return Err(SignatureError::Unsupported("clé publique non Ed25519"));
        }
        let mut id = [0; 8];
        id.copy_from_slice(&bytes[2..10]);
        let mut key = [0; 32];
        key.copy_from_slice(&bytes[10..]);
        let key = VerifyingKey::from_bytes(&key).map_err(|_| SignatureError::Malformed("clé publique"))?;
        // Une clé faible (petit ordre) accepterait des signatures forgées.
        if key.is_weak() {
            return Err(SignatureError::Malformed("clé publique faible"));
        }
        Ok(PublicKey { id, key })
    }

    /// Identifiant de la clé, comme l'affiche minisign (`249BB4E6D3E95692`).
    pub fn id(&self) -> String {
        key_id_hex(&self.id)
    }

    /// La ligne en base64, à publier ou à passer à `adzero lists key`.
    pub fn to_base64(&self) -> String {
        let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
        bytes.extend_from_slice(&ALG_ED25519);
        bytes.extend_from_slice(&self.id);
        bytes.extend_from_slice(self.key.as_bytes());
        STANDARD.encode(bytes)
    }

    /// Le fichier `.pub`, lisible par minisign.
    pub fn to_file(&self) -> String {
        format!(
            "{UNTRUSTED}minisign public key {}\n{}\n",
            self.id(),
            self.to_base64()
        )
    }
}

/// Une clé secrète (non chiffrée).
pub struct SecretKey {
    id: [u8; 8],
    key: SigningKey,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("id", &key_id_hex(&self.id))
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// Une nouvelle paire de clés, tirée du générateur du système.
    pub fn generate() -> Result<SecretKey, getrandom::Error> {
        let mut seed = [0u8; 32];
        let mut id = [0u8; 8];
        getrandom::fill(&mut seed)?;
        getrandom::fill(&mut id)?;
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(SecretKey { id, key })
    }

    /// Lit le fichier de clé secrète de minisign (`minisign -G -W`) ou d'ADZERO.
    pub fn parse(text: &str) -> Result<SecretKey, SignatureError> {
        let lines = lines(text);
        let line = match lines.as_slice() {
            [line] => line,
            [comment, line] if comment.starts_with(UNTRUSTED) => line,
            _ => return Err(SignatureError::Malformed("clé secrète")),
        };
        let bytes: [u8; SECRET_KEY_LEN] = decode(line, "clé secrète")?;
        if bytes[..2] != ALG_ED25519 || bytes[4..6] != ALG_CHECKSUM {
            return Err(SignatureError::Unsupported("clé secrète non Ed25519"));
        }
        match [bytes[2], bytes[3]] {
            KDF_NONE => {}
            KDF_SCRYPT => return Err(SignatureError::Encrypted),
            _ => return Err(SignatureError::Unsupported("dérivation de clé inconnue")),
        }
        let keynum = &bytes[54..];
        let mut id = [0; 8];
        id.copy_from_slice(&keynum[..8]);
        let mut seed = [0; 32];
        seed.copy_from_slice(&keynum[8..40]);
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        // La moitié publique stockée doit être celle de la graine.
        if keynum[40..72] != key.verifying_key().as_bytes()[..] {
            return Err(SignatureError::Malformed("clé secrète incohérente"));
        }
        // Somme de contrôle : nulle (minisign -W) ou BLAKE2b-256 exacte.
        let checksum = &keynum[72..104];
        if checksum.iter().any(|&b| b != 0) && checksum != secret_checksum(&id, &keynum[8..72]) {
            return Err(SignatureError::Malformed("somme de contrôle de la clé secrète"));
        }
        Ok(SecretKey { id, key })
    }

    /// Le fichier de clé secrète, lisible par minisign. **À garder secret.**
    pub fn to_file(&self) -> String {
        let mut keypair = Vec::with_capacity(64);
        keypair.extend_from_slice(self.key.as_bytes());
        keypair.extend_from_slice(self.key.verifying_key().as_bytes());
        let mut bytes = Vec::with_capacity(SECRET_KEY_LEN);
        bytes.extend_from_slice(&ALG_ED25519);
        bytes.extend_from_slice(&KDF_NONE);
        bytes.extend_from_slice(&ALG_CHECKSUM);
        bytes.extend_from_slice(&[0; 32 + 8 + 8]);
        bytes.extend_from_slice(&self.id);
        bytes.extend_from_slice(&keypair);
        bytes.extend_from_slice(&secret_checksum(&self.id, &keypair));
        keypair.fill(0);
        let text = format!(
            "{UNTRUSTED}minisign secret key (non chiffrée)\n{}\n",
            STANDARD.encode(&bytes)
        );
        bytes.fill(0);
        text
    }

    /// La clé publique correspondante.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            id: self.id,
            key: self.key.verifying_key(),
        }
    }

    /// Signe `data` ; renvoie le fichier `.minisig`. Le commentaire de
    /// confiance devrait commencer par `timestamp:<secondes>` (voir
    /// [`trusted_comment`]).
    pub fn sign(&self, data: &[u8], trusted_comment: &str) -> Result<String, SignatureError> {
        if trusted_comment.len() > MAX_TRUSTED_COMMENT || trusted_comment.contains(['\n', '\r']) {
            return Err(SignatureError::Comment);
        }
        let signature = self.key.sign(&Blake2b512::digest(data));
        let mut first = Vec::with_capacity(SIGNATURE_LEN);
        first.extend_from_slice(&ALG_PREHASHED);
        first.extend_from_slice(&self.id);
        first.extend_from_slice(&signature.to_bytes());
        let global = self
            .key
            .sign(&[&signature.to_bytes()[..], trusted_comment.as_bytes()].concat());
        Ok(format!(
            "{UNTRUSTED}signature ADZERO, clé {}\n{}\n{TRUSTED}{trusted_comment}\n{}\n",
            key_id_hex(&self.id),
            STANDARD.encode(first),
            STANDARD.encode(global.to_bytes()),
        ))
    }
}

fn secret_checksum(id: &[u8], keypair: &[u8]) -> [u8; 32] {
    use blake2::digest::consts::U32;
    let mut hasher = blake2::Blake2b::<U32>::new();
    hasher.update(ALG_ED25519);
    hasher.update(id);
    hasher.update(keypair);
    hasher.finalize().into()
}

/// Le commentaire de confiance d'ADZERO : l'heure de la signature et le nom du fichier.
pub fn trusted_comment(timestamp: u64, file: &str) -> String {
    let file: String = file.chars().filter(|c| !c.is_control()).take(200).collect();
    format!("timestamp:{timestamp}\tfile:{file}\thashed")
}

/// Une signature vérifiée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Le commentaire de confiance (signé).
    pub trusted_comment: String,
    /// L'heure de la signature (`timestamp:` du commentaire), en secondes Unix.
    pub timestamp: Option<u64>,
}

/// Vérifie la signature `signature` (fichier `.minisig`) de `data` avec `key`.
///
/// Sont vérifiés : la clé (identifiant), la signature du contenu et celle
/// du commentaire de confiance. Le commentaire non signé est ignoré.
pub fn verify(key: &PublicKey, data: &[u8], signature: &str) -> Result<Verified, SignatureError> {
    if signature.len() > MAX_SIGNATURE_BYTES {
        return Err(SignatureError::Malformed("fichier de signature trop grand"));
    }
    let lines = lines(signature);
    let [untrusted, sig_line, trusted, global_line] = lines.as_slice() else {
        return Err(SignatureError::Malformed(
            "fichier de signature : 4 lignes attendues",
        ));
    };
    if !untrusted.starts_with(UNTRUSTED) {
        return Err(SignatureError::Malformed("commentaire non signé absent"));
    }
    let trusted_comment = trusted
        .strip_prefix(TRUSTED)
        .ok_or(SignatureError::Malformed("commentaire de confiance absent"))?;
    if trusted_comment.len() > MAX_TRUSTED_COMMENT {
        return Err(SignatureError::Comment);
    }
    let bytes: [u8; SIGNATURE_LEN] = decode(sig_line, "signature")?;
    match [bytes[0], bytes[1]] {
        ALG_PREHASHED => {}
        ALG_ED25519 => return Err(SignatureError::Unsupported("ancien format non préhaché")),
        _ => return Err(SignatureError::Unsupported("algorithme de signature inconnu")),
    }
    let mut id = [0; 8];
    id.copy_from_slice(&bytes[2..10]);
    if id != key.id {
        return Err(SignatureError::OtherKey {
            expected: key.id(),
            found: key_id_hex(&id),
        });
    }
    let mut sig = [0; 64];
    sig.copy_from_slice(&bytes[10..]);
    let signature = Signature::from_bytes(&sig);
    key.key
        .verify_strict(&Blake2b512::digest(data), &signature)
        .map_err(|_| SignatureError::Invalid)?;
    let global: [u8; 64] = decode(global_line, "signature globale")?;
    key.key
        .verify_strict(
            &[&sig[..], trusted_comment.as_bytes()].concat(),
            &Signature::from_bytes(&global),
        )
        .map_err(|_| SignatureError::Invalid)?;
    let timestamp = trusted_comment
        .split('\t')
        .find_map(|field| field.strip_prefix("timestamp:"))
        .and_then(|t| t.trim().parse().ok());
    Ok(Verified {
        trusted_comment: trusted_comment.to_owned(),
        timestamp,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn aller_retour() {
        let secret = SecretKey::generate().unwrap();
        let public = secret.public_key();
        let data = b"0.0.0.0 ads.example.com\n";
        let sig = secret
            .sign(data, &trusted_comment(1_700_000_000, "pubs.txt"))
            .unwrap();
        let verified = verify(&public, data, &sig).unwrap();
        assert_eq!(verified.timestamp, Some(1_700_000_000));
        assert!(verified.trusted_comment.contains("file:pubs.txt"));
        assert_eq!(verify(&public, b"autre", &sig), Err(SignatureError::Invalid));

        // Les fichiers se relisent à l'identique.
        let again = SecretKey::parse(&secret.to_file()).unwrap();
        assert_eq!(again.public_key(), public);
        assert_eq!(PublicKey::parse(&public.to_file()).unwrap(), public);
        assert_eq!(PublicKey::parse(&public.to_base64()).unwrap(), public);
        assert_eq!(public.id().len(), 16);
    }

    #[test]
    fn commentaire_de_confiance_protege() {
        let secret = SecretKey::generate().unwrap();
        let data = b"x";
        let sig = secret.sign(data, "timestamp:1000").unwrap();
        let forged = sig.replace("timestamp:1000", "timestamp:9999");
        assert_eq!(
            verify(&secret.public_key(), data, &forged),
            Err(SignatureError::Invalid)
        );
        // Le commentaire non signé, lui, peut changer.
        let relabeled = sig.replacen("signature ADZERO", "autre texte", 1);
        assert!(verify(&secret.public_key(), data, &relabeled).is_ok());
        assert_eq!(secret.sign(data, "a\nb"), Err(SignatureError::Comment));
    }

    #[test]
    fn autre_cle() {
        let a = SecretKey::generate().unwrap();
        let b = SecretKey::generate().unwrap();
        let sig = a.sign(b"x", "timestamp:1").unwrap();
        assert!(matches!(
            verify(&b.public_key(), b"x", &sig),
            Err(SignatureError::OtherKey { .. })
        ));
    }

    #[test]
    fn entrees_invalides() {
        let key = SecretKey::generate().unwrap().public_key();
        for text in [
            "",
            "a\nb\nc\nd",
            "untrusted comment: x\n!!!\ntrusted comment: y\n!!!",
        ] {
            assert!(matches!(
                verify(&key, b"", text),
                Err(SignatureError::Malformed(_))
            ));
        }
        assert!(PublicKey::parse("RWQ").is_err());
        assert!(SecretKey::parse("x").is_err());
        let big = "a".repeat(MAX_SIGNATURE_BYTES + 1);
        assert!(verify(&key, b"", &big).is_err());
    }
}
