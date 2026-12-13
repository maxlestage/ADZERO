//! Noms de domaine normalisés.

use std::fmt;
use std::net::IpAddr;

use thiserror::Error;

/// Longueur maximale d'un nom de domaine (RFC 1035).
const MAX_LEN: usize = 253;
/// Longueur maximale d'un label.
const MAX_LABEL: usize = 63;

/// Un nom de domaine valide, en minuscules ASCII, sans point final.
///
/// Les noms internationalisés doivent être écrits en Punycode (`xn--...`).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Domain(String);

/// Un texte qui n'est pas un nom de domaine.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// Le texte est vide.
    #[error("nom de domaine vide")]
    Empty,
    /// Le nom dépasse 253 caractères.
    #[error("nom de domaine trop long")]
    TooLong,
    /// Un label est vide (deux points consécutifs) ou dépasse 63 caractères.
    #[error("label de longueur invalide")]
    LabelLength,
    /// Un caractère n'est ni une lettre ASCII, ni un chiffre, ni `-`, ni `_`.
    #[error("caractère invalide « {0} » (écrire les noms internationalisés en Punycode)")]
    Character(char),
    /// Un label commence ou finit par `-`.
    #[error("un label ne peut pas commencer ou finir par « - »")]
    Hyphen,
    /// Le texte est une adresse IP.
    #[error("une adresse IP n'est pas un nom de domaine")]
    IpAddress,
}

impl Domain {
    /// Lit et normalise un nom de domaine : espaces et point final retirés,
    /// minuscules.
    pub fn parse(input: &str) -> Result<Domain, DomainError> {
        let trimmed = input.trim();
        let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if name.is_empty() {
            return Err(DomainError::Empty);
        }
        if name.len() > MAX_LEN {
            return Err(DomainError::TooLong);
        }
        if name.parse::<IpAddr>().is_ok() {
            return Err(DomainError::IpAddress);
        }
        if let Some(c) = name
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.'))
        {
            return Err(DomainError::Character(c));
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL {
                return Err(DomainError::LabelLength);
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::Hyphen);
            }
        }
        Ok(Domain(name.to_ascii_lowercase()))
    }

    /// Le nom, par exemple `ads.example.com`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Le nombre de labels : 3 pour `ads.example.com`.
    pub fn label_count(&self) -> usize {
        self.0.split('.').count()
    }

    /// Le nom puis chacun de ses parents : `a.b.com`, `b.com`, `com`.
    pub fn suffixes(&self) -> impl Iterator<Item = &str> {
        let name = self.0.as_str();
        std::iter::once(name).chain(name.match_indices('.').map(move |(i, _)| &name[i + 1..]))
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Domain({})", self.0)
    }
}

impl std::str::FromStr for Domain {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Domain, DomainError> {
        Domain::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        let d = Domain::parse(" Ads.Example.COM. ").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.as_str(), "ads.example.com");
        assert_eq!(d.label_count(), 3);
        assert_eq!(
            d.suffixes().collect::<Vec<_>>(),
            ["ads.example.com", "example.com", "com"]
        );
    }

    #[test]
    fn refus() {
        assert_eq!(Domain::parse(""), Err(DomainError::Empty));
        assert_eq!(Domain::parse("."), Err(DomainError::Empty));
        assert_eq!(Domain::parse("a..b"), Err(DomainError::LabelLength));
        assert_eq!(
            Domain::parse(&format!("{}.com", "a".repeat(64))),
            Err(DomainError::LabelLength)
        );
        assert_eq!(Domain::parse(&"a.".repeat(128)), Err(DomainError::TooLong));
        assert_eq!(Domain::parse("-ads.com"), Err(DomainError::Hyphen));
        assert_eq!(Domain::parse("pub.télé.fr"), Err(DomainError::Character('é')));
        assert_eq!(Domain::parse("ads.com/path"), Err(DomainError::Character('/')));
        assert_eq!(Domain::parse("10.0.0.1"), Err(DomainError::IpAddress));
        assert_eq!(Domain::parse("::1"), Err(DomainError::IpAddress));
        assert!(Domain::parse("xn--tl-bja.fr").is_ok());
        assert!(Domain::parse("_dmarc.example.com").is_ok());
    }
}
