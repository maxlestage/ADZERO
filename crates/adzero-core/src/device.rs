//! Appareils du réseau ADZERO.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::slug_enum;
use crate::time::UnixSeconds;

/// Identifiant aléatoire d'un appareil (128 bits).
///
/// Il ne dérive d'aucune donnée de l'appareil (ni adresse MAC, ni numéro de
/// série) : il ne permet pas de reconnaître l'appareil en dehors d'ADZERO.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId([u8; 16]);

impl DeviceId {
    /// Un nouvel identifiant tiré de la source aléatoire du système.
    ///
    /// # Panics
    ///
    /// Si le système ne fournit pas d'aléa, ce qui n'arrive pas sur les
    /// plateformes visées.
    pub fn random() -> DeviceId {
        let mut bytes = [0u8; 16];
        #[allow(clippy::expect_used)]
        getrandom::fill(&mut bytes).expect("la source aléatoire du système est indisponible");
        DeviceId(bytes)
    }

    /// L'identifiant formé de ces octets.
    pub const fn from_bytes(bytes: [u8; 16]) -> DeviceId {
        DeviceId(bytes)
    }

    /// Les octets de l'identifiant.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({self})")
    }
}

/// Un texte qui n'est pas un identifiant d'appareil.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("« {0} » n'est pas un identifiant d'appareil (32 caractères hexadécimaux attendus)")]
pub struct InvalidDeviceId(pub String);

impl FromStr for DeviceId {
    type Err = InvalidDeviceId;

    fn from_str(s: &str) -> Result<DeviceId, InvalidDeviceId> {
        let invalid = || InvalidDeviceId(s.to_owned());
        if s.len() != 32 || !s.is_ascii() {
            return Err(invalid());
        }
        let mut bytes = [0u8; 16];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
        }
        Ok(DeviceId(bytes))
    }
}

slug_enum! {
    /// Type d'appareil.
    pub enum DeviceKind {
        /// Apple TV (tvOS).
        AppleTv => "apple-tv",
        /// Téléviseur ou boîtier Android TV.
        AndroidTv => "android-tv",
        /// Téléviseur ou boîtier Google TV.
        GoogleTv => "google-tv",
        /// iPhone (iOS).
        Iphone => "iphone",
        /// iPad (iPadOS).
        Ipad => "ipad",
        /// Smart TV Samsung (Tizen).
        Tizen => "tizen",
        /// Smart TV LG (webOS).
        Webos => "webos",
        /// Passerelle ADZERO (Linux).
        Gateway => "gateway",
        /// Autre appareil du réseau, protégé par la passerelle.
        Other => "other",
    }
}

impl DeviceKind {
    /// Le type que laisse deviner le nom d'un appareil sur le réseau (celui
    /// que lui donne le routeur : `LGwebOSTV`, `iPhone-de-Max`...), s'il le
    /// laisse deviner. Une simple suggestion : l'utilisateur choisit.
    pub fn guess_from_name(name: &str) -> Option<DeviceKind> {
        let name = name.to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
        if has(&["webos", "lgwebostv", "lg-tv", "lgtv"]) {
            Some(DeviceKind::Webos)
        } else if has(&["tizen"]) || (has(&["samsung"]) && has(&["tv"])) {
            Some(DeviceKind::Tizen)
        } else if has(&["appletv", "apple-tv"]) {
            Some(DeviceKind::AppleTv)
        } else if has(&["iphone"]) {
            Some(DeviceKind::Iphone)
        } else if has(&["ipad"]) {
            Some(DeviceKind::Ipad)
        } else if has(&["googletv", "google-tv", "chromecast"]) {
            Some(DeviceKind::GoogleTv)
        } else if has(&[
            "androidtv",
            "android-tv",
            "bravia",
            "shield",
            "mibox",
            "mi-box",
            "firetv",
            "fire-tv",
        ]) && !has(&["iphone", "ipad"])
        {
            Some(DeviceKind::AndroidTv)
        } else {
            None
        }
    }

    /// Le nom affiché à l'utilisateur.
    pub const fn label(self) -> &'static str {
        match self {
            DeviceKind::AppleTv => "Apple TV",
            DeviceKind::AndroidTv => "Android TV",
            DeviceKind::GoogleTv => "Google TV",
            DeviceKind::Iphone => "iPhone",
            DeviceKind::Ipad => "iPad",
            DeviceKind::Tizen => "Smart TV Tizen",
            DeviceKind::Webos => "Smart TV webOS",
            DeviceKind::Gateway => "Passerelle ADZERO",
            DeviceKind::Other => "Autre appareil",
        }
    }

    /// Le mode de protection naturel de ce type d'appareil.
    ///
    /// Les Smart TV Tizen et webOS ne peuvent pas héberger d'extension réseau :
    /// elles sont protégées par la passerelle.
    pub const fn default_mode(self) -> Mode {
        match self {
            DeviceKind::Tizen | DeviceKind::Webos | DeviceKind::Other => Mode::Gateway,
            _ => Mode::Local,
        }
    }
}

slug_enum! {
    /// Mode de fonctionnement d'ADZERO pour un appareil.
    pub enum Mode {
        /// Protection directement sur l'appareil.
        Local => "local",
        /// Protection au niveau du réseau domestique, par la passerelle.
        Gateway => "gateway",
    }
}

/// Longueur maximale du nom d'un appareil, en caractères.
pub const MAX_NAME_CHARS: usize = 64;

/// Un nom d'appareil refusé.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidName {
    /// Le nom est vide.
    #[error("le nom de l'appareil est vide")]
    Empty,
    /// Le nom est trop long.
    #[error("le nom de l'appareil dépasse {MAX_NAME_CHARS} caractères")]
    TooLong,
    /// Le nom contient un caractère de contrôle.
    #[error("le nom de l'appareil contient un caractère de contrôle")]
    Control,
}

/// Le nom `name` nettoyé (espaces de début et de fin retirés), s'il est valide.
pub fn validate_name(name: &str) -> Result<String, InvalidName> {
    let name = name.trim();
    if name.is_empty() {
        Err(InvalidName::Empty)
    } else if name.chars().count() > MAX_NAME_CHARS {
        Err(InvalidName::TooLong)
    } else if name.chars().any(char::is_control) {
        Err(InvalidName::Control)
    } else {
        Ok(name.to_owned())
    }
}

/// Un appareil enregistré.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Identifiant aléatoire.
    pub id: DeviceId,
    /// Nom personnalisable (« Salon », « Téléphone »...).
    pub name: String,
    /// Type d'appareil.
    pub kind: DeviceKind,
    /// Mode de protection.
    pub mode: Mode,
    /// Version du moteur installée sur l'appareil, si elle est connue.
    pub engine_version: Option<String>,
    /// Profil de filtrage appliqué.
    pub profile: String,
    /// Appareil exclu de la protection par l'utilisateur.
    pub excluded: bool,
    /// Date d'enregistrement.
    pub created_at: UnixSeconds,
    /// Date de la dernière synchronisation, s'il y en a eu une.
    pub last_sync_at: Option<UnixSeconds>,
    /// Adresse IP sur le réseau domestique, pour que la passerelle reconnaisse
    /// l'appareil.
    pub address: Option<std::net::IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_devine_d_apres_le_nom() {
        let guess = DeviceKind::guess_from_name;
        assert_eq!(guess("LGwebOSTV.lan"), Some(DeviceKind::Webos));
        assert_eq!(guess("Samsung-TV-Salon"), Some(DeviceKind::Tizen));
        assert_eq!(guess("iPhone-de-Max.home"), Some(DeviceKind::Iphone));
        assert_eq!(guess("iPad"), Some(DeviceKind::Ipad));
        assert_eq!(guess("Apple-TV-Chambre"), Some(DeviceKind::AppleTv));
        assert_eq!(guess("Chromecast"), Some(DeviceKind::GoogleTv));
        assert_eq!(guess("BRAVIA-4K"), Some(DeviceKind::AndroidTv));
        assert_eq!(guess("Galaxy-S24"), None);
        assert_eq!(guess("samsung-galaxy"), None);
        assert_eq!(guess(""), None);
    }

    #[test]
    fn identifiant_texte_aller_retour() {
        let id = DeviceId::random();
        let text = id.to_string();
        assert_eq!(text.len(), 32);
        assert_eq!(text.parse::<DeviceId>(), Ok(id));
    }

    #[test]
    fn identifiants_distincts() {
        assert_ne!(DeviceId::random(), DeviceId::random());
    }

    #[test]
    fn identifiant_invalide() {
        assert!("abc".parse::<DeviceId>().is_err());
        assert!("zz".repeat(16).parse::<DeviceId>().is_err());
        assert!("é".repeat(16).parse::<DeviceId>().is_err());
    }

    #[test]
    fn types_d_appareils() {
        for kind in DeviceKind::ALL {
            assert_eq!(kind.as_str().parse::<DeviceKind>(), Ok(*kind));
        }
        assert_eq!(DeviceKind::Tizen.default_mode(), Mode::Gateway);
        assert_eq!(DeviceKind::Iphone.default_mode(), Mode::Local);
        let err = "toaster".parse::<DeviceKind>().err().map(|e| e.to_string());
        assert!(err.is_some_and(|e| e.contains("apple-tv")));
    }

    #[test]
    fn noms() {
        assert_eq!(validate_name("  Salon "), Ok("Salon".to_owned()));
        assert_eq!(validate_name("   "), Err(InvalidName::Empty));
        assert_eq!(validate_name(&"é".repeat(65)), Err(InvalidName::TooLong));
        assert!(validate_name(&"é".repeat(64)).is_ok());
        assert_eq!(validate_name("a\nb"), Err(InvalidName::Control));
    }
}
