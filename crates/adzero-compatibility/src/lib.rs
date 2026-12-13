//! # Centre de compatibilité ADZERO
//!
//! ADZERO n'annonce pas une compatibilité universelle : chaque combinaison
//! plateforme/appareil a sa propre fiche, et une combinaison sans fiche est
//! « Compatibilité inconnue ».
//!
//! Le référentiel garantit, à sa lecture, qu'**aucune compatibilité ni
//! capacité n'est annoncée sans vérification documentée** (date et rapport de
//! test). Les capacités transmises au moteur de décision
//! ([`Matrix::capabilities`]) en découlent : sans test validé, aucun saut
//! n'est jamais demandé à un lecteur.

use std::collections::HashSet;

use adzero_core::{Capabilities, DeviceKind, slug_enum};
use serde::Deserialize;
use thiserror::Error;

slug_enum! {
    /// Statut général d'une combinaison plateforme/appareil.
    pub enum Status {
        /// Compatible.
        Compatible => "compatible",
        /// Partiellement compatible.
        Partial => "partial",
        /// En expérimentation.
        Experimental => "experimental",
        /// Non compatible.
        Incompatible => "incompatible",
        /// Compatibilité inconnue.
        Unknown => "unknown",
    }
}

impl Status {
    /// Le libellé affiché.
    pub const fn label(self) -> &'static str {
        match self {
            Status::Compatible => "Compatible",
            Status::Partial => "Partiellement compatible",
            Status::Experimental => "En expérimentation",
            Status::Incompatible => "Non compatible",
            Status::Unknown => "Compatibilité inconnue",
        }
    }

    /// Vrai si le statut affirme une compatibilité, ce qui exige une vérification.
    pub const fn claims_support(self) -> bool {
        matches!(self, Status::Compatible | Status::Partial)
    }
}

slug_enum! {
    /// Disponibilité d'une capacité.
    pub enum Support {
        /// Disponible.
        Available => "available",
        /// Disponible selon les flux ou la configuration.
        Partial => "partial",
        /// À valider.
        ToValidate => "to-validate",
        /// Non garanti.
        NotGuaranteed => "not-guaranteed",
        /// Non disponible.
        Unavailable => "unavailable",
        /// Inconnu.
        Unknown => "unknown",
    }
}

impl Support {
    /// Le libellé affiché.
    pub const fn label(self) -> &'static str {
        match self {
            Support::Available => "Disponible",
            Support::Partial => "Disponible selon les flux",
            Support::ToValidate => "À valider",
            Support::NotGuaranteed => "Non garanti",
            Support::Unavailable => "Non disponible",
            Support::Unknown => "Inconnu",
        }
    }

    /// Vrai si la valeur affirme une disponibilité, ce qui exige une vérification.
    pub const fn claims_support(self) -> bool {
        matches!(self, Support::Available | Support::Partial)
    }
}

slug_enum! {
    /// Catégorie de service.
    pub enum Category {
        /// Streaming.
        Streaming => "streaming",
        /// Vidéo.
        Video => "video",
        /// Télévision.
        Television => "television",
        /// Replay.
        Replay => "replay",
        /// Télévision connectée.
        ConnectedTv => "connected-tv",
    }
}

/// Une plateforme du catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// Identifiant stable (`netflix`).
    pub slug: String,
    /// Nom affiché (`Netflix`).
    pub name: String,
    /// Catégorie.
    pub category: Category,
}

/// La preuve d'une vérification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// Date du test (AAAA-MM-JJ).
    pub date: String,
    /// Référence du rapport de test.
    pub report: String,
}

/// La fiche d'une combinaison plateforme/appareil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// La plateforme.
    pub platform: String,
    /// Le type d'appareil.
    pub device: DeviceKind,
    /// Statut général.
    pub status: Status,
    /// Filtrage réseau.
    pub network_filtering: Support,
    /// Détection publicitaire.
    pub ad_detection: Support,
    /// Suppression automatique.
    pub automatic_removal: Support,
    /// Contrôle du lecteur (saut officiel).
    pub player_control: Support,
    /// Vérification, si la combinaison a été testée.
    pub verified: Option<Verification>,
    /// Remarques et restrictions connues.
    pub notes: Option<String>,
    /// Historique des changements.
    pub history: Vec<String>,
}

impl Entry {
    /// La fiche d'une combinaison jamais évaluée.
    pub fn unknown(platform: &str, device: DeviceKind) -> Entry {
        Entry {
            platform: platform.to_owned(),
            device,
            status: Status::Unknown,
            network_filtering: Support::Unknown,
            ad_detection: Support::Unknown,
            automatic_removal: Support::Unknown,
            player_control: Support::Unknown,
            verified: None,
            notes: None,
            history: Vec::new(),
        }
    }

    /// Les capacités transmises au moteur de décision.
    ///
    /// - Le filtrage réseau des domaines publicitaires tiers s'applique à
    ///   l'appareil, sauf sur une combinaison où il est connu pour perturber
    ///   la plateforme (`unavailable` ou statut `incompatible`).
    /// - Le saut officiel n'est utilisé que s'il est `available` et que la
    ///   fiche est vérifiée.
    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            network_filtering: self.network_filtering != Support::Unavailable
                && self.status != Status::Incompatible,
            official_skip: self.player_control == Support::Available && self.verified.is_some(),
        }
    }
}

/// Une erreur dans le référentiel.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MatrixError {
    /// Le fichier n'est pas un TOML valide de la forme attendue.
    #[error("référentiel illisible : {0}")]
    Syntax(String),
    /// Une valeur inconnue.
    #[error("{context} : {message}")]
    Value {
        /// Où.
        context: String,
        /// Quoi.
        message: String,
    },
    /// Une plateforme déclarée deux fois.
    #[error("la plateforme « {0} » est déclarée deux fois")]
    DuplicatePlatform(String),
    /// Une fiche pour une plateforme non déclarée.
    #[error("fiche {0} : plateforme non déclarée")]
    UnknownPlatform(String),
    /// Deux fiches pour la même combinaison.
    #[error("fiche {0} : combinaison déjà décrite")]
    DuplicateEntry(String),
    /// Une compatibilité ou une capacité annoncée sans vérification.
    #[error("fiche {0} : une compatibilité est annoncée sans vérification (ajouter `verified`)")]
    Unverified(String),
    /// Une vérification incomplète.
    #[error("fiche {0} : la vérification doit indiquer une date AAAA-MM-JJ et un rapport")]
    IncompleteVerification(String),
}

/// Le référentiel : catalogue des plateformes et fiches de compatibilité.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix {
    platforms: Vec<Platform>,
    entries: Vec<Entry>,
}

const BUILTIN: &str = include_str!("../data/compatibility.toml");

impl Matrix {
    /// Le référentiel livré avec ADZERO (`data/compatibility.toml`).
    ///
    /// # Panics
    ///
    /// Jamais pour une version publiée : sa validité est vérifiée par les tests.
    pub fn builtin() -> Matrix {
        match Matrix::from_toml(BUILTIN) {
            Ok(matrix) => matrix,
            Err(e) => panic!("référentiel intégré invalide : {e}"),
        }
    }

    /// Lit et valide un référentiel.
    pub fn from_toml(text: &str) -> Result<Matrix, MatrixError> {
        let raw: RawMatrix = toml::from_str(text).map_err(|e| MatrixError::Syntax(e.to_string()))?;
        let mut slugs = HashSet::new();
        let mut platforms = Vec::with_capacity(raw.platforms.len());
        for p in raw.platforms {
            let context = format!("plateforme « {} »", p.slug);
            if !slugs.insert(p.slug.clone()) {
                return Err(MatrixError::DuplicatePlatform(p.slug));
            }
            platforms.push(Platform {
                category: value(&context, &p.category)?,
                slug: p.slug,
                name: p.name,
            });
        }
        let mut seen = HashSet::new();
        let mut entries = Vec::with_capacity(raw.entries.len());
        for e in raw.entries {
            let id = format!("{}/{}", e.platform, e.device);
            let device: DeviceKind = value(&id, &e.device)?;
            if !slugs.contains(&e.platform) {
                return Err(MatrixError::UnknownPlatform(id));
            }
            if !seen.insert((e.platform.clone(), device)) {
                return Err(MatrixError::DuplicateEntry(id));
            }
            let entry = Entry {
                device,
                status: value(&id, &e.status)?,
                network_filtering: value(&id, &e.network_filtering)?,
                ad_detection: value(&id, &e.ad_detection)?,
                automatic_removal: value(&id, &e.automatic_removal)?,
                player_control: value(&id, &e.player_control)?,
                verified: e.verified.map(|v| Verification {
                    date: v.date,
                    report: v.report,
                }),
                notes: e.notes,
                history: e.history,
                platform: e.platform,
            };
            validate(&id, &entry)?;
            entries.push(entry);
        }
        Ok(Matrix { platforms, entries })
    }

    /// Le catalogue des plateformes.
    pub fn platforms(&self) -> &[Platform] {
        &self.platforms
    }

    /// La plateforme `slug`, si elle est au catalogue.
    pub fn platform(&self, slug: &str) -> Option<&Platform> {
        self.platforms.iter().find(|p| p.slug == slug)
    }

    /// Les fiches renseignées.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// La fiche de la combinaison ; « Compatibilité inconnue » si elle n'a
    /// pas encore été évaluée.
    pub fn entry(&self, platform: &str, device: DeviceKind) -> Entry {
        self.entries
            .iter()
            .find(|e| e.platform == platform && e.device == device)
            .cloned()
            .unwrap_or_else(|| Entry::unknown(platform, device))
    }

    /// Les capacités de la combinaison, pour le moteur de décision.
    pub fn capabilities(&self, platform: &str, device: DeviceKind) -> Capabilities {
        self.entry(platform, device).capabilities()
    }
}

fn value<T: std::str::FromStr<Err = adzero_core::UnknownSlug>>(
    context: &str,
    text: &str,
) -> Result<T, MatrixError> {
    text.parse()
        .map_err(|e: adzero_core::UnknownSlug| MatrixError::Value {
            context: context.to_owned(),
            message: e.to_string(),
        })
}

fn validate(id: &str, entry: &Entry) -> Result<(), MatrixError> {
    let claims = entry.status.claims_support()
        || [
            entry.network_filtering,
            entry.ad_detection,
            entry.automatic_removal,
            entry.player_control,
        ]
        .iter()
        .any(|s| s.claims_support());
    match &entry.verified {
        None if claims => Err(MatrixError::Unverified(id.to_owned())),
        Some(v) if !is_iso_date(&v.date) || v.report.trim().is_empty() => {
            Err(MatrixError::IncompleteVerification(id.to_owned()))
        }
        _ => Ok(()),
    }
}

fn is_iso_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatrix {
    #[serde(default)]
    platforms: Vec<RawPlatform>,
    #[serde(default)]
    entries: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlatform {
    slug: String,
    name: String,
    category: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    platform: String,
    device: String,
    status: String,
    network_filtering: String,
    ad_detection: String,
    automatic_removal: String,
    player_control: String,
    verified: Option<RawVerification>,
    notes: Option<String>,
    #[serde(default)]
    history: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVerification {
    date: String,
    report: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLATFORM: &str = "[[platforms]]\nslug = \"demo\"\nname = \"Démo\"\ncategory = \"video\"\n";

    fn entry(fields: &str) -> String {
        format!(
            "{PLATFORM}[[entries]]\nplatform = \"demo\"\ndevice = \"android-tv\"\n\
             network_filtering = \"unknown\"\nad_detection = \"unknown\"\n\
             automatic_removal = \"unknown\"\n{fields}\n"
        )
    }

    #[test]
    fn referentiel_integre_valide_et_honnete() {
        let matrix = Matrix::builtin();
        assert_eq!(matrix.platforms().len(), 10);
        for e in matrix.entries() {
            if e.verified.is_none() {
                assert!(!e.status.claims_support(), "{}/{}", e.platform, e.device);
            }
        }
        let netflix = matrix.entry("netflix", DeviceKind::AndroidTv);
        assert_eq!(netflix.player_control, Support::Unavailable);
        assert!(!netflix.capabilities().official_skip);
    }

    #[test]
    fn combinaison_absente_inconnue() {
        let matrix = Matrix::builtin();
        let e = matrix.entry("disney-plus", DeviceKind::Webos);
        assert_eq!(e.status, Status::Unknown);
        let caps = e.capabilities();
        assert!(caps.network_filtering);
        assert!(!caps.official_skip);
    }

    #[test]
    fn compatibilite_sans_verification_refusee() {
        let text = entry("status = \"compatible\"\nplayer_control = \"unknown\"");
        assert_eq!(
            Matrix::from_toml(&text),
            Err(MatrixError::Unverified("demo/android-tv".into()))
        );
        let text = entry("status = \"experimental\"\nplayer_control = \"available\"");
        assert_eq!(
            Matrix::from_toml(&text),
            Err(MatrixError::Unverified("demo/android-tv".into()))
        );
    }

    #[test]
    fn saut_officiel_apres_verification() {
        let text = entry(
            "status = \"partial\"\nplayer_control = \"available\"\n\
             verified = { date = \"2027-01-15\", report = \"tests/compat/demo-android-tv.md\" }",
        );
        let matrix = Matrix::from_toml(&text).unwrap_or_else(|e| panic!("{e}"));
        assert!(matrix.capabilities("demo", DeviceKind::AndroidTv).official_skip);
    }

    #[test]
    fn verification_incomplete() {
        let text = entry(
            "status = \"partial\"\nplayer_control = \"unknown\"\n\
             verified = { date = \"bientôt\", report = \"x\" }",
        );
        assert_eq!(
            Matrix::from_toml(&text),
            Err(MatrixError::IncompleteVerification("demo/android-tv".into()))
        );
    }

    #[test]
    fn filtrage_coupe_si_incompatible() {
        let text = entry("status = \"incompatible\"\nplayer_control = \"unknown\"");
        let matrix = Matrix::from_toml(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            matrix.capabilities("demo", DeviceKind::AndroidTv),
            Capabilities::NONE
        );
    }

    #[test]
    fn erreurs_de_structure() {
        let text = format!("{PLATFORM}{PLATFORM}");
        assert_eq!(
            Matrix::from_toml(&text),
            Err(MatrixError::DuplicatePlatform("demo".into()))
        );
        let text = entry("status = \"unknown\"\nplayer_control = \"unknown\"")
            .replace("platform = \"demo\"", "platform = \"autre\"");
        assert_eq!(
            Matrix::from_toml(&text),
            Err(MatrixError::UnknownPlatform("autre/android-tv".into()))
        );
        let text = entry("status = \"peut-être\"\nplayer_control = \"unknown\"");
        assert!(matches!(Matrix::from_toml(&text), Err(MatrixError::Value { .. })));
        assert!(matches!(
            Matrix::from_toml("[[oops]]"),
            Err(MatrixError::Syntax(_))
        ));
    }
}
