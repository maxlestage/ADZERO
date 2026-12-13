//! Événements publicitaires détectés.
//!
//! Une détection décrit *ce qui* a été reconnu, jamais *ce que* l'utilisateur
//! regarde : elle ne porte ni titre, ni image, ni son du programme.

use crate::confidence::Confidence;
use crate::device::DeviceId;
use crate::slug_enum;

slug_enum! {
    /// Nature de l'événement détecté.
    pub enum DetectionKind {
        /// Requête réseau vers un domaine publicitaire identifié.
        AdRequest => "ad-request",
        /// Requête réseau vers un traqueur identifié.
        Tracker => "tracker",
        /// Publicité vidéo classique.
        VideoAd => "video-ad",
        /// Publicité audio.
        AudioAd => "audio-ad",
        /// Publicité intégrée dans le flux de diffusion (insertion côté serveur).
        StreamInsertedAd => "stream-inserted-ad",
        /// Écran de sponsoring.
        Sponsorship => "sponsorship",
        /// Coupure publicitaire entre deux épisodes.
        BetweenEpisodes => "between-episodes",
        /// Publicité avant un programme.
        PreRoll => "pre-roll",
        /// Publicité pendant un programme.
        MidRoll => "mid-roll",
        /// Transition de programme : ce n'est pas une publicité.
        ProgramTransition => "program-transition",
    }
}

impl DetectionKind {
    /// Vrai pour une publicité (les traqueurs et les transitions n'en sont pas).
    pub const fn is_ad(self) -> bool {
        !matches!(self, DetectionKind::Tracker | DetectionKind::ProgramTransition)
    }

    /// Vrai si une action peut être envisagée : publicité ou traqueur.
    pub const fn is_actionable(self) -> bool {
        !matches!(self, DetectionKind::ProgramTransition)
    }

    /// Le nom affiché à l'utilisateur.
    pub const fn label(self) -> &'static str {
        match self {
            DetectionKind::AdRequest => "Requête publicitaire",
            DetectionKind::Tracker => "Traqueur",
            DetectionKind::VideoAd => "Publicité vidéo",
            DetectionKind::AudioAd => "Publicité audio",
            DetectionKind::StreamInsertedAd => "Publicité intégrée au flux",
            DetectionKind::Sponsorship => "Écran de sponsoring",
            DetectionKind::BetweenEpisodes => "Coupure entre deux épisodes",
            DetectionKind::PreRoll => "Publicité avant le programme",
            DetectionKind::MidRoll => "Publicité pendant le programme",
            DetectionKind::ProgramTransition => "Transition de programme",
        }
    }
}

slug_enum! {
    /// Module à l'origine d'une détection.
    pub enum Source {
        /// ADZERO NETWORK : filtrage DNS et listes de domaines.
        Network => "network",
        /// Signal publié par un lecteur compatible (marqueur de coupure, API officielle).
        Player => "player",
        /// ADZERO VISION : analyse locale de l'image d'un contenu accessible.
        Vision => "vision",
        /// Analyse locale du son d'un contenu accessible.
        Audio => "audio",
        /// Signalement de l'utilisateur.
        UserReport => "user-report",
    }
}

/// Ce sur quoi une action pourrait porter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Une requête réseau vers ce nom d'hôte.
    Request {
        /// Le nom d'hôte demandé.
        host: String,
    },
    /// La lecture en cours dans un lecteur.
    Playback,
}

/// Un événement publicitaire potentiel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Nature de l'événement.
    pub kind: DetectionKind,
    /// Niveau de confiance.
    pub confidence: Confidence,
    /// Module à l'origine de la détection.
    pub source: Source,
    /// Ce sur quoi une action pourrait porter.
    pub target: Target,
    /// Plateforme concernée (slug du centre de compatibilité), si elle est connue.
    pub platform: Option<String>,
    /// Appareil concerné, s'il est connu.
    pub device: Option<DeviceId>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natures() {
        assert!(DetectionKind::MidRoll.is_ad());
        assert!(!DetectionKind::Tracker.is_ad());
        assert!(DetectionKind::Tracker.is_actionable());
        assert!(!DetectionKind::ProgramTransition.is_ad());
        assert!(!DetectionKind::ProgramTransition.is_actionable());
        for kind in DetectionKind::ALL {
            assert_eq!(kind.as_str().parse::<DetectionKind>(), Ok(*kind));
            assert!(!kind.label().is_empty());
        }
    }
}
