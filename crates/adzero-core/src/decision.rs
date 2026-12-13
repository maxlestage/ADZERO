//! La politique de décision : quelle action est autorisée pour une détection ?
//!
//! Les actions possibles se limitent à ce que le cahier des charges autorise :
//! bloquer une requête publicitaire externe identifiable, ou utiliser la
//! fonction de saut **officielle** d'un lecteur compatible. ADZERO ne supprime
//! jamais un segment vidéo et ne touche jamais aux DRM : aucune action de ce
//! genre n'existe dans [`Action`].
//!
//! Dans le doute, rien n'est fait : la détection est au plus signalée.

use crate::confidence::Confidence;
use crate::detection::{Detection, DetectionKind, Target};
use crate::slug_enum;

/// Ce qu'une combinaison plateforme/appareil permet, d'après le centre de
/// compatibilité.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// Le filtrage réseau peut s'appliquer sans perturber la plateforme.
    pub network_filtering: bool,
    /// Le lecteur propose une fonction de saut officielle, validée par des tests.
    pub official_skip: bool,
}

impl Capabilities {
    /// Aucune capacité : seul le signalement est possible.
    pub const NONE: Capabilities = Capabilities {
        network_filtering: false,
        official_skip: false,
    };
}

/// L'état dans lequel la décision est prise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Context {
    /// Capacités de la combinaison plateforme/appareil.
    pub capabilities: Capabilities,
    /// La protection est en pause (désactivation temporaire).
    pub protection_paused: bool,
    /// L'appareil est exclu de la protection.
    pub device_excluded: bool,
    /// La plateforme est sur la liste blanche.
    pub platform_allowlisted: bool,
}

/// Des seuils de confiance incohérents.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("le seuil de signalement ({report}) doit être inférieur ou égal aux seuils d'action")]
pub struct InvalidPolicy {
    /// Le seuil de signalement demandé.
    pub report: Confidence,
}

/// Les seuils de confiance de la décision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    report: Confidence,
    block: Confidence,
    skip: Confidence,
}

impl Policy {
    /// Seuils par défaut : signalement à partir de 50 %, action à partir de 95 %.
    pub const DEFAULT: Policy = Policy {
        report: const_pct(50),
        block: const_pct(95),
        skip: const_pct(95),
    };

    /// Des seuils personnalisés : en dessous de `report` la détection est
    /// ignorée ; il faut au moins `block` pour bloquer une requête et `skip`
    /// pour utiliser un saut officiel.
    pub fn new(report: Confidence, block: Confidence, skip: Confidence) -> Result<Policy, InvalidPolicy> {
        if report > block || report > skip {
            return Err(InvalidPolicy { report });
        }
        Ok(Policy { report, block, skip })
    }

    /// Seuil de signalement.
    pub const fn report(&self) -> Confidence {
        self.report
    }

    /// Seuil de blocage d'une requête.
    pub const fn block(&self) -> Confidence {
        self.block
    }

    /// Seuil d'utilisation d'un saut officiel.
    pub const fn skip(&self) -> Confidence {
        self.skip
    }
}

const fn const_pct(percent: u8) -> Confidence {
    match Confidence::new(percent) {
        Some(confidence) => confidence,
        None => Confidence::CERTAIN,
    }
}

impl Default for Policy {
    fn default() -> Policy {
        Policy::DEFAULT
    }
}

slug_enum! {
    /// L'action retenue.
    pub enum Action {
        /// Ne rien faire, ne rien signaler.
        Pass => "pass",
        /// Ne rien faire, mais montrer la détection à l'utilisateur.
        Report => "report",
        /// Bloquer la requête réseau (réponse DNS vide).
        BlockRequest => "block-request",
        /// Demander au lecteur d'utiliser sa fonction de saut officielle.
        OfficialSkip => "official-skip",
    }
}

impl Action {
    /// Vrai si l'action neutralise la publicité ou le traqueur.
    pub const fn neutralizes(self) -> bool {
        matches!(self, Action::BlockRequest | Action::OfficialSkip)
    }
}

slug_enum! {
    /// La raison de la décision, enregistrée dans le journal local.
    pub enum Reason {
        /// La protection est en pause.
        Paused => "paused",
        /// L'appareil est exclu.
        DeviceExcluded => "device-excluded",
        /// La plateforme est sur la liste blanche.
        PlatformAllowlisted => "platform-allowlisted",
        /// L'événement n'est pas une publicité.
        NotAnAd => "not-an-ad",
        /// La confiance est sous le seuil de signalement.
        LowConfidence => "low-confidence",
        /// La confiance est sous le seuil d'action.
        BelowActionThreshold => "below-action-threshold",
        /// La publicité fait partie du flux vidéo : bloquer une requête couperait le programme.
        InsideStream => "inside-stream",
        /// La combinaison plateforme/appareil ne permet pas cette action.
        NotSupported => "not-supported",
        /// La requête est bloquée.
        Blocked => "blocked",
        /// Le saut officiel du lecteur est utilisé.
        Skipped => "skipped",
    }
}

impl Reason {
    /// L'explication affichée à l'utilisateur.
    pub const fn explain(self) -> &'static str {
        match self {
            Reason::Paused => "la protection est en pause",
            Reason::DeviceExcluded => "l'appareil est exclu de la protection",
            Reason::PlatformAllowlisted => "la plateforme est sur la liste blanche",
            Reason::NotAnAd => "ce n'est pas une publicité",
            Reason::LowConfidence => "la confiance est trop faible pour signaler",
            Reason::BelowActionThreshold => "la confiance est trop faible pour agir",
            Reason::InsideStream => "la publicité est intégrée au flux : la bloquer couperait le programme",
            Reason::NotSupported => "cette action n'est pas possible sur cette plateforme et cet appareil",
            Reason::Blocked => "requête publicitaire bloquée",
            Reason::Skipped => "saut officiel du lecteur utilisé",
        }
    }
}

/// Une décision : l'action et sa raison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// L'action retenue.
    pub action: Action,
    /// Sa raison.
    pub reason: Reason,
}

impl Decision {
    const fn new(action: Action, reason: Reason) -> Decision {
        Decision { action, reason }
    }
}

/// Choisit l'action autorisée pour `detection`.
///
/// Dans l'ordre :
///
/// 1. la pause, l'exclusion de l'appareil et la liste blanche de la plateforme
///    l'emportent sur tout le reste ;
/// 2. une transition de programme n'est jamais traitée comme une publicité ;
/// 3. sous le seuil de signalement, rien n'est fait ;
/// 4. une publicité intégrée au flux n'est jamais bloquée par le réseau, car
///    ses segments arrivent avec ceux du programme ;
/// 5. une action n'est prise que si la combinaison plateforme/appareil la
///    permet et si la confiance atteint son seuil ; sinon la détection est
///    seulement signalée.
pub fn decide(detection: &Detection, context: &Context, policy: &Policy) -> Decision {
    if context.protection_paused {
        return Decision::new(Action::Pass, Reason::Paused);
    }
    if context.device_excluded {
        return Decision::new(Action::Pass, Reason::DeviceExcluded);
    }
    if context.platform_allowlisted {
        return Decision::new(Action::Pass, Reason::PlatformAllowlisted);
    }
    if !detection.kind.is_actionable() {
        return Decision::new(Action::Pass, Reason::NotAnAd);
    }
    if detection.confidence < policy.report {
        return Decision::new(Action::Pass, Reason::LowConfidence);
    }

    let capabilities = context.capabilities;
    match detection.target {
        Target::Request { .. } => {
            if detection.kind == DetectionKind::StreamInsertedAd {
                Decision::new(Action::Report, Reason::InsideStream)
            } else if !capabilities.network_filtering {
                Decision::new(Action::Report, Reason::NotSupported)
            } else if detection.confidence < policy.block {
                Decision::new(Action::Report, Reason::BelowActionThreshold)
            } else {
                Decision::new(Action::BlockRequest, Reason::Blocked)
            }
        }
        Target::Playback => {
            if !capabilities.official_skip {
                Decision::new(Action::Report, Reason::NotSupported)
            } else if detection.confidence < policy.skip {
                Decision::new(Action::Report, Reason::BelowActionThreshold)
            } else {
                Decision::new(Action::OfficialSkip, Reason::Skipped)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::Source;

    fn pct(p: u8) -> Confidence {
        Confidence::new(p).unwrap_or_default()
    }

    fn request(kind: DetectionKind, confidence: u8) -> Detection {
        Detection {
            kind,
            confidence: pct(confidence),
            source: Source::Network,
            target: Target::Request {
                host: "ads.example.com".to_owned(),
            },
            platform: None,
            device: None,
        }
    }

    fn playback(kind: DetectionKind, confidence: u8) -> Detection {
        Detection {
            source: Source::Player,
            target: Target::Playback,
            ..request(kind, confidence)
        }
    }

    const ALL_CAPS: Context = Context {
        capabilities: Capabilities {
            network_filtering: true,
            official_skip: true,
        },
        protection_paused: false,
        device_excluded: false,
        platform_allowlisted: false,
    };

    fn action(detection: &Detection, context: &Context) -> (Action, Reason) {
        let d = decide(detection, context, &Policy::DEFAULT);
        (d.action, d.reason)
    }

    #[test]
    fn requete_publicitaire_certaine_bloquee() {
        let d = request(DetectionKind::AdRequest, 100);
        assert_eq!(action(&d, &ALL_CAPS), (Action::BlockRequest, Reason::Blocked));
    }

    #[test]
    fn traqueur_bloque() {
        let d = request(DetectionKind::Tracker, 100);
        assert_eq!(action(&d, &ALL_CAPS).0, Action::BlockRequest);
    }

    #[test]
    fn saut_officiel_seulement_si_valide() {
        let d = playback(DetectionKind::MidRoll, 99);
        assert_eq!(action(&d, &ALL_CAPS), (Action::OfficialSkip, Reason::Skipped));
        let sans_saut = Context {
            capabilities: Capabilities {
                official_skip: false,
                ..ALL_CAPS.capabilities
            },
            ..ALL_CAPS
        };
        assert_eq!(action(&d, &sans_saut), (Action::Report, Reason::NotSupported));
    }

    #[test]
    fn pub_integree_au_flux_jamais_bloquee_par_le_reseau() {
        // Non-régression : bloquer ces requêtes couperait le programme.
        for confidence in [50, 95, 100] {
            let d = request(DetectionKind::StreamInsertedAd, confidence);
            assert_eq!(action(&d, &ALL_CAPS), (Action::Report, Reason::InsideStream));
        }
    }

    #[test]
    fn transition_de_programme_jamais_traitee() {
        for d in [
            request(DetectionKind::ProgramTransition, 100),
            playback(DetectionKind::ProgramTransition, 100),
        ] {
            assert_eq!(action(&d, &ALL_CAPS), (Action::Pass, Reason::NotAnAd));
        }
    }

    #[test]
    fn confiance_incertaine() {
        let d = playback(DetectionKind::Sponsorship, 54);
        assert_eq!(
            action(&d, &ALL_CAPS),
            (Action::Report, Reason::BelowActionThreshold)
        );
        let d = playback(DetectionKind::Sponsorship, 49);
        assert_eq!(action(&d, &ALL_CAPS), (Action::Pass, Reason::LowConfidence));
    }

    #[test]
    fn sans_capacite_rien_n_est_neutralise() {
        let context = Context::default();
        for kind in DetectionKind::ALL {
            for d in [request(*kind, 100), playback(*kind, 100)] {
                assert!(!decide(&d, &context, &Policy::DEFAULT).action.neutralizes());
            }
        }
    }

    #[test]
    fn exceptions_prioritaires() {
        let d = request(DetectionKind::AdRequest, 100);
        let cases = [
            (
                Context {
                    protection_paused: true,
                    ..ALL_CAPS
                },
                Reason::Paused,
            ),
            (
                Context {
                    device_excluded: true,
                    ..ALL_CAPS
                },
                Reason::DeviceExcluded,
            ),
            (
                Context {
                    platform_allowlisted: true,
                    ..ALL_CAPS
                },
                Reason::PlatformAllowlisted,
            ),
        ];
        for (context, reason) in cases {
            assert_eq!(action(&d, &context), (Action::Pass, reason));
        }
    }

    #[test]
    fn seuils() {
        assert!(Policy::new(pct(60), pct(90), pct(99)).is_ok());
        assert!(Policy::new(pct(91), pct(90), pct(99)).is_err());
        assert!(Policy::new(pct(91), pct(99), pct(90)).is_err());
        let strict = Policy::new(pct(50), pct(100), pct(100)).unwrap_or_default();
        let d = request(DetectionKind::AdRequest, 99);
        assert_eq!(decide(&d, &ALL_CAPS, &strict).action, Action::Report);
    }

    #[test]
    fn chaque_raison_est_expliquee() {
        for reason in Reason::ALL {
            assert!(!reason.explain().is_empty());
        }
    }
}
