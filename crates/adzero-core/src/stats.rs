//! Statistiques : publicités détectées, neutralisées, temps économisé.
//!
//! Règle du cahier des charges : le temps économisé n'est compté que pour une
//! publicité **effectivement neutralisée** dont la durée a été **mesurée**.
//! Aucune durée n'est estimée.

use std::ops::AddAssign;
use std::time::Duration;

use crate::detection::DetectionKind;
use crate::slug_enum;

slug_enum! {
    /// Le résultat constaté d'une action.
    pub enum OutcomeKind {
        /// La publicité ou le traqueur a été neutralisé.
        Neutralized => "neutralized",
        /// Rien n'a été neutralisé (signalement seul, ou aucune action).
        NotNeutralized => "not-neutralized",
        /// L'action a échoué ; le fonctionnement normal a été rétabli.
        Failed => "failed",
    }
}

/// Le résultat constaté d'une action, avec la durée mesurée s'il y en a une.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Neutralisé ; `measured` est la durée de publicité évitée, si elle a
    /// été mesurée (par exemple par le marqueur de fin de coupure du lecteur).
    Neutralized {
        /// Durée mesurée de la publicité évitée.
        measured: Option<Duration>,
    },
    /// Rien n'a été neutralisé.
    NotNeutralized,
    /// L'action a échoué.
    Failed,
}

impl Outcome {
    /// La nature du résultat, sans la durée.
    pub const fn kind(self) -> OutcomeKind {
        match self {
            Outcome::Neutralized { .. } => OutcomeKind::Neutralized,
            Outcome::NotNeutralized => OutcomeKind::NotNeutralized,
            Outcome::Failed => OutcomeKind::Failed,
        }
    }

    /// La durée mesurée, pour un résultat neutralisé.
    pub const fn measured(self) -> Option<Duration> {
        match self {
            Outcome::Neutralized { measured } => measured,
            _ => None,
        }
    }

    /// Le résultat de cette nature avec cette durée ; une durée n'a de sens
    /// que pour un résultat neutralisé et elle est ignorée sinon.
    pub const fn from_parts(kind: OutcomeKind, measured: Option<Duration>) -> Outcome {
        match kind {
            OutcomeKind::Neutralized => Outcome::Neutralized { measured },
            OutcomeKind::NotNeutralized => Outcome::NotNeutralized,
            OutcomeKind::Failed => Outcome::Failed,
        }
    }
}

/// Des statistiques agrégées.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Statistics {
    /// Publicités détectées (au moins signalées).
    pub ads_detected: u64,
    /// Publicités effectivement neutralisées.
    pub ads_neutralized: u64,
    /// Traqueurs bloqués.
    pub trackers_blocked: u64,
    /// Actions échouées (le fonctionnement normal a été rétabli).
    pub failures: u64,
    /// Temps économisé, mesuré.
    pub time_saved: Duration,
}

impl Statistics {
    /// La contribution d'un seul événement.
    pub fn of(kind: DetectionKind, outcome: Outcome) -> Statistics {
        let mut stats = Statistics::default();
        stats.record(kind, outcome);
        stats
    }

    /// Ajoute un événement de nature `kind` au résultat `outcome`.
    ///
    /// Les transitions de programme ne comptent pas.
    pub fn record(&mut self, kind: DetectionKind, outcome: Outcome) {
        if outcome == Outcome::Failed {
            self.failures += 1;
        }
        if kind == DetectionKind::Tracker {
            if outcome.kind() == OutcomeKind::Neutralized {
                self.trackers_blocked += 1;
            }
            return;
        }
        if !kind.is_ad() {
            return;
        }
        self.ads_detected += 1;
        if let Outcome::Neutralized { measured } = outcome {
            self.ads_neutralized += 1;
            self.time_saved += measured.unwrap_or(Duration::ZERO);
        }
    }
}

impl AddAssign for Statistics {
    fn add_assign(&mut self, other: Statistics) {
        self.ads_detected += other.ads_detected;
        self.ads_neutralized += other.ads_neutralized;
        self.trackers_blocked += other.trackers_blocked;
        self.failures += other.failures;
        self.time_saved += other.time_saved;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECONDS_30: Option<Duration> = Some(Duration::from_secs(30));

    #[test]
    fn temps_economise_seulement_si_neutralise_et_mesure() {
        let mut stats = Statistics::default();
        stats.record(
            DetectionKind::MidRoll,
            Outcome::Neutralized { measured: SECONDS_30 },
        );
        stats.record(DetectionKind::PreRoll, Outcome::Neutralized { measured: None });
        stats.record(DetectionKind::VideoAd, Outcome::NotNeutralized);
        stats.record(DetectionKind::VideoAd, Outcome::Failed);
        assert_eq!(stats.ads_detected, 4);
        assert_eq!(stats.ads_neutralized, 2);
        assert_eq!(stats.failures, 1);
        assert_eq!(stats.time_saved, Duration::from_secs(30));
    }

    #[test]
    fn duree_ignoree_hors_neutralisation() {
        let outcome = Outcome::from_parts(OutcomeKind::NotNeutralized, SECONDS_30);
        assert_eq!(outcome.measured(), None);
        assert_eq!(
            Statistics::of(DetectionKind::VideoAd, outcome).time_saved,
            Duration::ZERO
        );
    }

    #[test]
    fn traqueurs_et_transitions() {
        let mut stats = Statistics::of(
            DetectionKind::Tracker,
            Outcome::Neutralized { measured: SECONDS_30 },
        );
        stats += Statistics::of(DetectionKind::ProgramTransition, Outcome::NotNeutralized);
        assert_eq!(stats.trackers_blocked, 1);
        assert_eq!(stats.ads_detected, 0);
        assert_eq!(stats.time_saved, Duration::ZERO);
    }
}
