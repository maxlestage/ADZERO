//! # ADZERO CORE
//!
//! Le cœur d'ADZERO : les types partagés par tous les modules (appareils,
//! détections, niveaux de confiance), la **politique de décision** qui
//! choisit l'action autorisée pour une détection, et les statistiques.
//!
//! Cette crate ne fait aucune entrée/sortie : elle ne lit ni le réseau ni le
//! disque, ce qui la rend entièrement testable et utilisable sur toutes les
//! plateformes (passerelle Linux, Android via Kotlin, Apple via Swift).
//!
//! ## Principe de sûreté
//!
//! Dans le doute, ADZERO ne fait rien. Une détection incertaine est au plus
//! *signalée* ; seule une détection sûre, sur une combinaison
//! plateforme/appareil dont la capacité a été validée, mène à une action.
//! Voir [`decision::decide`].

pub mod confidence;
pub mod decision;
pub mod detection;
pub mod device;
mod slug;
pub mod stats;
pub mod time;

pub use confidence::Confidence;
pub use decision::{Action, Capabilities, Context, Decision, Policy, Reason, decide};
pub use detection::{Detection, DetectionKind, Source, Target};
pub use device::{Device, DeviceId, DeviceKind, Mode};
pub use slug::UnknownSlug;
pub use stats::{Outcome, OutcomeKind, Statistics};
