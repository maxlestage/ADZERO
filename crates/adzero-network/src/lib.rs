//! # ADZERO NETWORK
//!
//! Le serveur DNS filtrant de la passerelle : il répond aux appareils du
//! réseau domestique, bloque les domaines publicitaires et les traqueurs des
//! listes, et transmet tout le reste au résolveur amont.
//!
//! ## Fail-open
//!
//! - Une requête que le moteur ne comprend pas avec certitude est transmise
//!   telle quelle ([`Filter::evaluate`]).
//! - L'enregistrement des détections ne ralentit jamais une réponse : si la
//!   file est pleine, la détection est perdue, pas la requête.
//! - Une liste devenue illisible garde sa version précédente, et les autres
//!   aussi : aucune mise à jour de liste n'entre en service tant qu'elle
//!   reste illisible. Sa lecture est réessayée à chaque changement d'un
//!   fichier, et sinon au plus une fois par minute ; dès qu'elle réussit,
//!   les mises à jour en attente entrent en service. Une liste dont le
//!   fichier a été supprimé ne bloque pas les mises à jour des autres : elle
//!   est retirée au rechargement suivant.
//! - Si le résolveur amont ne répond pas, le client reçoit SERVFAIL et
//!   réessaie (au besoin sur son DNS secondaire).
//!
//! Pour qu'un arrêt complet de la passerelle ne coupe pas Internet, la
//! documentation recommande de garder le routeur comme DNS secondaire.

pub mod discovery;
pub mod doctor;
mod filter;
mod maintenance;
mod server;

pub use filter::{Evaluation, Filter, FilterHandle};
pub use maintenance::{DEFAULT_RETENTION_DAYS, ListFile, ListSummary, Maintenance, MaintenanceError};
pub use server::{Config, Server};
