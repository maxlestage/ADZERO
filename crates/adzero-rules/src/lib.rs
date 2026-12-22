//! # ADZERO RULES
//!
//! Les règles de filtrage réseau : lecture des listes publiques (format
//! `hosts`, liste de domaines, sous-ensemble sûr du format Adblock), listes
//! blanches, et recherche rapide d'un nom d'hôte.
//!
//! ## Principes
//!
//! - **Une exception l'emporte toujours sur un blocage.** Si un domaine ou
//!   l'un de ses parents est sur une liste blanche, rien n'est bloqué.
//! - **Une règle dont la portée est incertaine est écartée, pas élargie.** Une
//!   règle Adblock avec options (`$third-party`...) ou un chemin ne bloque
//!   qu'une partie du trafic d'un domaine : la transformer en blocage DNS du
//!   domaine entier pourrait couper un service légitime. Elle est donc
//!   ignorée et signalée, comme une règle cosmétique ou de script
//!   (`##`, `#$#`, `#%#`, `$$`...), qui ne vise qu'un élément de page.
//! - **Une règle trop large est refusée.** Un domaine d'un seul label (`com`)
//!   bloquerait tout un domaine de premier niveau.
//!
//! ```
//! use adzero_rules::{Domain, RuleSet, Verdict, parse_list};
//!
//! let list = parse_list("0.0.0.0 ads.example.com\n||tracker.example.net^\n@@||ok.ads.example.com^");
//! let mut rules = RuleSet::new();
//! rules.add_list(&list);
//!
//! let host = Domain::parse("eu.ads.example.com").unwrap();
//! assert!(matches!(rules.check(&host), Verdict::Block { rule: "ads.example.com", .. }));
//! let host = Domain::parse("ok.ads.example.com").unwrap();
//! assert!(matches!(rules.check(&host), Verdict::Allow { .. }));
//! ```

mod domain;
mod parse;
mod set;

pub use domain::{Domain, DomainError};
pub use parse::{ParsedList, Rule, RuleKind, SkipReason, Skipped, parse_list};
pub use set::{
    AllowOrigin, DomainSet, ESSENTIAL_DOMAINS, ListCategory, RuleSet, UnknownCategory, Verdict, essential,
};
