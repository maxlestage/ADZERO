//! Recherche d'un nom d'hôte dans les règles.

use std::collections::{HashMap, HashSet};

use crate::domain::Domain;
use crate::parse::{ParsedList, RuleKind};

/// Un ensemble de domaines ; un domaine y est trouvé si lui-même ou l'un de
/// ses parents y figure.
///
/// La recherche coûte un accès à une table de hachage par label du nom
/// cherché, quelle que soit la taille de l'ensemble.
#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    names: HashSet<Box<str>>,
}

impl DomainSet {
    /// Un ensemble vide.
    pub fn new() -> DomainSet {
        DomainSet::default()
    }

    /// Ajoute `domain` ; vrai s'il n'y était pas.
    pub fn insert(&mut self, domain: &Domain) -> bool {
        self.names.insert(domain.as_str().into())
    }

    /// Retire `domain` ; vrai s'il y était.
    pub fn remove(&mut self, domain: &Domain) -> bool {
        self.names.remove(domain.as_str())
    }

    /// L'entrée la plus précise qui couvre `domain` : lui-même ou un parent.
    pub fn find(&self, domain: &Domain) -> Option<&str> {
        domain
            .suffixes()
            .find_map(|suffix| self.names.get(suffix).map(AsRef::as_ref))
    }

    /// Le nombre d'entrées.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Vrai si l'ensemble est vide.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// Domaines que nulle liste ne peut bloquer : les bloquer casserait la
/// connexion elle-même (détection de portail captif, test de connectivité,
/// heure réseau), pas une publicité. Leurs sous-domaines sont couverts.
pub const ESSENTIAL_DOMAINS: &[&str] = &[
    "captive.apple.com",
    "connectivitycheck.android.com",
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "network-test.debian.org",
    "nmcheck.gnome.org",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    // Zones entières des sondes NCSI de Windows (`ipv6.msftconnecttest.com`,
    // `dns.msftncsi.com`...) : elles ne servent qu'au test de connectivité.
    "msftconnecttest.com",
    "msftncsi.com",
    "connectivity-check.ubuntu.com",
    "pool.ntp.org",
    "time.apple.com",
    "time-ios.apple.com",
    "time-macos.apple.com",
    "time.android.com",
    "time.google.com",
    "time.windows.com",
];

/// Vrai si `host` est un domaine essentiel ou l'un de ses sous-domaines.
pub fn essential(host: &Domain) -> Option<&'static str> {
    host.suffixes()
        .find_map(|suffix| ESSENTIAL_DOMAINS.iter().copied().find(|e| *e == suffix))
}

/// D'où vient une exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowOrigin {
    /// Domaine essentiel au fonctionnement du réseau ([`ESSENTIAL_DOMAINS`]).
    Essential,
    /// Liste blanche de l'utilisateur.
    User,
    /// Exception d'une liste de filtrage (`@@||...^`).
    List,
}

/// La catégorie d'une liste de blocage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ListCategory {
    /// Domaines publicitaires.
    Ads,
    /// Traqueurs.
    Trackers,
}

impl ListCategory {
    /// Le slug stable : `ads` ou `trackers`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ListCategory::Ads => "ads",
            ListCategory::Trackers => "trackers",
        }
    }

    /// Le libellé affiché.
    pub const fn label(self) -> &'static str {
        match self {
            ListCategory::Ads => "publicités",
            ListCategory::Trackers => "traqueurs",
        }
    }
}

impl std::fmt::Display for ListCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

/// Une catégorie inconnue.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("« {0} » n'est pas une catégorie de liste (ads ou trackers)")]
pub struct UnknownCategory(pub String);

impl std::str::FromStr for ListCategory {
    type Err = UnknownCategory;

    fn from_str(s: &str) -> Result<ListCategory, UnknownCategory> {
        match s {
            "ads" => Ok(ListCategory::Ads),
            "trackers" => Ok(ListCategory::Trackers),
            _ => Err(UnknownCategory(s.to_owned())),
        }
    }
}

/// Le verdict pour un nom d'hôte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    /// Bloquer : `rule` est l'entrée de liste qui couvre le nom.
    Block {
        /// L'entrée de liste.
        rule: &'a str,
        /// La catégorie de la liste.
        category: ListCategory,
    },
    /// Autoriser explicitement : une exception couvre le nom.
    Allow {
        /// L'exception.
        rule: &'a str,
        /// Son origine.
        origin: AllowOrigin,
    },
    /// Aucune règle : laisser passer.
    NoMatch,
}

impl Verdict<'_> {
    /// Vrai pour un blocage.
    pub fn blocks(&self) -> bool {
        matches!(self, Verdict::Block { .. })
    }
}

/// Les règles actives : blocages, exceptions des listes et liste blanche de
/// l'utilisateur.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    block: HashMap<Box<str>, ListCategory>,
    allow_list: DomainSet,
    allow_user: DomainSet,
}

impl RuleSet {
    /// Aucune règle.
    pub fn new() -> RuleSet {
        RuleSet::default()
    }

    /// Ajoute les règles d'une liste publicitaire lue par
    /// [`parse_list`](crate::parse_list).
    pub fn add_list(&mut self, list: &ParsedList) {
        self.add_list_as(list, ListCategory::Ads);
    }

    /// Ajoute les règles d'une liste de la catégorie `category`. Un domaine
    /// présent dans les deux catégories est classé publicitaire.
    pub fn add_list_as(&mut self, list: &ParsedList, category: ListCategory) {
        for rule in &list.rules {
            match rule.kind {
                RuleKind::Block => {
                    let entry = self.block.entry(rule.domain.as_str().into()).or_insert(category);
                    *entry = (*entry).min(category);
                }
                RuleKind::Allow => {
                    self.allow_list.insert(&rule.domain);
                }
            }
        }
    }

    /// Ajoute `domain` à la liste blanche de l'utilisateur.
    pub fn allow_user(&mut self, domain: &Domain) {
        self.allow_user.insert(domain);
    }

    /// Retire `domain` de la liste blanche de l'utilisateur.
    pub fn disallow_user(&mut self, domain: &Domain) {
        self.allow_user.remove(domain);
    }

    /// Le nombre de domaines bloqués.
    pub fn blocked_count(&self) -> usize {
        self.block.len()
    }

    /// Le verdict pour `host`. Une exception (domaine essentiel, liste
    /// blanche de l'utilisateur, exception de liste) l'emporte toujours sur un
    /// blocage, même plus précis.
    pub fn check(&self, host: &Domain) -> Verdict<'_> {
        if let Some(rule) = essential(host) {
            return Verdict::Allow {
                rule,
                origin: AllowOrigin::Essential,
            };
        }
        if let Some(rule) = self.allow_user.find(host) {
            return Verdict::Allow {
                rule,
                origin: AllowOrigin::User,
            };
        }
        if let Some(rule) = self.allow_list.find(host) {
            return Verdict::Allow {
                rule,
                origin: AllowOrigin::List,
            };
        }
        host.suffixes()
            .find_map(|suffix| self.block.get_key_value(suffix))
            .map_or(Verdict::NoMatch, |(rule, category)| Verdict::Block {
                rule,
                category: *category,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_list;

    fn d(name: &str) -> Domain {
        Domain::parse(name).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn rules(text: &str) -> RuleSet {
        let mut set = RuleSet::new();
        set.add_list(&parse_list(text));
        set
    }

    #[test]
    fn sous_domaines_couverts_mais_pas_les_voisins() {
        let set = rules("ads.example.com");
        assert_eq!(
            set.check(&d("ads.example.com")),
            Verdict::Block {
                rule: "ads.example.com",
                category: ListCategory::Ads,
            }
        );
        assert_eq!(
            set.check(&d("eu.cdn.ads.example.com")),
            Verdict::Block {
                rule: "ads.example.com",
                category: ListCategory::Ads,
            }
        );
        assert_eq!(set.check(&d("example.com")), Verdict::NoMatch);
        assert_eq!(set.check(&d("badads.example.com")), Verdict::NoMatch);
        assert_eq!(set.check(&d("ads.example.com.evil.net")), Verdict::NoMatch);
    }

    #[test]
    fn entree_la_plus_precise() {
        let set = rules("example.com\nads.example.com");
        assert_eq!(
            set.check(&d("x.ads.example.com")),
            Verdict::Block {
                rule: "ads.example.com",
                category: ListCategory::Ads,
            }
        );
    }

    #[test]
    fn exception_toujours_prioritaire() {
        // Non-régression : une exception plus large qu'un blocage l'emporte.
        let mut set = rules("ads.video.example.com\n@@||video.example.com^");
        assert_eq!(
            set.check(&d("ads.video.example.com")),
            Verdict::Allow {
                rule: "video.example.com",
                origin: AllowOrigin::List
            }
        );
        set.allow_user(&d("ads.video.example.com"));
        assert_eq!(
            set.check(&d("ads.video.example.com")),
            Verdict::Allow {
                rule: "ads.video.example.com",
                origin: AllowOrigin::User
            }
        );
    }

    #[test]
    fn domaines_essentiels_jamais_bloques() {
        // Non-régression : une liste qui bloque apple.com ne coupe pas la
        // détection de portail captif des appareils Apple.
        let set = rules("apple.com\ncaptive.apple.com\nntp.org");
        assert_eq!(
            set.check(&d("captive.apple.com")),
            Verdict::Allow {
                rule: "captive.apple.com",
                origin: AllowOrigin::Essential
            }
        );
        assert!(!set.check(&d("0.fr.pool.ntp.org")).blocks());
        assert!(set.check(&d("ads.apple.com")).blocks());
        // Non-régression : sondes et serveurs d'heure qui ne sont pas des
        // sous-domaines des premières entrées (frères, autres zones).
        let parents = rules("apple.com\nandroid.com\nmsftncsi.com\nmsftconnecttest.com\nubuntu.com\n");
        for name in [
            "time-ios.apple.com",
            "time-macos.apple.com",
            "time.android.com",
            "ipv6.msftconnecttest.com",
            "www.msftconnecttest.com",
            "dns.msftncsi.com",
            "www.msftncsi.com",
            "connectivity-check.ubuntu.com",
        ] {
            assert!(!parents.check(&d(name)).blocks(), "{name}");
        }
        assert!(parents.check(&d("ads.ubuntu.com")).blocks());
        assert!(parents.check(&d("ads.android.com")).blocks());
        for name in ESSENTIAL_DOMAINS {
            assert!(Domain::parse(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn categories() {
        let mut set = RuleSet::new();
        set.add_list_as(
            &parse_list("t.example.net\nboth.example.org"),
            ListCategory::Trackers,
        );
        set.add_list_as(&parse_list("both.example.org"), ListCategory::Ads);
        assert_eq!(
            set.check(&d("x.t.example.net")),
            Verdict::Block {
                rule: "t.example.net",
                category: ListCategory::Trackers
            }
        );
        assert_eq!(
            set.check(&d("both.example.org")),
            Verdict::Block {
                rule: "both.example.org",
                category: ListCategory::Ads
            }
        );
        assert_eq!(set.blocked_count(), 2);
    }

    #[test]
    fn liste_blanche_utilisateur_reversible() {
        let mut set = rules("ads.example.com");
        set.allow_user(&d("ads.example.com"));
        assert!(!set.check(&d("ads.example.com")).blocks());
        set.disallow_user(&d("ads.example.com"));
        assert!(set.check(&d("ads.example.com")).blocks());
        assert_eq!(set.blocked_count(), 1);
    }
}
