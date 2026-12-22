//! Lecture des listes de filtrage.

use std::net::IpAddr;

use crate::domain::{Domain, DomainError};

/// Bloquer ou autoriser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// Bloquer le domaine et ses sous-domaines.
    Block,
    /// Autoriser le domaine et ses sous-domaines (exception).
    Allow,
}

/// Une règle de domaine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Bloquer ou autoriser.
    pub kind: RuleKind,
    /// Le domaine visé, sous-domaines compris.
    pub domain: Domain,
}

/// Pourquoi une ligne a été écartée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// Syntaxe non prise en charge : règle cosmétique, chemin, expression...
    Unsupported,
    /// Règle Adblock avec options : sa portée est plus étroite qu'un domaine entier.
    Options,
    /// Domaine invalide.
    InvalidDomain(DomainError),
    /// Domaine d'un seul label : la règle viserait tout un domaine de premier niveau.
    TooBroad,
    /// Nom local d'un fichier `hosts` (`localhost`...).
    LocalName,
}

impl SkipReason {
    /// L'explication affichée.
    pub fn explain(&self) -> String {
        match self {
            SkipReason::Unsupported => "syntaxe non prise en charge".to_owned(),
            SkipReason::Options => {
                "règle avec options : sa portée est plus étroite qu'un domaine entier".to_owned()
            }
            SkipReason::InvalidDomain(e) => format!("domaine invalide : {e}"),
            SkipReason::TooBroad => "règle trop large (un seul label)".to_owned(),
            SkipReason::LocalName => "nom local".to_owned(),
        }
    }
}

/// Une ligne écartée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// Numéro de ligne, à partir de 1.
    pub line: usize,
    /// La raison.
    pub reason: SkipReason,
}

/// Le résultat de la lecture d'une liste.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedList {
    /// Les règles retenues.
    pub rules: Vec<Rule>,
    /// Les lignes écartées.
    pub skipped: Vec<Skipped>,
}

/// Noms présents dans les fichiers `hosts` qui ne sont pas des domaines publicitaires.
const LOCAL_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

/// Lit une liste de filtrage.
///
/// Formats reconnus, ligne par ligne :
///
/// - commentaires : `# ...`, `! ...`, en-tête `[Adblock Plus 2.0]` ;
/// - `hosts` : `0.0.0.0 ads.example.com` (plusieurs noms possibles, commentaire
///   `# ...` permis en fin de ligne après un espace) ;
/// - domaine seul : `ads.example.com` ;
/// - Adblock : `||ads.example.com^` (blocage), `@@||ok.example.com^` (exception).
///
/// Toute autre ligne, dont les règles cosmétiques et de script (`##`, `#$#`,
/// `#%#`, `#@#`, `$$`...), est écartée et listée dans [`ParsedList::skipped`] ;
/// la lecture ne s'arrête jamais sur une erreur.
pub fn parse_list(text: &str) -> ParsedList {
    let mut list = ParsedList::default();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', '!', '[']) {
            continue;
        }
        let mut push = |result: Result<Rule, SkipReason>| match result {
            Ok(rule) => list.rules.push(rule),
            Err(reason) => list.skipped.push(Skipped { line, reason }),
        };
        // Le commentaire de fin de ligne n'est pas lu : une marque cosmétique
        // n'est cherchée que dans ce qui le précède.
        let content = without_comment(trimmed);
        if is_cosmetic(content) {
            push(Err(SkipReason::Unsupported));
        } else if let Some(rest) = trimmed.strip_prefix("@@") {
            push(adblock(rest, RuleKind::Allow));
        } else if trimmed.starts_with("||") {
            push(adblock(trimmed, RuleKind::Block));
        } else if content.contains('#') || is_spaced_cosmetic(content, &trimmed[content.len()..]) {
            // Un commentaire en fin de ligne est permis dans les fichiers
            // hosts, mais seulement après un espace : un « # » collé au nom
            // est une syntaxe inconnue, pas un commentaire.
            push(Err(SkipReason::Unsupported));
        } else {
            let mut tokens = content.split_whitespace();
            let first = tokens.next().unwrap_or_default();
            if first.parse::<IpAddr>().is_ok() {
                let mut any = false;
                for name in tokens {
                    any = true;
                    if LOCAL_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
                        push(Err(SkipReason::LocalName));
                    } else {
                        push(domain_rule(name, RuleKind::Block));
                    }
                }
                if !any {
                    push(Err(SkipReason::Unsupported));
                }
            } else if tokens.next().is_none() {
                push(domain_rule(first, RuleKind::Block));
            } else {
                push(Err(SkipReason::Unsupported));
            }
        }
    }
    list
}

/// Marques des règles cosmétiques, de script et de filtrage HTML (AdGuard,
/// Adblock Plus, uBlock Origin) : `##`, `#@#`, `#?#`, `#$#`, `#$?#`, `#%#`,
/// `#@$#`, `#@%#`, `#@?#`, `#?@#`, `$$`, `$@$`... Elles visent un élément de
/// page ou un script, jamais un domaine entier : la ligne est écartée.
const COSMETIC_MARKERS: &[&str] = &["##", "#@", "#?", "#$", "#%", "$$", "$@$"];

/// Vrai si la ligne est une règle cosmétique ou de script.
fn is_cosmetic(line: &str) -> bool {
    COSMETIC_MARKERS.iter().any(|marker| line.contains(marker))
}

/// Vrai pour une règle cosmétique mal espacée (`example.com ##.ad`,
/// `example.com\t#$#body{}`) : une ligne de domaine seul dont le
/// « commentaire » commence par une marque cosmétique. Dans le doute, rien :
/// la ligne est écartée plutôt que de bloquer le domaine entier. Une ligne
/// hosts (adresse en tête) garde son commentaire, quel qu'il soit.
fn is_spaced_cosmetic(content: &str, comment: &str) -> bool {
    let hosts = content
        .split_whitespace()
        .next()
        .is_some_and(|first| first.parse::<IpAddr>().is_ok());
    !hosts
        && ["##", "#@", "#?", "#$", "#%"]
            .iter()
            .any(|m| comment.starts_with(m))
}

/// La ligne sans son commentaire de fin : tout ce qui suit le premier « # »
/// précédé d'un espacement. Un « # » collé à ce qui précède n'ouvre pas de
/// commentaire (`example.com#$#...`, `example.com##.ad`).
fn without_comment(line: &str) -> &str {
    line.char_indices()
        .find(|&(at, c)| c == '#' && line[..at].ends_with(char::is_whitespace))
        .map_or(line, |(at, _)| &line[..at])
}

/// Une règle Adblock `||domaine^`, éventuellement suivie de `|`.
fn adblock(rule: &str, kind: RuleKind) -> Result<Rule, SkipReason> {
    let body = rule.strip_prefix("||").ok_or(SkipReason::Unsupported)?;
    let (name, after) = body.split_once('^').ok_or(SkipReason::Unsupported)?;
    match after {
        "" | "|" => domain_rule(name, kind),
        _ if after.starts_with('$') => Err(SkipReason::Options),
        _ => Err(SkipReason::Unsupported),
    }
}

fn domain_rule(name: &str, kind: RuleKind) -> Result<Rule, SkipReason> {
    if name.contains(['*', '/', '|', '^', '$']) {
        return Err(SkipReason::Unsupported);
    }
    let domain = Domain::parse(name).map_err(SkipReason::InvalidDomain)?;
    if domain.label_count() < 2 {
        return Err(SkipReason::TooBroad);
    }
    Ok(Rule { kind, domain })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<(RuleKind, String)> {
        parse_list(text)
            .rules
            .into_iter()
            .map(|r| (r.kind, r.domain.to_string()))
            .collect()
    }

    fn reasons(text: &str) -> Vec<(usize, SkipReason)> {
        parse_list(text)
            .skipped
            .into_iter()
            .map(|s| (s.line, s.reason))
            .collect()
    }

    #[test]
    fn formats_reconnus() {
        let text = "\
[Adblock Plus 2.0]
! commentaire
# commentaire
0.0.0.0 ads.example.com
127.0.0.1 a.example.net b.example.net # fin de ligne
:: v6.example.org
Plain.Example.com
||tracker.example.io^
||pixel.example.io^|
@@||ok.example.com^
";
        assert_eq!(
            rules(text),
            [
                (RuleKind::Block, "ads.example.com".to_owned()),
                (RuleKind::Block, "a.example.net".to_owned()),
                (RuleKind::Block, "b.example.net".to_owned()),
                (RuleKind::Block, "v6.example.org".to_owned()),
                (RuleKind::Block, "plain.example.com".to_owned()),
                (RuleKind::Block, "tracker.example.io".to_owned()),
                (RuleKind::Block, "pixel.example.io".to_owned()),
                (RuleKind::Allow, "ok.example.com".to_owned()),
            ]
        );
        assert!(reasons(text).is_empty());
    }

    #[test]
    fn portee_incertaine_ecartee() {
        let text = "\
||ads.example.com^$third-party
||example.com/ads/*
example.com##.banner
||ads.example.com
/banner[0-9]+/
*.ads.example.com
ads example com
0.0.0.0
";
        assert_eq!(
            reasons(text),
            [
                (1, SkipReason::Options),
                (2, SkipReason::Unsupported),
                (3, SkipReason::Unsupported),
                (4, SkipReason::Unsupported),
                (5, SkipReason::Unsupported),
                (6, SkipReason::Unsupported),
                (7, SkipReason::Unsupported),
                (8, SkipReason::Unsupported),
            ]
        );
    }

    #[test]
    fn regles_cosmetiques_et_de_script_ecartees() {
        // Non-régression : ces lignes visent un élément de page ou un script ;
        // couper au premier « # » en ferait le blocage du site entier.
        let text = "\
lemonde.fr#$#abort-on-property-read adsShown
chzzk.naver.com#$?#.webplayer > .wpc { remove: true; }
olx.ba#%#//scriptlet('abort-on-property-read', 'x')
a.com#@$#.x { display: none; }
a.com#@%#//scriptlet('x')
a.com#@?#.x:has(.y)
tapeciarnia.pl#?@#.x
postimees.ee#$#.article { display: none; }
kurzy.cz#$#abort-on-property-write s_back
example.com$$script[tag-content=\"ads\"]
example.com$@$script[tag-content=\"ads\"]
example.com#+js(set-constant, x, 0)
example.com#.ad
0.0.0.0 example.org#x
";
        let parsed = parse_list(text);
        assert!(parsed.rules.is_empty(), "{:?}", parsed.rules);
        assert_eq!(
            reasons(text),
            (1..=14)
                .map(|line| (line, SkipReason::Unsupported))
                .collect::<Vec<_>>()
        );
        // Un commentaire précédé d'un espace reste permis.
        assert_eq!(
            rules("0.0.0.0 ads.example.com #commentaire\nads.example.net\t# fin\n"),
            [
                (RuleKind::Block, "ads.example.com".to_owned()),
                (RuleKind::Block, "ads.example.net".to_owned()),
            ]
        );
    }

    #[test]
    fn marques_cosmetiques_dans_un_commentaire_de_fin() {
        // Non-régression : une marque cosmétique dans le commentaire de fin
        // d'une ligne valide n'écarte pas la ligne.
        let text = "\
0.0.0.0 ads.example.com #@author
0.0.0.0 ads2.example.com # pourquoi #?
127.0.0.1 ads3.example.com\t# voir #$# et #%#
ads4.example.com # coût : 5 $$
ads5.example.com # a ## b $@$ c
";
        let blocked = ["ads", "ads2", "ads3", "ads4", "ads5"]
            .map(|name| (RuleKind::Block, format!("{name}.example.com")));
        assert_eq!(rules(text), blocked);
        assert!(parse_list(text).skipped.is_empty());
        // Sans espacement avant, la marque n'ouvre pas de commentaire : la
        // ligne reste écartée, même suivie d'un vrai commentaire.
        let text = "\
example.com#$#body { display: none; } # note
example.com#%#//scriptlet('x') # note
example.com##+js(set-constant, x, 0)
example.com##.ad # note
0.0.0.0 example.org#@#x # note
example.com$$script # note
example.com ##.ad
example.com\t#$#body { display: none; }
example.com #%#//scriptlet('x')
example.com #@#.ad
example.com #?#div:has(.ad)
";
        let parsed = parse_list(text);
        assert!(parsed.rules.is_empty(), "{:?}", parsed.rules);
        assert_eq!(
            reasons(text),
            (1..=11)
                .map(|line| (line, SkipReason::Unsupported))
                .collect::<Vec<_>>()
        );
        // Une ligne qui commence par « ## » reste un commentaire, sans règle.
        assert_eq!(parse_list("##.ad\n"), ParsedList::default());
    }

    #[test]
    fn trop_large_local_invalide() {
        let text = "com\n||net^\n@@||org^\n127.0.0.1 localhost\n0.0.0.0 pub.télé.fr\n";
        assert_eq!(
            reasons(text),
            [
                (1, SkipReason::TooBroad),
                (2, SkipReason::TooBroad),
                (3, SkipReason::TooBroad),
                (4, SkipReason::LocalName),
                (5, SkipReason::InvalidDomain(DomainError::Character('é'))),
            ]
        );
    }
}
