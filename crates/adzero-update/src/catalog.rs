//! Le catalogue des listes recommandées (`catalog.toml`) : publicités du
//! monde entier et de chaque région, ajoutées automatiquement.

use std::str::FromStr;
use std::sync::OnceLock;

use adzero_core::time::UnixSeconds;
use adzero_rules::ListCategory;
use adzero_storage::{Store, StoreError};
use serde::Deserialize;

/// Réglage : noms des listes du catalogue déjà proposées (séparés par des
/// virgules). Une liste proposée puis retirée par l'utilisateur n'est pas
/// remise.
pub const OFFERED_SETTING: &str = "lists.catalog";

/// Où les listes servent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Passerelle : mémoire confortable, listes complètes.
    Gateway,
    /// Téléphone ou tablette : environ 100 000 domaines au plus.
    Mobile,
}

/// Une liste du catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogList {
    /// Nom court de la source (`adguard-dns`, `japon`...).
    pub name: String,
    /// Titre donné par son éditeur.
    pub title: String,
    /// Adresse de téléchargement (HTTPS).
    pub url: String,
    /// Catégorie.
    pub category: ListCategory,
    /// Zone couverte, en français (« Monde », « Japon »...).
    pub zone: String,
    /// Pays couverts (codes ISO 3166 en minuscules) ; vide pour le monde.
    pub countries: Vec<String>,
    /// Sur la passerelle.
    pub gateway: bool,
    /// Sur les téléphones et tablettes.
    pub mobile: bool,
}

impl CatalogList {
    /// La liste sert-elle pour ce profil ?
    pub fn in_profile(&self, profile: Profile) -> bool {
        match profile {
            Profile::Gateway => self.gateway,
            Profile::Mobile => self.mobile,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalog {
    list: Vec<RawList>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    name: String,
    title: String,
    url: String,
    category: String,
    zone: String,
    countries: Vec<String>,
    profiles: Vec<String>,
}

fn parse(text: &str) -> Result<Vec<CatalogList>, String> {
    let raw: RawCatalog = toml::from_str(text).map_err(|e| e.to_string())?;
    raw.list
        .into_iter()
        .map(|l| {
            let category = ListCategory::from_str(&l.category).map_err(|e| format!("{} : {e}", l.name))?;
            if let Some(p) = l
                .profiles
                .iter()
                .find(|p| !matches!(p.as_str(), "passerelle" | "mobile"))
            {
                return Err(format!("{} : profil inconnu « {p} »", l.name));
            }
            Ok(CatalogList {
                gateway: l.profiles.iter().any(|p| p == "passerelle"),
                mobile: l.profiles.iter().any(|p| p == "mobile"),
                name: l.name,
                title: l.title,
                url: l.url,
                category,
                zone: l.zone,
                countries: l.countries,
            })
        })
        .collect()
}

/// Le catalogue intégré. Sa validité est vérifiée par les tests : en cas
/// d'erreur, il serait vide (aucune liste ajoutée), jamais faux.
pub fn catalog() -> &'static [CatalogList] {
    static CATALOG: OnceLock<Vec<CatalogList>> = OnceLock::new();
    CATALOG.get_or_init(|| parse(include_str!("../catalog.toml")).unwrap_or_default())
}

/// Ajoute les listes du catalogue de `profile` qui n'ont jamais été
/// proposées. Une source du même nom déjà présente est gardée telle quelle.
/// Renvoie les noms des listes ajoutées (à télécharger ensuite).
pub fn add_catalog(store: &Store, profile: Profile, now: UnixSeconds) -> Result<Vec<String>, StoreError> {
    let mut offered: Vec<String> = store
        .setting(OFFERED_SETTING)?
        .map(|s| {
            s.split(',')
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut added = Vec::new();
    for list in catalog().iter().filter(|l| l.in_profile(profile)) {
        if offered.iter().any(|n| n == &list.name) {
            continue;
        }
        if store.list_source(&list.name)?.is_none() {
            store.add_list_source(&list.name, &list.url, list.category, now)?;
            added.push(list.name.clone());
        }
        offered.push(list.name.clone());
    }
    store.set_setting(OFFERED_SETTING, &offered.join(","))?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::check_url;

    #[test]
    fn catalogue_valide() {
        let lists = parse(include_str!("../catalog.toml")).unwrap();
        assert_eq!(lists.len(), catalog().len());
        assert!(lists.len() >= 30, "toutes les régions");
        let mut names = std::collections::HashSet::new();
        let mut urls = std::collections::HashSet::new();
        for l in &lists {
            adzero_storage::validate_list_name(&l.name).unwrap();
            assert!(l.url.starts_with("https://"), "{}", l.name);
            check_url(&l.url).unwrap();
            assert!(names.insert(&l.name), "nom en double : {}", l.name);
            assert!(urls.insert(&l.url), "adresse en double : {}", l.url);
            assert!(l.gateway || l.mobile, "{} ne sert nulle part", l.name);
            assert!(
                l.countries
                    .iter()
                    .all(|c| c.len() == 2 && c.chars().all(|c| c.is_ascii_lowercase()))
            );
        }
        for profile in [Profile::Gateway, Profile::Mobile] {
            let world = lists
                .iter()
                .filter(|l| l.in_profile(profile) && l.countries.is_empty())
                .count();
            assert!(world >= 2, "listes mondiales pour {profile:?}");
        }
    }

    #[test]
    fn ajout_automatique() {
        let store = Store::open_in_memory().unwrap();
        let mobile = catalog().iter().filter(|l| l.mobile).count();
        let added = add_catalog(&store, Profile::Mobile, 1).unwrap();
        assert_eq!(added.len(), mobile);
        assert!(added.iter().any(|n| n == "hagezi-light"));
        assert!(
            !added.iter().any(|n| n == "adguard-dns"),
            "trop grande pour un téléphone"
        );

        // Rien de plus au second passage ; une liste retirée n'est pas remise.
        store.remove_list_source("japon").unwrap();
        assert!(add_catalog(&store, Profile::Mobile, 2).unwrap().is_empty());
        assert!(store.list_source("japon").unwrap().is_none());

        // Une liste nouvelle dans le catalogue (ici : celles de la passerelle) l'est.
        let more = add_catalog(&store, Profile::Gateway, 3).unwrap();
        assert!(more.iter().any(|n| n == "adguard-dns"));
        assert!(!more.iter().any(|n| n == "japon"));

        // Une source de l'utilisateur du même nom est gardée telle quelle.
        let store = Store::open_in_memory().unwrap();
        store
            .add_list_source("france", "https://exemple.org/ma-liste.txt", ListCategory::Ads, 1)
            .unwrap();
        let added = add_catalog(&store, Profile::Gateway, 2).unwrap();
        assert!(!added.iter().any(|n| n == "france"));
        assert_eq!(
            store.list_source("france").unwrap().unwrap().url,
            "https://exemple.org/ma-liste.txt"
        );
    }
}
