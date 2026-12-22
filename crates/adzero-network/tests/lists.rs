//! Rechargement des listes par la maintenance, sans réseau.

#![allow(clippy::unwrap_used)]

use std::fs::{self, File, FileTimes};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;

use adzero_dns::build_query;
use adzero_network::{Evaluation, FilterHandle, ListFile, Maintenance};
use adzero_rules::ListCategory;
use adzero_storage::Store;

const NOW: i64 = 1_800_000_000;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("adzero-network-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn blocked(filter: &FilterHandle, name: &str) -> bool {
    let query = build_query(1, name, 1);
    matches!(
        filter
            .get()
            .evaluate(&query, IpAddr::V4(Ipv4Addr::LOCALHOST), NOW),
        Evaluation::Block { .. }
    )
}

/// Remplace `path` comme le fait une mise à jour (fichier neuf puis
/// renommage), en lui donnant la même date que l'ancien.
fn replace_same_time(path: &Path, text: &str) {
    let modified = fs::metadata(path).unwrap().modified().unwrap();
    let temporary = path.with_extension("new");
    fs::write(&temporary, text).unwrap();
    File::options()
        .write(true)
        .open(&temporary)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
    fs::rename(&temporary, path).unwrap();
}

#[test]
fn un_fichier_remplace_dans_la_meme_milliseconde_est_relu() {
    let dir = scratch("meme-date");
    let path = dir.join("pubs.txt");
    // Même taille, même date : seul l'inode change.
    fs::write(&path, "0.0.0.0 aaa.example.com\n").unwrap();
    let filter = FilterHandle::default();
    let (_records, received) = sync_channel(10);
    let list = ListFile {
        path: path.clone(),
        category: ListCategory::Ads,
    };
    let mut maintenance = Maintenance::new(
        Store::open_in_memory().unwrap(),
        vec![list],
        filter.clone(),
        received,
    )
    .unwrap();
    assert!(blocked(&filter, "aaa.example.com"));

    replace_same_time(&path, "0.0.0.0 bbb.example.com\n");
    assert!(maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "bbb.example.com"));
    assert!(!blocked(&filter, "aaa.example.com"));
}

#[test]
fn changer_l_ensemble_des_listes() {
    let dir = scratch("ensemble");
    let ads = dir.join("pubs.txt");
    let trackers = dir.join("traqueurs.txt");
    fs::write(&ads, "0.0.0.0 ads.example.com\n").unwrap();
    fs::write(&trackers, "0.0.0.0 tracker.example.com\n").unwrap();
    let filter = FilterHandle::default();
    let (_records, received) = sync_channel(10);
    let file = |path: &Path, category| ListFile {
        path: path.to_owned(),
        category,
    };
    let mut maintenance = Maintenance::new(
        Store::open_in_memory().unwrap(),
        vec![file(&ads, ListCategory::Ads)],
        filter.clone(),
        received,
    )
    .unwrap();
    assert!(!blocked(&filter, "tracker.example.com"));

    maintenance
        .set_lists(
            vec![
                file(&ads, ListCategory::Ads),
                file(&trackers, ListCategory::Trackers),
            ],
            NOW,
        )
        .unwrap();
    assert!(blocked(&filter, "tracker.example.com"));
    assert_eq!(maintenance.lists().len(), 2);

    // Une liste illisible : rien ne change.
    let missing = dir.join("absente.txt");
    assert!(
        maintenance
            .set_lists(vec![file(&missing, ListCategory::Ads)], NOW)
            .is_err()
    );
    assert_eq!(maintenance.lists().len(), 2);
    assert!(blocked(&filter, "tracker.example.com"));
    assert!(blocked(&filter, "ads.example.com"));

    maintenance
        .set_lists(vec![file(&trackers, ListCategory::Trackers)], NOW)
        .unwrap();
    assert!(!blocked(&filter, "ads.example.com"));
}

#[test]
fn une_liste_supprimee_ne_bloque_pas_les_mises_a_jour_des_autres() {
    let dir = scratch("supprimee");
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    fs::write(&a, "0.0.0.0 a1.example.com\n").unwrap();
    fs::write(&b, "0.0.0.0 b1.example.com\n").unwrap();
    let filter = FilterHandle::default();
    let (_records, received) = sync_channel(10);
    let file = |path: &Path| ListFile {
        path: path.to_owned(),
        category: ListCategory::Ads,
    };
    let mut maintenance = Maintenance::new(
        Store::open_in_memory().unwrap(),
        vec![file(&a), file(&b)],
        filter.clone(),
        received,
    )
    .unwrap();
    assert!(blocked(&filter, "a1.example.com"));
    assert!(blocked(&filter, "b1.example.com"));

    // `adzero lists remove b` pendant que le service tourne : seule, la
    // disparition ne change rien.
    fs::remove_file(&b).unwrap();
    assert!(!maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "b1.example.com"));

    // Une mise à jour de a entre quand même en service ; b est retirée.
    replace_same_time(&a, "0.0.0.0 a2.example.com\n");
    assert!(maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "a2.example.com"));
    assert!(!blocked(&filter, "a1.example.com"));
    assert!(!blocked(&filter, "b1.example.com"));
    assert!(!maintenance.refresh(NOW).unwrap(), "rien n'a changé depuis");

    // b revient : elle est relue.
    fs::write(&b, "0.0.0.0 b2.example.com\n").unwrap();
    assert!(maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "b2.example.com"));
    assert!(blocked(&filter, "a2.example.com"));

    // Une liste illisible : les règles précédentes restent ; on réessaie au
    // prochain changement d'un fichier (ou au plus tard une minute après).
    fs::write(&b, [0xFF, 0xFE, b'\n']).unwrap();
    assert!(!maintenance.refresh(NOW).unwrap());
    assert!(!maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "b2.example.com"));
    fs::write(&b, "0.0.0.0 b3.example.com\n").unwrap();
    assert!(maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "b3.example.com"));
    assert!(!blocked(&filter, "b2.example.com"));
}

/// Deux listes a et b chargées par une maintenance neuve.
fn two_lists(name: &str) -> (PathBuf, PathBuf, FilterHandle, Maintenance) {
    let dir = scratch(name);
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    fs::write(&a, "0.0.0.0 a1.example.com\n").unwrap();
    fs::write(&b, "0.0.0.0 b1.example.com\n").unwrap();
    let filter = FilterHandle::default();
    let (_records, received) = sync_channel(10);
    let file = |path: &Path| ListFile {
        path: path.to_owned(),
        category: ListCategory::Ads,
    };
    let maintenance = Maintenance::new(
        Store::open_in_memory().unwrap(),
        vec![file(&a), file(&b)],
        filter.clone(),
        received,
    )
    .unwrap();
    assert!(blocked(&filter, "a1.example.com"));
    assert!(blocked(&filter, "b1.example.com"));
    (a, b, filter, maintenance)
}

/// Réécrit `path` sur place (même inode) en lui donnant la date `modified`.
fn rewrite_in_place(path: &Path, bytes: &[u8], modified: std::time::SystemTime) {
    fs::write(path, bytes).unwrap();
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(modified))
        .unwrap();
}

#[test]
fn une_lecture_manquee_est_reessayee_meme_sans_changement_de_fichier() {
    let (a, b, filter, mut maintenance) = two_lists("reessai");
    // b devient illisible (même taille, même inode, nouvelle date) en même
    // temps que a est mise à jour : rien n'entre en service.
    let modified = fs::metadata(&b).unwrap().modified().unwrap() + std::time::Duration::from_secs(1);
    rewrite_in_place(&b, b"\xFF\xFE0.0.0 b2.example.com\n", modified);
    replace_same_time(&a, "0.0.0.0 a2.example.com\n");
    assert!(!maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "a1.example.com"));
    assert!(!blocked(&filter, "a2.example.com"));
    assert!(blocked(&filter, "b1.example.com"));

    // b est réparée sans que ses dates, sa taille ni son inode changent :
    // rien ne signale le retour, mais la lecture est réessayée une minute
    // plus tard au plus.
    let failed = fs::metadata(&b).unwrap();
    rewrite_in_place(&b, b"0.0.0.0 b2.example.com\n", modified);
    let repaired = fs::metadata(&b).unwrap();
    assert_eq!(failed.len(), repaired.len());
    assert_eq!(failed.modified().unwrap(), repaired.modified().unwrap());
    assert!(!maintenance.refresh(NOW + 30).unwrap(), "pas avant une minute");
    assert!(!blocked(&filter, "a2.example.com"));
    assert!(maintenance.refresh(NOW + 60).unwrap());
    assert!(blocked(&filter, "a2.example.com"));
    assert!(blocked(&filter, "b2.example.com"));
    assert!(!blocked(&filter, "a1.example.com"));
    assert!(!blocked(&filter, "b1.example.com"));
    assert!(!maintenance.refresh(NOW + 120).unwrap(), "rien n'a changé depuis");
}

#[cfg(unix)]
#[test]
fn une_liste_rendue_lisible_par_chmod_entre_en_service() {
    use std::os::unix::fs::PermissionsExt;

    let (_, b, filter, mut maintenance) = two_lists("droits");
    // Une mise à jour de b installée avec des droits trop stricts.
    replace_same_time(&b, "0.0.0.0 b2.example.com\n");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&b).is_ok() {
        // L'administrateur (root) lit tout : l'échec n'est pas reproductible,
        // l'essai précédent couvre le même cas sans droits.
        eprintln!("essai des droits sauté : ce processus lit un fichier en mode 000");
        return;
    }
    assert!(!maintenance.refresh(NOW).unwrap());
    assert!(blocked(&filter, "b1.example.com"));
    assert!(!blocked(&filter, "b2.example.com"));

    // `chmod 644` ne change que le ctime : contenu, date, taille et inode
    // restent ceux de l'échec.
    let before = fs::metadata(&b).unwrap();
    fs::set_permissions(&b, fs::Permissions::from_mode(0o644)).unwrap();
    let after = fs::metadata(&b).unwrap();
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert!(!maintenance.refresh(NOW + 59).unwrap(), "pas avant une minute");
    assert!(maintenance.refresh(NOW + 60).unwrap());
    assert!(blocked(&filter, "b2.example.com"));
    assert!(!blocked(&filter, "b1.example.com"));
    assert!(blocked(&filter, "a1.example.com"));
}

#[test]
fn changer_les_listes_libere_d_abord_le_filtre_remplace() {
    let (a, b, filter, mut maintenance) = two_lists("liberation");
    // Un rechargement : le filtre d'avant est gardé jusqu'au tour suivant.
    let replaced = std::sync::Arc::downgrade(&filter.get());
    replace_same_time(&a, "0.0.0.0 a2.example.com\n");
    assert!(maintenance.refresh(NOW).unwrap());
    assert!(replaced.upgrade().is_some());

    // Un nouvel ensemble de listes le libère avant de relire les fichiers,
    // même si la relecture échoue : jamais trois jeux de règles à la fois.
    let missing = a.with_file_name("absente.txt");
    let file = |path: &Path| ListFile {
        path: path.to_owned(),
        category: ListCategory::Ads,
    };
    assert!(
        maintenance
            .set_lists(vec![file(&b), file(&missing)], NOW)
            .is_err()
    );
    assert!(replaced.upgrade().is_none());
    assert!(blocked(&filter, "a2.example.com"));
    assert!(blocked(&filter, "b1.example.com"));
}

#[test]
fn la_maintenance_note_si_la_decouverte_est_active() {
    use adzero_network::doctor::{DISCOVERY_SETTING, Level, store_checks};
    use std::sync::atomic::AtomicBool;

    let dir = scratch("decouverte");
    let list = dir.join("pubs.txt");
    fs::write(&list, "0.0.0.0 ads.example.com\n").unwrap();
    let db = dir.join("adzero.db");
    for (clients, expected) in [
        (None, "0"),
        (Some(adzero_network::discovery::ClientLog::default()), "1"),
    ] {
        let (_records, received) = sync_channel(10);
        let mut maintenance = Maintenance::new(
            Store::open(&db).unwrap(),
            vec![ListFile {
                path: list.clone(),
                category: ListCategory::Ads,
            }],
            FilterHandle::default(),
            received,
        )
        .unwrap();
        maintenance.clients = clients;
        maintenance.run(&AtomicBool::new(true));
        let store = Store::open(&db).unwrap();
        assert_eq!(
            store.setting(DISCOVERY_SETTING).unwrap().as_deref(),
            Some(expected)
        );
        let network = store_checks(&store, NOW)
            .unwrap()
            .into_iter()
            .find(|c| c.id == "network")
            .unwrap();
        // Sans découverte, aucun appareil vu n'est un signe de rien.
        let level = if expected == "0" {
            Level::Ok
        } else {
            Level::Warning
        };
        assert_eq!(network.level, level, "{network:?}");
    }
}
