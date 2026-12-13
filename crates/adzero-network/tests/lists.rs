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
