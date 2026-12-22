//! Les fichiers de listes : la version en service et la précédente.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

/// Sérialise les installations et retours arrière dans ce processus (la
/// passerelle met à jour dans un fil et sur demande de l'API dans un autre).
static INSTALL: Mutex<()> = Mutex::new(());

/// Numéro des fichiers temporaires de ce processus.
static TEMPORARY: AtomicU64 = AtomicU64::new(0);

/// Le droit exclusif d'écrire dans un dossier de listes : verrou du
/// processus, plus un verrou du dossier (`flock`) contre un autre processus
/// (`adzero lists update` pendant que le service tourne). Libéré à la fin
/// de sa portée.
struct Exclusive {
    _process: MutexGuard<'static, ()>,
    _dir: Option<File>,
}

/// Le dossier des listes téléchargées : `<nom>.txt` (en service) et
/// `<nom>.prev.txt` (version précédente).
#[derive(Debug, Clone)]
pub struct ListDir {
    dir: PathBuf,
}

impl ListDir {
    /// Le dossier `dir`, créé au besoin.
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<ListDir> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(ListDir { dir })
    }

    /// Le dossier `lists` à côté de la base `db`.
    pub fn beside(db: &Path) -> io::Result<ListDir> {
        let parent = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ListDir::new(parent.join("lists"))
    }

    /// Le dossier.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Le fichier de la version en service de la liste `name`.
    pub fn current(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.txt"))
    }

    /// Le fichier de la version précédente de la liste `name`.
    pub fn previous(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.prev.txt"))
    }

    /// Vrai si une version non vide de `name` est en service.
    pub fn has_current(&self, name: &str) -> bool {
        fs::metadata(self.current(name)).is_ok_and(|m| m.len() > 0)
    }

    /// Crée un fichier vide pour `name` s'il n'y en a pas, pour que la
    /// passerelle le surveille avant le premier téléchargement.
    pub fn ensure_exists(&self, name: &str) -> io::Result<PathBuf> {
        let path = self.current(name);
        if !path.exists() {
            File::create(&path)?;
        }
        Ok(path)
    }

    /// Installe `bytes` comme version en service de `name`, de façon atomique ;
    /// la version remplacée devient la version précédente.
    ///
    /// Deux installations de la même liste ne se chevauchent jamais, le
    /// fichier en service existe à tout instant, et réinstaller le même
    /// contenu ne remplace pas la version précédente.
    pub fn install(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let _exclusive = self.exclusive(name);
        let current = self.current(name);
        if self.has_current(name) && same_content(&current, bytes) {
            return Ok(());
        }
        let temporary = self.temporary(name)?;
        let result = (|| {
            {
                let mut file = OpenOptions::new().write(true).open(&temporary)?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            if self.has_current(name) {
                self.keep_as_previous(name)?;
            }
            fs::rename(&temporary, &current)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        self.sync_dir();
        Ok(())
    }

    /// Échange la version en service et la précédente. Faux s'il n'y a pas
    /// de version précédente.
    pub fn rollback(&self, name: &str) -> io::Result<bool> {
        let _exclusive = self.exclusive(name);
        let (current, previous) = (self.current(name), self.previous(name));
        if !previous.exists() {
            return Ok(false);
        }
        // La version en service est d'abord gardée sous un autre nom, puis
        // remplacée d'un seul renommage : le fichier en service ne manque
        // jamais.
        let saved = self.temporary(name)?;
        let result = link_or_copy(&current, &saved)
            .and_then(|()| fs::rename(&previous, &current))
            .and_then(|()| fs::rename(&saved, &previous));
        if result.is_err() {
            let _ = fs::remove_file(&saved);
        }
        result?;
        self.sync_dir();
        Ok(true)
    }

    /// Copie la version en service de `name` comme version précédente, sans
    /// jamais la retirer.
    fn keep_as_previous(&self, name: &str) -> io::Result<()> {
        let saved = self.temporary(name)?;
        let result =
            link_or_copy(&self.current(name), &saved).and_then(|()| fs::rename(&saved, self.previous(name)));
        if result.is_err() {
            let _ = fs::remove_file(&saved);
        }
        result
    }

    /// Un fichier temporaire nouveau et vide pour `name`, propre à cet appel.
    fn temporary(&self, name: &str) -> io::Result<PathBuf> {
        loop {
            let n = TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let path = self
                .dir
                .join(format!("{name}.txt.tmp-{}-{n}", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Prend le droit exclusif d'écrire les fichiers de listes de ce dossier,
    /// puis retire les fichiers temporaires de `name` laissés par une
    /// installation interrompue. Sans verrou de dossier possible (système
    /// qui ne le permet pas), seul le verrou du processus s'applique.
    fn exclusive(&self, name: &str) -> Exclusive {
        let process = INSTALL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = File::open(&self.dir).ok().filter(|dir| dir.lock().is_ok());
        if dir.is_some() {
            self.remove_temporaries(name);
        }
        Exclusive {
            _process: process,
            _dir: dir,
        }
    }

    /// Retire les fichiers temporaires de `name` (seulement sous verrou de
    /// dossier : aucun autre processus n'en écrit alors).
    fn remove_temporaries(&self, name: &str) {
        let prefix = format!("{name}.txt.tmp-");
        let legacy = [format!("{name}.txt.new"), format!("{name}.txt.swap")];
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            if file_name.starts_with(&prefix) || legacy.iter().any(|l| l == file_name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Supprime les fichiers de `name`.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        let _exclusive = self.exclusive(name);
        for path in [self.current(name), self.previous(name)] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// Rend les renommages durables (sans effet là où un dossier ne s'ouvre pas).
    fn sync_dir(&self) {
        if let Ok(dir) = File::open(&self.dir) {
            let _ = dir.sync_all();
        }
    }
}

/// Vrai si le fichier `path` contient exactement `bytes`.
fn same_content(path: &Path, bytes: &[u8]) -> bool {
    fs::metadata(path).is_ok_and(|m| m.len() == bytes.len() as u64)
        && fs::read(path).is_ok_and(|content| content == bytes)
}

/// Rend `from` aussi disponible sous `to` (qui existe déjà, vide) : lien
/// physique, ou copie là où le système de fichiers n'en fait pas.
fn link_or_copy(from: &Path, to: &Path) -> io::Result<()> {
    fs::remove_file(to)?;
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    fs::copy(from, to).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_et_retour_arriere() {
        let root = std::env::temp_dir().join(format!("adzero-listdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = ListDir::new(&root).unwrap_or_else(|e| panic!("{e}"));
        let read = |p: PathBuf| fs::read_to_string(p).unwrap_or_default();

        let path = dir.ensure_exists("pubs").unwrap_or_else(|e| panic!("{e}"));
        assert!(!dir.has_current("pubs"));
        assert!(!dir.rollback("pubs").unwrap_or(true));

        dir.install("pubs", b"v1").unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !dir.previous("pubs").exists(),
            "un fichier vide n'est pas une version"
        );
        dir.install("pubs", b"v2").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (read(path.clone()), read(dir.previous("pubs"))),
            ("v2".into(), "v1".into())
        );

        assert!(dir.rollback("pubs").unwrap_or(false));
        assert_eq!(
            (read(path.clone()), read(dir.previous("pubs"))),
            ("v1".into(), "v2".into())
        );
        assert!(dir.rollback("pubs").unwrap_or(false));
        assert_eq!(read(path), "v2");

        dir.remove("pubs").unwrap_or_else(|e| panic!("{e}"));
        dir.remove("pubs").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::read_dir(&root).map(|d| d.count()).unwrap_or(1), 0);
        let _ = fs::remove_dir_all(&root);
    }

    fn scratch(label: &str) -> (PathBuf, ListDir) {
        let root = std::env::temp_dir().join(format!("adzero-listdir-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = ListDir::new(&root).unwrap_or_else(|e| panic!("{e}"));
        (root, dir)
    }

    #[test]
    fn installations_simultanees() {
        // Deux mises à jour de la même liste en même temps (fil de mise à
        // jour et API, chacun avec son ListDir) : la version en service et
        // la précédente restent justes.
        let (root, dir) = scratch("simultanees");
        let read = |p: PathBuf| fs::read_to_string(p).unwrap_or_else(|e| panic!("{e}"));
        for round in 0..100 {
            let v1 = format!("v1-{round}");
            let v2 = format!("v2-{round}");
            dir.install("pubs", v1.as_bytes())
                .unwrap_or_else(|e| panic!("{e}"));
            std::thread::scope(|scope| {
                for _ in 0..2 {
                    let other = ListDir::new(&root).unwrap_or_else(|e| panic!("{e}"));
                    let v2 = v2.as_bytes();
                    scope.spawn(move || other.install("pubs", v2).unwrap_or_else(|e| panic!("{e}")));
                }
            });
            assert_eq!(read(dir.current("pubs")), v2, "tour {round}");
            assert_eq!(
                read(dir.previous("pubs")),
                v1,
                "tour {round} : version précédente perdue"
            );
        }
        // Aucun fichier temporaire ne reste.
        let mut names: Vec<String> = fs::read_dir(&root)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        assert_eq!(names, ["pubs.prev.txt", "pubs.txt"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn meme_contenu_garde_la_precedente() {
        let (root, dir) = scratch("meme");
        dir.install("pubs", b"v1").unwrap_or_else(|e| panic!("{e}"));
        dir.install("pubs", b"v2").unwrap_or_else(|e| panic!("{e}"));
        dir.install("pubs", b"v2").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::read(dir.previous("pubs")).unwrap_or_default(), b"v1");
        assert_eq!(fs::read(dir.current("pubs")).unwrap_or_default(), b"v2");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn la_version_en_service_ne_manque_jamais() {
        let (root, dir) = scratch("toujours");
        dir.install("pubs", b"v0").unwrap_or_else(|e| panic!("{e}"));
        let done = std::sync::atomic::AtomicBool::new(false);
        let missing = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let mut missing = 0;
                while !done.load(Ordering::Relaxed) {
                    if !dir.current("pubs").exists() {
                        missing += 1;
                    }
                }
                missing
            });
            for round in 0..300 {
                if round % 3 == 2 {
                    dir.rollback("pubs").unwrap_or_else(|e| panic!("{e}"));
                } else {
                    dir.install("pubs", format!("v{round}").as_bytes())
                        .unwrap_or_else(|e| panic!("{e}"));
                }
            }
            done.store(true, Ordering::Relaxed);
            watcher.join().unwrap_or(-1)
        });
        assert_eq!(missing, 0, "le fichier en service a manqué");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn temporaires_abandonnes_retires() {
        let (root, dir) = scratch("abandonnes");
        fs::write(root.join("pubs.txt.new"), b"x").unwrap_or_else(|e| panic!("{e}"));
        fs::write(root.join("pubs.txt.tmp-1-2"), b"x").unwrap_or_else(|e| panic!("{e}"));
        dir.install("pubs", b"v1").unwrap_or_else(|e| panic!("{e}"));
        dir.remove("pubs").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::read_dir(&root).map(|d| d.count()).unwrap_or(1), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
