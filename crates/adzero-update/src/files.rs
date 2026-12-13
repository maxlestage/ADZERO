//! Les fichiers de listes : la version en service et la précédente.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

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
    pub fn install(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let current = self.current(name);
        let temporary = self.dir.join(format!("{name}.txt.new"));
        {
            let mut file = File::create(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        if self.has_current(name) {
            fs::rename(&current, self.previous(name))?;
        }
        fs::rename(&temporary, &current)?;
        self.sync_dir();
        Ok(())
    }

    /// Échange la version en service et la précédente. Faux s'il n'y a pas
    /// de version précédente.
    pub fn rollback(&self, name: &str) -> io::Result<bool> {
        let (current, previous) = (self.current(name), self.previous(name));
        if !previous.exists() {
            return Ok(false);
        }
        let swap = self.dir.join(format!("{name}.txt.swap"));
        fs::rename(&current, &swap)?;
        fs::rename(&previous, &current)?;
        fs::rename(&swap, &previous)?;
        self.sync_dir();
        Ok(true)
    }

    /// Supprime les fichiers de `name`.
    pub fn remove(&self, name: &str) -> io::Result<()> {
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
}
