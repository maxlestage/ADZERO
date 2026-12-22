//! La maintenance de la passerelle : enregistrement des détections par lots,
//! rechargement des listes et de la configuration, purge de l'historique.
//!
//! Un seul fil possède la base : le serveur DNS ne l'attend jamais.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

use adzero_core::time::{DAY, UnixSeconds, now};
use adzero_core::{Device, Policy};
use adzero_rules::{Domain, ListCategory, RuleSet, parse_list};
use adzero_storage::{DetectionRecord, Store, StoreError};
use thiserror::Error;

use crate::filter::{Filter, FilterHandle};

/// Nombre maximal de détections écrites en une transaction.
const BATCH: usize = 5_000;
/// Durée de conservation de l'historique détaillé par défaut, en jours.
pub const DEFAULT_RETENTION_DAYS: u32 = 30;
/// Délai, en secondes, avant de relire des listes dont la lecture a échoué
/// alors qu'aucun fichier n'a changé depuis : l'erreur peut avoir disparu
/// sans toucher aux fichiers (droits corrigés, trop de fichiers ouverts,
/// erreur d'entrée/sortie passagère).
const RETRY_FAILED_AFTER: UnixSeconds = 60;

/// Une liste de filtrage sur disque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListFile {
    /// Chemin du fichier.
    pub path: PathBuf,
    /// Catégorie : publicités ou traqueurs.
    pub category: ListCategory,
}

/// Une erreur de maintenance.
#[derive(Debug, Error)]
pub enum MaintenanceError {
    /// Erreur de la base.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Une liste illisible (au démarrage, ou dans un nouvel ensemble de listes).
    #[error("{} : {source}", path.display())]
    List {
        /// Le fichier.
        path: PathBuf,
        /// L'erreur de lecture.
        source: io::Error,
    },
}

/// L'état d'une liste : sa date de modification et son résumé. Les règles
/// elles-mêmes ne sont gardées qu'une fois, dans le jeu de règles partagé.
struct ListState {
    file: ListFile,
    stamp: Option<Stamp>,
    rules: usize,
    skipped: usize,
}

/// Le dernier rechargement manqué : les dates des fichiers à ce moment, et
/// l'heure du dernier essai.
struct Failure {
    stamps: Vec<Option<Stamp>>,
    at: UnixSeconds,
}

/// Tout ce qui, dans la base, change le filtre.
#[derive(PartialEq, Eq)]
struct Snapshot {
    allowed: Vec<Domain>,
    devices: Vec<Device>,
    paused_until: Option<UnixSeconds>,
}

/// Le résumé d'une liste chargée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSummary {
    /// Chemin.
    pub path: PathBuf,
    /// Catégorie.
    pub category: ListCategory,
    /// Règles retenues.
    pub rules: usize,
    /// Lignes écartées.
    pub skipped: usize,
}

/// La maintenance de la passerelle.
pub struct Maintenance {
    store: Store,
    lists: Vec<ListState>,
    base: Arc<RuleSet>,
    snapshot: Option<Snapshot>,
    filter: FilterHandle,
    /// Le filtre remplacé au dernier rechargement, gardé jusqu'au suivant :
    /// c'est ce fil qui le libère, pas un fil DNS qui l'utilisait encore.
    retired: Option<Arc<Filter>>,
    /// Le dernier rechargement manqué : on réessaie dès qu'un fichier change
    /// de nouveau, et sinon au plus une fois par minute
    /// (`RETRY_FAILED_AFTER`). L'échec n'est signalé qu'une fois par état
    /// des fichiers.
    failed: Option<Failure>,
    records: Receiver<DetectionRecord>,
    pending: Vec<DetectionRecord>,
    /// Intervalle de rechargement des listes et de la configuration.
    pub refresh: Duration,
    /// Durée de conservation de l'historique détaillé ; les statistiques
    /// agrégées sont gardées. Vaut aussi pour les appareils vus sur le réseau.
    pub retention_days: u32,
    /// Les appareils du réseau vus par le serveur, écrits dans la base à
    /// chaque rechargement (`Config::clients`).
    pub clients: Option<crate::discovery::ClientLog>,
}

impl Maintenance {
    /// Charge les listes et installe un premier filtre dans `filter`.
    ///
    /// Au démarrage, une liste illisible est une erreur : mieux vaut le dire
    /// que filtrer moins sans prévenir.
    pub fn new(
        store: Store,
        lists: Vec<ListFile>,
        filter: FilterHandle,
        records: Receiver<DetectionRecord>,
    ) -> Result<Maintenance, MaintenanceError> {
        let lists: Vec<ListState> = lists
            .into_iter()
            .map(|file| ListState {
                file,
                stamp: None,
                rules: 0,
                skipped: 0,
            })
            .collect();
        let mut maintenance = Maintenance {
            store,
            base: Arc::default(),
            lists,
            snapshot: None,
            filter,
            retired: None,
            failed: None,
            records,
            pending: Vec::new(),
            refresh: Duration::from_secs(5),
            retention_days: DEFAULT_RETENTION_DAYS,
            clients: None,
        };
        maintenance
            .reload_lists(false)
            .map_err(|(path, source)| MaintenanceError::List { path, source })?;
        maintenance.refresh(now())?;
        Ok(maintenance)
    }

    /// Les listes chargées.
    pub fn lists(&self) -> Vec<ListSummary> {
        self.lists
            .iter()
            .map(|l| ListSummary {
                path: l.file.path.clone(),
                category: l.file.category,
                rules: l.rules,
                skipped: l.skipped,
            })
            .collect()
    }

    /// Remplace l'ensemble des listes (une source ajoutée, retirée,
    /// désactivée) et installe le nouveau filtre. Si une liste est illisible,
    /// rien ne change : les listes et les règles précédentes restent.
    pub fn set_lists(&mut self, lists: Vec<ListFile>, now: UnixSeconds) -> Result<(), MaintenanceError> {
        // Comme dans `refresh` : le filtre remplacé au tour précédent est
        // libéré avant de construire le nouveau jeu de règles, pour n'en
        // garder que deux à la fois (celui en service et le nouveau).
        self.retired = None;
        let previous = std::mem::replace(
            &mut self.lists,
            lists
                .into_iter()
                .map(|file| ListState {
                    file,
                    stamp: None,
                    rules: 0,
                    skipped: 0,
                })
                .collect(),
        );
        if let Err((path, source)) = self.reload_lists(false) {
            self.lists = previous;
            return Err(MaintenanceError::List { path, source });
        }
        // Les règles ont changé : le prochain instantané doit être installé.
        self.snapshot = None;
        self.refresh(now)?;
        Ok(())
    }

    /// Recharge les listes modifiées et relit la configuration ; installe un
    /// nouveau filtre si quelque chose a changé. Renvoie vrai dans ce cas.
    ///
    /// Une liste devenue illisible garde sa version précédente, et les autres
    /// aussi : les règles ne sont gardées qu'une fois, toutes listes
    /// confondues, donc aucune mise à jour n'entre en service tant que cette
    /// liste reste illisible. La lecture est réessayée à chaque changement
    /// d'un fichier, et sinon au plus une fois par minute (une erreur
    /// passagère, des droits corrigés) ; l'échec n'est écrit au journal
    /// qu'une fois par état des fichiers. Dès que la lecture réussit, toutes
    /// les mises à jour en attente entrent en service ensemble.
    ///
    /// Une liste dont le fichier a disparu reste en service tant que rien
    /// d'autre ne change ; elle ne bloque pas pour autant les mises à jour
    /// des autres listes : au rechargement suivant, elle est retirée
    /// (`adzero lists remove`), et revient si le fichier réapparaît.
    pub fn refresh(&mut self, now: UnixSeconds) -> Result<bool, StoreError> {
        // Le filtre remplacé au tour précédent n'est plus utilisé par aucune
        // requête : il est libéré ici, hors du chemin des réponses.
        self.retired = None;
        let stamps: Vec<Option<Stamp>> = self
            .lists
            .iter()
            .map(|list| std::fs::metadata(&list.file.path).ok().map(|m| Stamp::of(&m)))
            .collect();
        let lists_changed = self
            .lists
            .iter()
            .zip(&stamps)
            .any(|(list, stamp)| stamp.is_some() && *stamp != list.stamp);
        // Après un échec, on réessaie si un fichier a changé depuis, ou si le
        // dernier essai date (une horloge revenue en arrière compte aussi).
        let same_failure = self.failed.as_ref().filter(|f| f.stamps == stamps);
        let retry_due = same_failure.is_none_or(|f| now < f.at || now - f.at >= RETRY_FAILED_AFTER);
        let same_failure = same_failure.is_some();
        let lists_changed = lists_changed
            && retry_due
            && match self.reload_lists(true) {
                Ok(()) => true,
                Err((path, e)) => {
                    if !same_failure {
                        eprintln!(
                            "adzero : {} illisible, les listes précédentes restent en service : {e}",
                            path.display()
                        );
                    }
                    self.failed = Some(Failure { stamps, at: now });
                    false
                }
            };
        let snapshot = Snapshot {
            allowed: self.store.allowed_domains()?,
            devices: self.store.devices()?,
            paused_until: self.store.paused_until(now)?,
        };
        if !lists_changed && self.snapshot.as_ref() == Some(&snapshot) {
            return Ok(false);
        }
        self.retired = Some(
            self.filter.set(
                Filter::new(
                    self.base.clone(),
                    &snapshot.devices,
                    snapshot.paused_until,
                    Policy::DEFAULT,
                )
                .with_allowed(&snapshot.allowed),
            ),
        );
        self.snapshot = Some(snapshot);
        Ok(true)
    }

    /// Relit toutes les listes et reconstruit le jeu de règles. Si une seule
    /// est illisible, rien ne change : les règles précédentes restent en
    /// service. Avec `missing_is_removed`, un fichier absent compte comme une
    /// liste vide (supprimée) au lieu d'être une erreur.
    fn reload_lists(&mut self, missing_is_removed: bool) -> Result<(), (PathBuf, io::Error)> {
        let mut base = RuleSet::new();
        let mut states = Vec::with_capacity(self.lists.len());
        for list in &self.lists {
            let (stamp, text) = match read_list(&list.file) {
                Ok(read) => read,
                Err(e) if missing_is_removed && e.kind() == io::ErrorKind::NotFound => {
                    if list.stamp.is_some() {
                        eprintln!(
                            "adzero : {} supprimée, ses règles sont retirées du filtre",
                            list.file.path.display()
                        );
                    }
                    (None, String::new())
                }
                Err(e) => return Err((list.file.path.clone(), e)),
            };
            let parsed = parse_list(&text);
            base.add_list_as(&parsed, list.file.category);
            states.push((stamp, parsed.rules.len(), parsed.skipped.len()));
        }
        for (list, (stamp, rules, skipped)) in self.lists.iter_mut().zip(states) {
            list.stamp = stamp;
            list.rules = rules;
            list.skipped = skipped;
        }
        self.base = Arc::new(base);
        self.failed = None;
        Ok(())
    }

    /// Écrit les détections reçues. Renvoie leur nombre.
    pub fn flush(&mut self) -> usize {
        self.pending.extend(self.records.try_iter().take(BATCH));
        if self.pending.is_empty() {
            return 0;
        }
        let batch = std::mem::take(&mut self.pending);
        match self.store.record_many(&batch) {
            Ok(ids) => ids.len(),
            Err(e) => {
                eprintln!("adzero : {} détections non enregistrées : {e}", batch.len());
                0
            }
        }
    }

    /// Supprime l'historique détaillé plus ancien que la durée de conservation,
    /// et oublie les appareils qui n'ont rien demandé depuis.
    pub fn purge(&self, now: UnixSeconds) -> Result<usize, StoreError> {
        let before = now - i64::from(self.retention_days) * DAY;
        self.store.purge_network_clients_before(before)?;
        self.store.purge_detections_before(before)
    }

    /// Écrit les appareils du réseau vus depuis la dernière fois.
    pub fn flush_clients(&mut self, now: UnixSeconds) -> Result<(), StoreError> {
        let Some(log) = &self.clients else {
            return Ok(());
        };
        self.store.record_network_clients(&log.take(), now)
    }

    /// Boucle de maintenance, jusqu'à ce que `stop` passe à vrai.
    pub fn run(mut self, stop: &AtomicBool) {
        // Le diagnostic doit savoir si les appareils du réseau sont notés.
        let discovery = if self.clients.is_some() { "1" } else { "0" };
        if let Err(e) = self
            .store
            .set_setting(crate::doctor::DISCOVERY_SETTING, discovery)
        {
            eprintln!("adzero : réglage de découverte non noté : {e}");
        }
        let mut last_refresh = Instant::now();
        let mut last_purge: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            match self.records.recv_timeout(Duration::from_millis(500)) {
                Ok(record) => self.pending.push(record),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.flush();
            if last_refresh.elapsed() >= self.refresh {
                if let Err(e) = self.refresh(now()) {
                    eprintln!("adzero : configuration non relue : {e}");
                }
                if let Err(e) = self.flush_clients(now()) {
                    eprintln!("adzero : appareils du réseau non enregistrés : {e}");
                }
                last_refresh = Instant::now();
            }
            if last_purge.is_none_or(|t| t.elapsed() >= Duration::from_secs(86_400)) {
                if let Err(e) = self.purge(now()) {
                    eprintln!("adzero : historique non purgé : {e}");
                }
                last_purge = Some(Instant::now());
            }
        }
        self.flush();
    }
}

/// Ce qui distingue deux versions d'un fichier de liste. La date seule ne
/// suffit pas : sa résolution est de quelques millisecondes, et une mise à
/// jour peut remplacer le fichier dans le même intervalle. Le remplacement
/// atomique change l'inode ; la taille couvre les autres systèmes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
    inode: u64,
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Stamp {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(meta);
        #[cfg(not(unix))]
        let inode = 0;
        Stamp {
            modified: meta.modified().ok(),
            len: meta.len(),
            inode,
        }
    }
}

fn read_list(file: &ListFile) -> io::Result<(Option<Stamp>, String)> {
    let stamp = Stamp::of(&std::fs::metadata(&file.path)?);
    Ok((Some(stamp), std::fs::read_to_string(&file.path)?))
}
