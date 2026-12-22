//! # ADZERO FFI — le moteur pour Android et Apple
//!
//! La liaison du moteur Rust pour Kotlin et Swift, générée par UniFFI. Les
//! adaptateurs natifs (`VpnService` sur Android, Network Extension sur Apple)
//! restent minimaux : ils reçoivent les requêtes DNS du système, les passent
//! à [`Engine::handle_dns`] et appliquent la réponse. Toute la décision est
//! ici, identique à celle de la passerelle.
//!
//! ## Cycle de vie
//!
//! 1. [`Engine::new`] ouvre la base (dans le conteneur de l'application) et
//!    charge les listes.
//! 2. Chaque requête DNS : [`Engine::handle_dns`]. Rapide, sans entrée/sortie,
//!    appelable depuis plusieurs fils à la fois ; ne bloque jamais.
//! 3. Toutes les quelques secondes : [`Engine::maintain`] écrit les détections
//!    et relit la configuration (liste blanche, pause, listes ajoutées,
//!    retirées, désactivées ou modifiées, y compris par un autre moteur sur
//!    la même base).
//! 4. À l'arrêt : [`Engine::flush`].
//!
//! ## Téléchargement des listes
//!
//! Le moteur n'embarque pas de client HTTP sur mobile : l'application fournit
//! le sien ([`ListFetcher`], par `URLSession` ou OkHttp), qui suit les réglages
//! du système (proxy, certificats). La validation et l'installation restent
//! celles du moteur : une version douteuse n'entre jamais en service.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use adzero_compatibility::Matrix;
use adzero_core::time::now;
use adzero_core::{DeviceKind, Statistics as CoreStatistics};
use adzero_dns::tunnel::{UdpFlow, build_udp, parse_udp};
use adzero_network::{Evaluation, FilterHandle, ListFile, Maintenance, MaintenanceError};
use adzero_rules::{Domain, ListCategory};
use adzero_storage::{Store, StoreError};
use adzero_update::{Fetched, Fetcher, ListDir, UpdateError, UpdateOutcome, check_url};

uniffi::setup_scaffolding!();

mod tcp;

/// Détections en attente d'écriture, au plus. Au-delà, elles sont perdues
/// plutôt que de ralentir une réponse DNS.
const QUEUE: usize = 10_000;
/// Intervalle de purge de l'historique détaillé.
const PURGE_EVERY: Duration = Duration::from_secs(86_400);
/// MTU de l'interface du tunnel. Une réponse plus grande est renvoyée
/// tronquée (drapeau TC) plutôt que perdue.
const TUNNEL_MTU: usize = 1500;
/// Port DNS.
const DNS_PORT: u16 = 53;
/// Un ensemble de listes qui n'a pas pu être chargé par la maintenance est
/// retenté dès qu'un de ses fichiers change, et au plus tard après ce délai.
const RETRY_LISTS: Duration = Duration::from_secs(60);

// ---- Erreurs ---------------------------------------------------------------

/// Une erreur du moteur, avec un message en français pour l'utilisateur
/// (Kotlin : `e.message` ; Swift : la valeur associée).
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum EngineError {
    /// La base locale.
    #[error("{message}")]
    Storage {
        /// Message.
        message: String,
    },
    /// Une liste de filtrage illisible.
    #[error("{message}")]
    List {
        /// Message.
        message: String,
    },
    /// Une valeur refusée (domaine, nom, adresse).
    #[error("{message}")]
    Invalid {
        /// Message.
        message: String,
    },
    /// Introuvable.
    #[error("{message}")]
    NotFound {
        /// Message.
        message: String,
    },
}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> EngineError {
        let message = e.to_string();
        match e {
            StoreError::NotFound(_) => EngineError::NotFound { message },
            StoreError::InvalidName(_)
            | StoreError::InvalidListName(_)
            | StoreError::ListExists(_)
            | StoreError::AddressTaken(_)
            | StoreError::Inconsistent(_) => EngineError::Invalid { message },
            StoreError::Sqlite(_) | StoreError::NewerSchema { .. } => EngineError::Storage { message },
        }
    }
}

impl From<MaintenanceError> for EngineError {
    fn from(e: MaintenanceError) -> EngineError {
        match e {
            MaintenanceError::Store(e) => e.into(),
            e @ MaintenanceError::List { .. } => EngineError::List {
                message: e.to_string(),
            },
        }
    }
}

impl From<UpdateError> for EngineError {
    fn from(e: UpdateError) -> EngineError {
        match e {
            UpdateError::Store(e) => e.into(),
            UpdateError::Io(e) => EngineError::List {
                message: format!("fichier de liste : {e}"),
            },
        }
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> EngineError {
        EngineError::Storage {
            message: e.to_string(),
        }
    }
}

fn invalid(message: impl Into<String>) -> EngineError {
    EngineError::Invalid {
        message: message.into(),
    }
}

// ---- Types échangés ----------------------------------------------------------

/// Catégorie d'une liste de filtrage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ListKind {
    /// Domaines publicitaires.
    Ads,
    /// Traqueurs.
    Trackers,
}

impl From<ListKind> for ListCategory {
    fn from(kind: ListKind) -> ListCategory {
        match kind {
            ListKind::Ads => ListCategory::Ads,
            ListKind::Trackers => ListCategory::Trackers,
        }
    }
}

impl From<ListCategory> for ListKind {
    fn from(category: ListCategory) -> ListKind {
        match category {
            ListCategory::Ads => ListKind::Ads,
            ListCategory::Trackers => ListKind::Trackers,
        }
    }
}

/// Une liste fournie avec l'application (fichier local).
#[derive(Debug, Clone, uniffi::Record)]
pub struct BundledList {
    /// Chemin du fichier.
    pub path: String,
    /// Catégorie.
    pub kind: ListKind,
}

/// Configuration du moteur.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EngineConfig {
    /// Chemin de la base SQLite, dans le conteneur de l'application. Les
    /// listes téléchargées sont rangées à côté, dans `lists/`.
    pub database: String,
    /// Listes fournies avec l'application, en plus des listes téléchargées.
    pub bundled_lists: Vec<BundledList>,
}

/// Ce que l'adaptateur doit faire d'une requête DNS.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DnsVerdict {
    /// La transmettre au résolveur du système, telle quelle.
    Forward,
    /// Répondre ce paquet, sans rien transmettre (domaine bloqué).
    Respond {
        /// La réponse DNS complète.
        packet: Vec<u8>,
    },
}

/// Statistiques cumulées.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Statistics {
    /// Publicités détectées.
    pub ads_detected: u64,
    /// Publicités neutralisées.
    pub ads_neutralized: u64,
    /// Traqueurs bloqués.
    pub trackers_blocked: u64,
    /// Actions échouées.
    pub failures: u64,
    /// Temps économisé, seulement quand il a été mesuré.
    pub time_saved_seconds: u64,
}

impl From<CoreStatistics> for Statistics {
    fn from(s: CoreStatistics) -> Statistics {
        Statistics {
            ads_detected: s.ads_detected,
            ads_neutralized: s.ads_neutralized,
            trackers_blocked: s.trackers_blocked,
            failures: s.failures,
            time_saved_seconds: s.time_saved.as_secs(),
        }
    }
}

/// Une liste chargée.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoadedList {
    /// Chemin du fichier.
    pub path: String,
    /// Catégorie.
    pub kind: ListKind,
    /// Règles en service.
    pub rules: u64,
    /// Lignes écartées.
    pub skipped: u64,
}

/// L'état du moteur.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EngineStatus {
    /// Version du moteur.
    pub version: String,
    /// Protection active : pas en pause, et au moins une règle chargée (sans
    /// règle, le tunnel ne bloque rien).
    pub protection_active: bool,
    /// Fin de la pause en cours (secondes Unix).
    pub paused_until: Option<i64>,
    /// Listes chargées.
    pub lists: Vec<LoadedList>,
    /// Statistiques.
    pub statistics: Statistics,
}

/// Une détection de l'historique.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DetectionInfo {
    /// Numéro (pour [`Engine::report_false_positive`]).
    pub id: i64,
    /// Date (secondes Unix).
    pub at: i64,
    /// Nature (slug stable : `ad-request`, `tracker`...).
    pub kind: String,
    /// Nature, en français.
    pub kind_label: String,
    /// Confiance, en pourcentage.
    pub confidence: u8,
    /// Action (slug stable : `block-request`, `report`...).
    pub action: String,
    /// Explication de la décision, en français.
    pub explanation: String,
    /// Domaine bloqué, seulement si la requête a été bloquée.
    pub blocked_host: Option<String>,
}

/// Une source de liste téléchargée.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ListSourceInfo {
    /// Nom court.
    pub name: String,
    /// Adresse HTTPS.
    pub url: String,
    /// Catégorie.
    pub kind: ListKind,
    /// Active.
    pub enabled: bool,
    /// Règles de la version en service.
    pub rules: u64,
    /// Dernière installation (secondes Unix).
    pub last_updated: Option<i64>,
    /// Erreur de la dernière vérification.
    pub last_error: Option<String>,
    /// Identifiant de la clé dont la signature est exigée (listes signées).
    pub signing_key_id: Option<String>,
    /// Retour arrière en vigueur : la source sert encore la version annulée,
    /// qui n'est pas réinstallée. Un choix de l'utilisateur, pas une erreur
    /// (`last_error` en porte alors l'explication).
    pub rolled_back: bool,
}

/// Une liste du catalogue recommandé (publicités du monde entier et de
/// chaque région), version téléphone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CatalogListInfo {
    /// Nom court de la source.
    pub name: String,
    /// Titre donné par son éditeur.
    pub title: String,
    /// Zone couverte (« Monde », « Japon »...).
    pub zone: String,
    /// Pays couverts (codes ISO 3166 en minuscules) ; vide pour le monde.
    pub countries: Vec<String>,
    /// Catégorie.
    pub kind: ListKind,
    /// Présente parmi les sources.
    pub added: bool,
}

/// Le résultat de la mise à jour d'une liste.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ListUpdateResult {
    /// Nouvelle version en service.
    Installed {
        /// Ses règles.
        rules: u64,
        /// Celles de la version remplacée.
        previous_rules: u64,
    },
    /// Déjà à jour.
    Unchanged,
    /// Version refusée (douteuse) ; la version en service reste.
    Rejected {
        /// Raison, en français.
        reason: String,
    },
    /// Échec du téléchargement ; la version en service reste.
    Failed {
        /// Raison, en français.
        reason: String,
    },
}

/// La mise à jour d'une liste.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ListUpdate {
    /// Nom de la source.
    pub name: String,
    /// Résultat.
    pub result: ListUpdateResult,
}

impl From<UpdateOutcome> for ListUpdateResult {
    fn from(outcome: UpdateOutcome) -> ListUpdateResult {
        match outcome {
            UpdateOutcome::Installed {
                rules,
                previous_rules,
                ..
            } => ListUpdateResult::Installed {
                rules,
                previous_rules,
            },
            UpdateOutcome::Unchanged => ListUpdateResult::Unchanged,
            UpdateOutcome::Rejected(r) => ListUpdateResult::Rejected {
                reason: r.to_string(),
            },
            UpdateOutcome::Failed(reason) => ListUpdateResult::Failed { reason },
        }
    }
}

// ---- Téléchargeur fourni par l'application ---------------------------------

/// La réponse d'un téléchargement.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FetchResult {
    /// Inchangé depuis l'étiquette donnée (HTTP 304).
    NotModified,
    /// Le contenu (HTTP 200), avec son étiquette `ETag` s'il y en a une.
    Body {
        /// Contenu.
        bytes: Vec<u8>,
        /// Étiquette.
        etag: Option<String>,
    },
}

/// L'échec d'un téléchargement.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FetchError {
    /// Le téléchargement a échoué.
    #[error("{reason}")]
    Failed {
        /// Raison, en français si possible.
        reason: String,
    },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FetchError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> FetchError {
        FetchError::Failed {
            reason: format!("téléchargeur de l'application : {}", e.reason),
        }
    }
}

/// Le téléchargeur de l'application (`URLSession`, OkHttp). Il fait un GET de
/// `url` avec l'en-tête `If-None-Match: etag` si une étiquette est donnée, et
/// refuse toute redirection hors HTTPS. Il est appelé depuis le fil qui a
/// lancé [`Engine::update_lists`] : il peut bloquer.
#[uniffi::export(with_foreign)]
pub trait ListFetcher: Send + Sync {
    /// Télécharge `url`.
    fn fetch(&self, url: String, etag: Option<String>) -> Result<FetchResult, FetchError>;
}

struct ForeignFetcher(Arc<dyn ListFetcher>);

impl Fetcher for ForeignFetcher {
    fn fetch(&self, url: &str, etag: Option<&str>) -> Result<Fetched, String> {
        check_url(url)?;
        match self.0.fetch(url.to_owned(), etag.map(str::to_owned)) {
            Ok(FetchResult::NotModified) => Ok(Fetched::NotModified),
            Ok(FetchResult::Body { bytes, etag }) => Ok(Fetched::Body { bytes, etag }),
            Err(e) => Err(e.to_string()),
        }
    }
}

// ---- Le moteur ---------------------------------------------------------------

struct Background {
    maintenance: Maintenance,
    last_purge: Option<Instant>,
    /// Le dernier ensemble de listes qui n'a pas pu être chargé.
    failed_lists: Option<FailedLists>,
}

/// Un ensemble de listes illisible (fichier disparu entre-temps, droits,
/// octets non UTF-8) : la maintenance ne le relit pas toutes les quelques
/// secondes, seulement quand un fichier change ou après [`RETRY_LISTS`].
struct FailedLists {
    stamps: Vec<(PathBuf, Option<FileStamp>)>,
    at: Instant,
}

/// Taille et date de modification d'un fichier de liste.
type FileStamp = (u64, Option<SystemTime>);

fn stamps(files: &[ListFile]) -> Vec<(PathBuf, Option<FileStamp>)> {
    files
        .iter()
        .map(|f| {
            let stamp = std::fs::metadata(&f.path)
                .ok()
                .map(|m| (m.len(), m.modified().ok()));
            (f.path.clone(), stamp)
        })
        .collect()
}

/// Qui demande la synchronisation des listes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncBy {
    /// Une action de l'utilisateur : une liste illisible lui est signalée.
    Action,
    /// La maintenance périodique (fail-open) : une liste illisible laisse les
    /// règles précédentes en service, sans erreur, et sera retentée.
    Maintenance,
}

/// Le moteur ADZERO d'un appareil.
#[derive(uniffi::Object)]
pub struct Engine {
    filter: FilterHandle,
    records: SyncSender<adzero_storage::DetectionRecord>,
    background: Mutex<Background>,
    store: Mutex<Store>,
    /// Chemin de la base : la mise à jour des listes y ouvre sa propre
    /// connexion.
    database: PathBuf,
    /// Tenu pendant une mise à jour ou un retour arrière des listes.
    updating: Mutex<()>,
    dir: ListDir,
    bundled: Vec<ListFile>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Engine {
    /// Les fichiers à charger : listes fournies, puis listes téléchargées
    /// actives (un fichier vide tant qu'elles n'ont jamais été téléchargées).
    fn list_files(&self, store: &Store) -> Result<Vec<ListFile>, EngineError> {
        list_files(&self.bundled, &self.dir, store)
    }

    /// Recharge les listes si leur ensemble a changé, sinon relit les
    /// fichiers modifiés et la configuration.
    fn sync_lists(&self) -> Result<(), EngineError> {
        self.sync_lists_locked(&mut lock(&self.background), SyncBy::Action)
            .map(drop)
    }

    /// Met l'ensemble des listes chargées en accord avec les sources actives
    /// de la base, puis relit les fichiers modifiés et la configuration.
    /// Renvoie vrai si le filtre a changé.
    ///
    /// L'ensemble est lu en tenant `background` : deux appels concurrents ne
    /// peuvent pas installer un ensemble périmé. Il est relu à chaque
    /// maintenance : une source ajoutée, retirée ou désactivée par un autre
    /// moteur sur la même base (l'application iOS et son extension) est vue.
    ///
    /// Si le nouvel ensemble est illisible, les listes précédentes restent en
    /// service et la configuration (liste blanche, pause) est relue quand
    /// même. Pour la maintenance ([`SyncBy::Maintenance`]), ce n'est pas une
    /// erreur : l'ensemble sera retenté quand un de ses fichiers changera, ou
    /// après [`RETRY_LISTS`].
    fn sync_lists_locked(&self, background: &mut Background, by: SyncBy) -> Result<bool, EngineError> {
        let files = match self.list_files(&lock(&self.store)) {
            Ok(files) => files,
            Err(e) if by == SyncBy::Maintenance => {
                eprintln!("adzero : sources des listes illisibles, les listes en service restent : {e}");
                return Ok(background.maintenance.refresh(now())?);
            }
            Err(e) => return Err(e),
        };
        let loaded: Vec<PathBuf> = background
            .maintenance
            .lists()
            .into_iter()
            .map(|l| l.path)
            .collect();
        let wanted: Vec<&PathBuf> = files.iter().map(|f| &f.path).collect();
        if loaded.iter().collect::<Vec<_>>() == wanted {
            background.failed_lists = None;
            return Ok(background.maintenance.refresh(now())?);
        }
        let stamps = stamps(&files);
        let retry_later = background
            .failed_lists
            .as_ref()
            .is_some_and(|f| f.stamps == stamps && f.at.elapsed() < RETRY_LISTS);
        if by == SyncBy::Maintenance && retry_later {
            return Ok(background.maintenance.refresh(now())?);
        }
        match background.maintenance.set_lists(files, now()) {
            Ok(()) => {
                background.failed_lists = None;
                Ok(true)
            }
            Err(e) => {
                background.failed_lists = Some(FailedLists {
                    stamps,
                    at: Instant::now(),
                });
                let changed = background.maintenance.refresh(now())?;
                match by {
                    SyncBy::Action => Err(e.into()),
                    SyncBy::Maintenance => {
                        eprintln!("adzero : {e} ; les listes précédentes restent en service");
                        Ok(changed)
                    }
                }
            }
        }
    }

    /// Réserve les listes pour une mise à jour ou un retour arrière. Une
    /// seconde demande ne l'attend pas : elle est refusée.
    fn begin_update(&self) -> Result<MutexGuard<'_, ()>, EngineError> {
        match self.updating.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(TryLockError::WouldBlock) => Err(invalid(
                "une mise à jour des listes est déjà en cours : réessayer dans un moment",
            )),
        }
    }
}

fn list_files(bundled: &[ListFile], dir: &ListDir, store: &Store) -> Result<Vec<ListFile>, EngineError> {
    let mut files = bundled.to_vec();
    for source in store.list_sources()?.into_iter().filter(|s| s.enabled) {
        files.push(ListFile {
            path: dir.ensure_exists(&source.name)?,
            category: source.category,
        });
    }
    Ok(files)
}

fn parse_domain(text: &str) -> Result<Domain, EngineError> {
    Domain::parse(text).map_err(|e| invalid(format!("« {text} » : {e}")))
}

#[uniffi::export]
impl Engine {
    /// Ouvre la base et charge les listes. Une liste illisible est une
    /// erreur : mieux vaut le dire que filtrer moins sans prévenir.
    #[uniffi::constructor]
    pub fn new(config: EngineConfig) -> Result<Arc<Engine>, EngineError> {
        let db = PathBuf::from(&config.database);
        if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut store = Store::open(&db)?;
        let matrix = Matrix::builtin();
        store.sync_platforms(
            matrix
                .platforms()
                .iter()
                .map(|p| (p.slug.as_str(), p.name.as_str(), p.category.as_str())),
        )?;
        let dir = ListDir::beside(&db)?;
        let bundled: Vec<ListFile> = config
            .bundled_lists
            .iter()
            .map(|l| ListFile {
                path: PathBuf::from(&l.path),
                category: l.kind.into(),
            })
            .collect();
        let files = list_files(&bundled, &dir, &store)?;
        let filter = FilterHandle::default();
        let (records, received) = sync_channel(QUEUE);
        let maintenance = Maintenance::new(Store::open(&db)?, files, filter.clone(), received)?;
        Ok(Arc::new(Engine {
            filter,
            records,
            background: Mutex::new(Background {
                maintenance,
                last_purge: None,
                failed_lists: None,
            }),
            store: Mutex::new(store),
            database: db,
            updating: Mutex::new(()),
            dir,
            bundled,
        }))
    }

    /// Ce qu'il faut faire d'un paquet IP lu dans le tunnel de cet appareil
    /// (`VpnService`, Packet Tunnel). Le tunnel ne reçoit que le trafic vers
    /// l'adresse DNS virtuelle d'ADZERO.
    ///
    /// Le DNS sur TCP n'est pas relayé : une connexion au port DNS est
    /// refusée aussitôt (RST), pour que le client, qui la tente après une
    /// réponse tronquée, n'attende pas son délai.
    pub fn handle_packet(&self, packet: Vec<u8>) -> PacketVerdict {
        let Some(datagram) = parse_udp(&packet) else {
            return match tcp::reset(&packet, DNS_PORT) {
                Some(packet) => PacketVerdict::Respond { packet },
                None => PacketVerdict::Ignore,
            };
        };
        if datagram.flow.destination_port != DNS_PORT {
            return PacketVerdict::Ignore;
        }
        match self.handle_dns(datagram.payload.to_vec(), None) {
            DnsVerdict::Respond { packet: answer } => match build_udp(&datagram.flow.reversed(), &answer) {
                Some(packet) => PacketVerdict::Respond { packet },
                None => PacketVerdict::Ignore,
            },
            DnsVerdict::Forward => PacketVerdict::Forward {
                query: Arc::new(PendingQuery {
                    flow: datagram.flow,
                    query: datagram.payload.to_vec(),
                }),
            },
        }
    }

    /// Ce qu'il faut faire de la requête DNS `packet`, émise par `client`
    /// (adresse IP de l'appareil du réseau ; `None` pour cet appareil).
    ///
    /// Tout ce qui n'est pas compris avec certitude est transmis (fail-open).
    pub fn handle_dns(&self, packet: Vec<u8>, client: Option<String>) -> DnsVerdict {
        let client = client
            .and_then(|c| IpAddr::from_str(&c).ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        match self.filter.get().evaluate(&packet, client, now()) {
            Evaluation::Forward => DnsVerdict::Forward,
            Evaluation::ForwardAndRecord(record) => {
                self.queue(record);
                DnsVerdict::Forward
            }
            Evaluation::Block { response, record } => {
                self.queue(record);
                DnsVerdict::Respond { packet: response }
            }
        }
    }

    /// Écrit les détections, relit la configuration, l'ensemble des listes
    /// actives et les listes modifiées, purge l'historique ancien une fois
    /// par jour. À appeler toutes les quelques secondes. Renvoie vrai si le
    /// filtre a changé.
    ///
    /// Une liste illisible (fichier disparu entre-temps, droits, octets non
    /// UTF-8) n'est pas une erreur : les règles précédentes restent en
    /// service et elle sera retentée plus tard. Seule la base peut faire
    /// échouer la maintenance, et la purge est tentée quand même.
    pub fn maintain(&self) -> Result<bool, EngineError> {
        let mut background = lock(&self.background);
        background.maintenance.flush();
        let changed = self.sync_lists_locked(&mut background, SyncBy::Maintenance);
        if background.last_purge.is_none_or(|t| t.elapsed() >= PURGE_EVERY) {
            let purged = background.maintenance.purge(now());
            if purged.is_ok() {
                background.last_purge = Some(Instant::now());
            }
            let changed = changed?;
            purged?;
            return Ok(changed);
        }
        changed
    }

    /// Écrit les détections en attente (à l'arrêt). Renvoie leur nombre.
    pub fn flush(&self) -> u64 {
        let mut background = lock(&self.background);
        let mut written = 0;
        loop {
            let n = background.maintenance.flush();
            if n == 0 {
                return written;
            }
            written += n as u64;
        }
    }

    /// L'état du moteur.
    pub fn status(&self) -> Result<EngineStatus, EngineError> {
        let lists = lock(&self.background)
            .maintenance
            .lists()
            .into_iter()
            .map(|l| LoadedList {
                path: l.path.to_string_lossy().into_owned(),
                kind: l.category.into(),
                rules: l.rules as u64,
                skipped: l.skipped as u64,
            })
            .collect::<Vec<LoadedList>>();
        let rules: u64 = lists.iter().map(|l| l.rules).sum();
        let store = lock(&self.store);
        let paused_until = store.paused_until(now())?;
        Ok(EngineStatus {
            version: version(),
            protection_active: paused_until.is_none() && rules > 0,
            paused_until,
            lists,
            statistics: store.statistics()?.into(),
        })
    }

    /// Met la protection en pause pendant `minutes` (une semaine au plus).
    pub fn pause(&self, minutes: u32) -> Result<(), EngineError> {
        if !(1..=7 * 24 * 60).contains(&minutes) {
            return Err(invalid("la pause dure de 1 minute à 7 jours"));
        }
        lock(&self.store).pause_until(now() + i64::from(minutes) * 60)?;
        self.maintain().map(drop)
    }

    /// Reprend la protection.
    pub fn resume(&self) -> Result<(), EngineError> {
        lock(&self.store).resume()?;
        self.maintain().map(drop)
    }

    /// Ajoute `domain` (et ses sous-domaines) à la liste blanche. Renvoie
    /// faux s'il y était déjà.
    pub fn allow_domain(&self, domain: String) -> Result<bool, EngineError> {
        let domain = parse_domain(&domain)?;
        if domain.label_count() < 2 {
            return Err(invalid(format!(
                "« {domain} » couvrirait tout un domaine de premier niveau : indiquer un domaine précis"
            )));
        }
        let added = lock(&self.store).allow_domain(&domain, now())?;
        self.maintain()?;
        Ok(added)
    }

    /// Retire `domain` de la liste blanche. Renvoie faux s'il n'y était pas.
    pub fn disallow_domain(&self, domain: String) -> Result<bool, EngineError> {
        let removed = lock(&self.store).disallow_domain(&parse_domain(&domain)?)?;
        self.maintain()?;
        Ok(removed)
    }

    /// La liste blanche.
    pub fn allowed_domains(&self) -> Result<Vec<String>, EngineError> {
        Ok(lock(&self.store)
            .allowed_domains()?
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect())
    }

    /// Les `limit` dernières détections (500 au plus).
    pub fn recent_detections(&self, limit: u32) -> Result<Vec<DetectionInfo>, EngineError> {
        self.flush();
        Ok(lock(&self.store)
            .recent_detections(limit.clamp(1, 500))?
            .into_iter()
            .map(|(id, r)| DetectionInfo {
                id,
                at: r.at,
                kind: r.kind.as_str().to_owned(),
                kind_label: r.kind.label().to_owned(),
                confidence: r.confidence.percent(),
                action: r.decision.action.as_str().to_owned(),
                explanation: r.decision.reason.explain().to_owned(),
                blocked_host: r.blocked_host,
            })
            .collect())
    }

    /// Signale que la détection `id` était une erreur : le domaine bloqué
    /// passe sur la liste blanche. Renvoie ce domaine, ou `None` si rien
    /// n'avait été bloqué.
    pub fn report_false_positive(&self, id: i64) -> Result<Option<String>, EngineError> {
        let domain = lock(&self.store).report_false_positive(id, now())?;
        self.maintain()?;
        Ok(domain.map(|d| d.as_str().to_owned()))
    }

    /// Ajoute une source de liste à télécharger (HTTPS). Elle sert après sa
    /// première mise à jour ([`Engine::update_lists`]).
    pub fn add_list(&self, name: String, url: String, kind: ListKind) -> Result<(), EngineError> {
        check_url(&url).map_err(invalid)?;
        lock(&self.store).add_list_source(&name, &url, kind.into(), now())?;
        self.sync_lists()
    }

    /// Retire une source et son fichier.
    pub fn remove_list(&self, name: String) -> Result<(), EngineError> {
        lock(&self.store).remove_list_source(&name)?;
        self.sync_lists()?;
        self.dir.remove(&name)?;
        Ok(())
    }

    /// Active ou désactive une source.
    pub fn set_list_enabled(&self, name: String, enabled: bool) -> Result<(), EngineError> {
        lock(&self.store).set_list_source_enabled(&name, enabled)?;
        self.sync_lists()
    }

    /// Les sources de listes téléchargées.
    pub fn lists(&self) -> Result<Vec<ListSourceInfo>, EngineError> {
        Ok(lock(&self.store)
            .list_sources()?
            .into_iter()
            .map(|s| ListSourceInfo {
                name: s.name,
                url: s.url,
                kind: s.category.into(),
                enabled: s.enabled,
                rules: s.rules,
                last_updated: s.last_updated,
                rolled_back: s
                    .last_error
                    .as_deref()
                    .is_some_and(|e| e.starts_with(adzero_storage::LIST_ROLLBACK_NOTE)),
                last_error: s.last_error,
                signing_key_id: s
                    .public_key
                    .as_deref()
                    .and_then(|k| adzero_security::PublicKey::parse(k).ok())
                    .map(|k| k.id()),
            })
            .collect())
    }

    /// Ajoute les listes recommandées pour les téléphones (publicités du monde
    /// entier et de chaque région, environ 100 000 domaines) qui n'ont jamais
    /// été proposées ; une liste retirée par l'utilisateur n'est pas remise.
    /// À appeler à l'ouverture du moteur ; elles servent après la prochaine
    /// mise à jour ([`Engine::update_lists`]). Renvoie les noms ajoutés.
    pub fn add_catalog_lists(&self) -> Result<Vec<String>, EngineError> {
        let added = adzero_update::add_catalog(&lock(&self.store), adzero_update::Profile::Mobile, now())?;
        if !added.is_empty() {
            self.sync_lists()?;
        }
        Ok(added)
    }

    /// Le catalogue des listes recommandées pour les téléphones.
    pub fn catalog_lists(&self) -> Result<Vec<CatalogListInfo>, EngineError> {
        let store = lock(&self.store);
        adzero_update::catalog()
            .iter()
            .filter(|l| l.mobile)
            .map(|l| {
                Ok(CatalogListInfo {
                    name: l.name.clone(),
                    title: l.title.clone(),
                    zone: l.zone.clone(),
                    countries: l.countries.clone(),
                    kind: l.category.into(),
                    added: store.list_source(&l.name)?.is_some_and(|s| s.url == l.url),
                })
            })
            .collect()
    }

    /// Exige une signature minisign faite avec `public_key` (la ligne en
    /// base64, `RW...`) pour chaque nouvelle version de la liste `name` ; sans
    /// clé, n'en exige plus. La version en service sera retéléchargée et
    /// vérifiée à la prochaine mise à jour.
    pub fn set_list_public_key(&self, name: String, public_key: Option<String>) -> Result<(), EngineError> {
        let key = public_key
            .as_deref()
            .map(adzero_security::PublicKey::parse)
            .transpose()
            .map_err(|e| invalid(format!("clé publique : {e}")))?;
        let store = lock(&self.store);
        store.set_list_public_key(&name, key.as_ref().map(|k| k.to_base64()).as_deref())?;
        let detail = match &key {
            Some(k) => format!("{name} : clé {}", k.id()),
            None => format!("{name} : signature plus exigée"),
        };
        store.log_security_event("list-key", &detail, now())?;
        Ok(())
    }

    /// Met à jour les sources actives avec le téléchargeur de l'application.
    /// Une version n'est installée que si elle est saine ; les nouvelles
    /// versions servent aussitôt.
    ///
    /// Les téléchargements, parfois longs, passent par une connexion à la
    /// base qui leur est propre : pendant ce temps, les autres appels (état,
    /// pause, liste blanche, faux positif, maintenance) ne les attendent pas.
    /// Une seconde mise à jour demandée pendant la première est refusée
    /// ([`EngineError::Invalid`]).
    pub fn update_lists(&self, fetcher: Arc<dyn ListFetcher>) -> Result<Vec<ListUpdate>, EngineError> {
        let _updating = self.begin_update()?;
        let fetcher = ForeignFetcher(fetcher);
        let mut store = Store::open(&self.database)?;
        let mut updates = Vec::new();
        for source in store.list_sources()?.into_iter().filter(|s| s.enabled) {
            match adzero_update::update(&mut store, &self.dir, &fetcher, &source, false, now()) {
                Ok(outcome) => updates.push(ListUpdate {
                    name: source.name,
                    result: outcome.into(),
                }),
                // Retirée pendant son téléchargement : la version tout juste
                // installée ne sert plus.
                Err(StoreError::NotFound(_)) => {
                    if store.list_source(&source.name)?.is_none() {
                        self.dir.remove(&source.name)?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        drop(store);
        self.sync_lists()?;
        Ok(updates)
    }

    /// Remet en service la version précédente de la liste `name`. Renvoie
    /// ses règles.
    pub fn rollback_list(&self, name: String) -> Result<u64, EngineError> {
        let _updating = self.begin_update()?;
        let rules = {
            let mut store = lock(&self.store);
            let source = store.list_source(&name)?.ok_or_else(|| EngineError::NotFound {
                message: format!("aucune liste « {name} »"),
            })?;
            match adzero_update::rollback(&mut store, &self.dir, &source, now())? {
                Some((rules, _)) => rules,
                None => return Err(invalid(format!("« {name} » n'a pas de version précédente"))),
            }
        };
        self.sync_lists()?;
        Ok(rules)
    }
}

impl Engine {
    fn queue(&self, record: adzero_storage::DetectionRecord) {
        // Jamais d'attente sur le chemin d'une réponse DNS : si la file est
        // pleine, la détection est perdue, pas la réponse.
        let _ = self.records.try_send(record);
    }
}

// ---- Tunnel ------------------------------------------------------------------

/// Ce que l'adaptateur doit faire d'un paquet lu dans le tunnel.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PacketVerdict {
    /// Écrire ce paquet dans le tunnel (réponse de blocage, ou refus d'une
    /// connexion TCP au port DNS).
    Respond {
        /// Le paquet IP complet.
        packet: Vec<u8>,
    },
    /// Envoyer `query.payload()` au résolveur du système par une socket
    /// protégée, puis écrire `query.reply(réponse)` dans le tunnel (ou
    /// `query.servfail()` si le résolveur ne répond pas).
    Forward {
        /// La requête en attente.
        query: Arc<PendingQuery>,
    },
    /// Rien à faire (ni requête DNS sur UDP, ni connexion TCP au port DNS).
    Ignore,
}

/// Une requête DNS transmise au résolveur du système, en attente de réponse.
#[derive(Debug, uniffi::Object)]
pub struct PendingQuery {
    flow: UdpFlow,
    query: Vec<u8>,
}

#[uniffi::export]
impl PendingQuery {
    /// La requête DNS à envoyer au résolveur.
    pub fn payload(&self) -> Vec<u8> {
        self.query.clone()
    }

    /// Le paquet IP qui rapporte `response` à l'application. `None` si
    /// `response` ne répond pas à cette requête (identifiant ou question
    /// différents) : une réponse étrangère n'est jamais injectée. Une
    /// réponse trop grande pour le tunnel est renvoyée tronquée.
    pub fn reply(&self, response: Vec<u8>) -> Option<Vec<u8>> {
        if !adzero_dns::is_response_to(&response, &self.query) {
            return None;
        }
        let packet = build_udp(&self.flow.reversed(), &response)?;
        if packet.len() <= TUNNEL_MTU {
            return Some(packet);
        }
        build_udp(
            &self.flow.reversed(),
            &adzero_dns::truncated(&self.query, &response)?,
        )
    }

    /// Le paquet IP d'une réponse SERVFAIL (résolveur injoignable) : le
    /// système réessaie aussitôt au lieu d'attendre.
    pub fn servfail(&self) -> Option<Vec<u8>> {
        build_udp(&self.flow.reversed(), &adzero_dns::servfail(&self.query)?)
    }
}

/// MTU à donner à l'interface du tunnel.
#[uniffi::export]
pub fn tunnel_mtu() -> u32 {
    TUNNEL_MTU as u32
}

// ---- Fonctions libres --------------------------------------------------------

/// La version du moteur.
#[uniffi::export]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Ce que le centre de compatibilité annonce pour une plateforme et un type
/// d'appareil.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Compatibility {
    /// Statut (slug stable : `compatible`, `partial`, `unknown`...).
    pub status: String,
    /// Filtrage réseau (slug : `available`, `to-validate`...).
    pub network_filtering: String,
    /// Détection des publicités.
    pub ad_detection: String,
    /// Suppression automatique.
    pub automatic_removal: String,
    /// Contrôle du lecteur.
    pub player_control: String,
    /// Vrai seulement si un test documenté existe.
    pub verified: bool,
    /// Remarques.
    pub notes: Option<String>,
}

/// La fiche de compatibilité de `platform` (slug, par exemple `netflix`) sur
/// `device_kind` (slug, par exemple `android-tv`). Une combinaison sans fiche
/// est « non testée » : rien n'est promis.
#[uniffi::export]
pub fn compatibility(platform: String, device_kind: String) -> Result<Compatibility, EngineError> {
    let kind = DeviceKind::from_str(&device_kind)
        .map_err(|_| invalid(format!("type d'appareil inconnu : « {device_kind} »")))?;
    let entry = Matrix::builtin().entry(&platform, kind);
    Ok(Compatibility {
        status: entry.status.as_str().to_owned(),
        network_filtering: entry.network_filtering.as_str().to_owned(),
        ad_detection: entry.ad_detection.as_str().to_owned(),
        automatic_removal: entry.automatic_removal.as_str().to_owned(),
        player_control: entry.player_control.as_str().to_owned(),
        verified: entry.verified.is_some(),
        notes: entry.notes,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sync_lists_n_installe_jamais_un_ensemble_perime() {
        let dir = std::env::temp_dir().join(format!("adzero-ffi-unit-{}-sync", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::new(EngineConfig {
            database: dir.join("adzero.db").to_string_lossy().into_owned(),
            bundled_lists: vec![],
        })
        .unwrap();
        engine
            .add_list(
                "pubs".into(),
                "https://listes.example/pubs.txt".into(),
                ListKind::Ads,
            )
            .unwrap();
        let path = engine.dir.current("pubs");
        let loaded = |engine: &Engine| -> Vec<PathBuf> {
            lock(&engine.background)
                .maintenance
                .lists()
                .into_iter()
                .map(|l| l.path)
                .collect()
        };
        assert_eq!(loaded(&engine), vec![path.clone()]);

        // Une synchronisation (après une mise à jour, par exemple) démarre
        // pendant qu'une autre tient les listes ; la source est désactivée
        // entre-temps. Celle qui passe en dernier doit installer l'ensemble
        // d'après la désactivation, pas celui qu'elle aurait lu avant.
        let background = lock(&engine.background);
        let pending = {
            let engine = engine.clone();
            std::thread::spawn(move || engine.sync_lists())
        };
        std::thread::sleep(Duration::from_millis(200));
        lock(&engine.store)
            .set_list_source_enabled("pubs", false)
            .unwrap();
        drop(background);
        pending.join().unwrap().unwrap();
        assert!(loaded(&engine).is_empty(), "liste désactivée encore chargée");
    }
}
