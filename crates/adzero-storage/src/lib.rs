//! # Stockage local ADZERO
//!
//! Une base SQLite par installation (passerelle ou appareil). Elle fonctionne
//! sans réseau ni compte : c'est la source de vérité du mode local.
//!
//! Aucune donnée de visionnage n'est enregistrée : une détection garde sa
//! nature, sa confiance, sa source, la plateforme, l'appareil, la décision et
//! le résultat, jamais le programme regardé.

use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use adzero_core::decision::Reason;
use adzero_core::device::{InvalidName, validate_name};
use adzero_core::time::{UnixSeconds, day_of};
use adzero_core::{
    Action, Capabilities, Confidence, Context, Decision, Detection, DetectionKind, Device, DeviceId,
    DeviceKind, Mode, Outcome, OutcomeKind, Source, Statistics, Target,
};
use adzero_rules::{Domain, ListCategory};
use rusqlite::types::Type;
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use thiserror::Error;

/// La version du schéma que cette version d'ADZERO sait lire.
pub const SCHEMA_VERSION: i64 = 6;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_initial.sql"),
    include_str!("../migrations/0002_device_address.sql"),
    include_str!("../migrations/0003_list_sources.sql"),
    include_str!("../migrations/0004_api_clients.sql"),
    include_str!("../migrations/0005_list_signatures.sql"),
    include_str!("../migrations/0006_network_clients.sql"),
];

/// Attente au plus d'un verrou tenu par une autre connexion.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const PAUSED_UNTIL: &str = "protection.paused_until";

/// Une erreur de stockage.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Erreur SQLite.
    #[error("base de données : {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// La base a été créée par une version plus récente d'ADZERO.
    #[error(
        "la base est au schéma {found}, plus récent que le schéma {SCHEMA_VERSION} de cette version d'ADZERO"
    )]
    NewerSchema {
        /// Le schéma trouvé.
        found: i64,
    },
    /// L'élément demandé n'existe pas.
    #[error("{0} introuvable")]
    NotFound(String),
    /// Nom d'appareil invalide.
    #[error(transparent)]
    InvalidName(#[from] InvalidName),
    /// Nom de source de liste invalide.
    #[error("nom de liste invalide « {0} » : 1 à 32 caractères parmi a-z, 0-9 et « - »")]
    InvalidListName(String),
    /// Une source de ce nom existe déjà.
    #[error("une liste s'appelle déjà « {0} »")]
    ListExists(String),
    /// L'adresse appartient déjà à un autre appareil.
    #[error("cette adresse appartient déjà à l'appareil « {0} »")]
    AddressTaken(String),
    /// Un enregistrement incohérent, refusé.
    #[error("enregistrement incohérent : {0}")]
    Inconsistent(&'static str),
}

/// Résultat d'une opération de stockage.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Une détection telle qu'elle est enregistrée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionRecord {
    /// Date.
    pub at: UnixSeconds,
    /// Nature.
    pub kind: DetectionKind,
    /// Confiance.
    pub confidence: Confidence,
    /// Source.
    pub source: Source,
    /// Plateforme.
    pub platform: Option<String>,
    /// Appareil.
    pub device: Option<DeviceId>,
    /// Décision prise.
    pub decision: Decision,
    /// Résultat constaté.
    pub outcome: Outcome,
    /// Domaine bloqué, seulement pour une requête effectivement bloquée.
    pub blocked_host: Option<String>,
}

impl DetectionRecord {
    /// L'enregistrement d'une détection, de sa décision et de son résultat.
    ///
    /// Le nom d'hôte n'est gardé que si la requête a été bloquée.
    pub fn new(
        detection: &Detection,
        decision: Decision,
        outcome: Outcome,
        at: UnixSeconds,
    ) -> DetectionRecord {
        let blocked_host = match (&detection.target, decision.action) {
            (Target::Request { host }, Action::BlockRequest) => Some(host.clone()),
            _ => None,
        };
        DetectionRecord {
            at,
            kind: detection.kind,
            confidence: detection.confidence,
            source: detection.source,
            platform: detection.platform.clone(),
            device: detection.device,
            decision,
            outcome,
            blocked_host,
        }
    }
}

/// Une source de liste de filtrage téléchargée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSource {
    /// Nom court (`pubs-fr`), qui nomme aussi le fichier local.
    pub name: String,
    /// Adresse de téléchargement.
    pub url: String,
    /// Catégorie.
    pub category: ListCategory,
    /// Source active.
    pub enabled: bool,
    /// Étiquette HTTP de la version en service (téléchargement conditionnel).
    pub etag: Option<String>,
    /// Empreinte SHA-256 de la version en service.
    pub sha256: Option<String>,
    /// Nombre de règles de la version en service.
    pub rules: u64,
    /// Date d'ajout.
    pub created_at: UnixSeconds,
    /// Dernière vérification.
    pub last_checked: Option<UnixSeconds>,
    /// Dernière installation d'une version.
    pub last_updated: Option<UnixSeconds>,
    /// Erreur de la dernière vérification.
    pub last_error: Option<String>,
    /// Clé publique minisign (base64) : si elle est donnée, toute nouvelle
    /// version doit être signée avec elle.
    pub public_key: Option<String>,
    /// Heure signée de la version en service (listes signées).
    pub signed_at: Option<UnixSeconds>,
}

/// Vérifie un nom de source de liste : 1 à 32 caractères parmi `a-z`, `0-9`, `-`.
pub fn validate_list_name(name: &str) -> Result<()> {
    let ok = (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidListName(name.to_owned()))
    }
}

/// Un appareil appairé au centre de contrôle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiClient {
    /// Identifiant.
    pub id: i64,
    /// Nom donné à l'appairage (« iPhone de Max »).
    pub name: String,
    /// Date d'appairage.
    pub created_at: UnixSeconds,
    /// Dernière requête (à la minute près).
    pub last_seen: Option<UnixSeconds>,
}

/// Un appareil vu sur le réseau domestique (il a interrogé la passerelle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkClient {
    /// Son adresse IP.
    pub address: IpAddr,
    /// Première requête vue.
    pub first_seen: UnixSeconds,
    /// Dernière requête vue (à quelques secondes près).
    pub last_seen: UnixSeconds,
    /// Requêtes DNS reçues.
    pub queries: u64,
    /// Adresse matérielle (`aa:bb:cc:dd:ee:ff`), si la passerelle la connaît.
    pub mac: Option<String>,
    /// Nom donné par le routeur (DNS inverse), s'il y en a un.
    pub hostname: Option<String>,
    /// Dernière recherche de son nom.
    pub named_at: Option<UnixSeconds>,
    /// L'appareil déclaré à cette adresse, s'il y en a un.
    pub device: Option<DeviceId>,
}

/// Début de la dernière note (`last_error`) d'une liste dont la version
/// annulée par un retour arrière est encore servie par la source : un choix
/// de l'utilisateur, pas un échec de mise à jour.
pub const LIST_ROLLBACK_NOTE: &str = "retour arrière en vigueur";

/// Au plus autant d'appareils vus gardés (les plus anciens partent d'abord).
pub const MAX_NETWORK_CLIENTS: usize = 1024;

/// La base locale.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Ouvre (ou crée) la base `path` et la met au schéma courant.
    ///
    /// Plusieurs processus peuvent ouvrir la même base au même moment
    /// (l'application iOS et son extension réseau, la passerelle et une
    /// commande `adzero`) : l'attente d'un verrou est posée avant tout accès,
    /// et la mise au schéma se fait sous verrou d'écriture.
    pub fn open(path: impl AsRef<Path>) -> Result<Store> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Passer une base neuve en WAL demande un verrou exclusif que SQLite
        // n'attend pas toujours (il répond « occupé » sans attendre quand deux
        // connexions lisent puis veulent écrire) : on réessaie.
        retry_busy(|| Ok(conn.pragma_update(None, "journal_mode", "WAL")?))?;
        Store::init(conn)
    }

    /// Une base en mémoire, pour les tests.
    pub fn open_in_memory() -> Result<Store> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Store> {
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        retry_busy(|| migrate(&mut conn))?;
        Ok(Store { conn })
    }

    /// La version du schéma de la base.
    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?)
    }

    // ---- Appareils -------------------------------------------------------

    /// Enregistre un appareil avec un nouvel identifiant aléatoire.
    pub fn add_device(&self, name: &str, kind: DeviceKind, now: UnixSeconds) -> Result<Device> {
        let device = Device {
            id: DeviceId::random(),
            name: validate_name(name)?,
            kind,
            mode: kind.default_mode(),
            engine_version: None,
            profile: "default".to_owned(),
            excluded: false,
            created_at: now,
            last_sync_at: None,
            address: None,
        };
        self.conn.execute(
            "INSERT INTO devices (id, name, kind, mode, profile, excluded, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                device.id.to_string(),
                device.name,
                device.kind.as_str(),
                device.mode.as_str(),
                device.profile,
                device.created_at
            ],
        )?;
        Ok(device)
    }

    /// Les appareils, par ordre d'enregistrement.
    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{DEVICE_COLUMNS} ORDER BY created_at, rowid"))?;
        let devices = stmt
            .query_map([], device_from_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(devices)
    }

    /// L'appareil `id`.
    pub fn device(&self, id: DeviceId) -> Result<Option<Device>> {
        Ok(self
            .conn
            .query_row(
                &format!("{DEVICE_COLUMNS} WHERE id = ?1"),
                [id.to_string()],
                device_from_row,
            )
            .optional()?)
    }

    /// Renomme l'appareil `id`.
    pub fn rename_device(&self, id: DeviceId, name: &str) -> Result<()> {
        let name = validate_name(name)?;
        self.update_device(id, "UPDATE devices SET name = ?2 WHERE id = ?1", &name)
    }

    /// Exclut l'appareil `id` de la protection, ou l'y remet.
    pub fn set_device_excluded(&self, id: DeviceId, excluded: bool) -> Result<()> {
        self.update_device(id, "UPDATE devices SET excluded = ?2 WHERE id = ?1", &excluded)
    }

    /// Note une synchronisation de l'appareil `id` avec la version de moteur `version`.
    pub fn mark_synced(&self, id: DeviceId, version: &str, now: UnixSeconds) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE devices SET engine_version = ?2, last_sync_at = ?3 WHERE id = ?1",
            params![id.to_string(), version, now],
        )?;
        found(changed, || format!("appareil {id}"))
    }

    /// Donne à l'appareil `id` son adresse IP sur le réseau domestique, ou la
    /// retire. Une adresse ne peut appartenir qu'à un appareil.
    pub fn set_device_address(&self, id: DeviceId, address: Option<IpAddr>) -> Result<()> {
        let address = address.map(|a| a.to_canonical().to_string());
        let taken: Option<String> = match &address {
            Some(a) => self
                .conn
                .query_row(
                    "SELECT name FROM devices WHERE address = ?1 AND id <> ?2",
                    params![a, id.to_string()],
                    |row| row.get(0),
                )
                .optional()?,
            None => None,
        };
        if let Some(name) = taken {
            return Err(StoreError::AddressTaken(name));
        }
        self.update_device(id, "UPDATE devices SET address = ?2 WHERE id = ?1", &address)
    }

    /// Supprime l'appareil `id` ; ses détections passées restent, sans appareil.
    pub fn remove_device(&self, id: DeviceId) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM devices WHERE id = ?1", [id.to_string()])?;
        found(changed, || format!("appareil {id}"))
    }

    fn update_device(&self, id: DeviceId, sql: &str, value: &dyn rusqlite::ToSql) -> Result<()> {
        let changed = self.conn.execute(sql, params![id.to_string(), value])?;
        found(changed, || format!("appareil {id}"))
    }

    // ---- Plateformes -----------------------------------------------------

    /// Met à jour le catalogue des plateformes (slug, nom, catégorie) ; la
    /// liste blanche de l'utilisateur est conservée.
    pub fn sync_platforms<'a>(
        &mut self,
        platforms: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO platforms (slug, name, category) VALUES (?1, ?2, ?3)
                 ON CONFLICT (slug) DO UPDATE SET name = excluded.name, category = excluded.category",
            )?;
            for (slug, name, category) in platforms {
                stmt.execute([slug, name, category])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Met la plateforme `slug` sur la liste blanche, ou l'en retire.
    pub fn set_platform_allowlisted(&self, slug: &str, allowlisted: bool) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE platforms SET allowlisted = ?2 WHERE slug = ?1",
            params![slug, allowlisted],
        )?;
        found(changed, || format!("plateforme « {slug} »"))
    }

    /// Les plateformes sur liste blanche.
    pub fn allowlisted_platforms(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT slug FROM platforms WHERE allowlisted = 1 ORDER BY slug")?;
        let slugs = stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(slugs)
    }

    /// Le nombre de plateformes au catalogue.
    pub fn platform_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT count(*) FROM platforms", [], |row| row.get(0))?;
        Ok(unsigned(count))
    }

    // ---- Liste blanche par domaine ---------------------------------------

    /// Ajoute `domain` à la liste blanche ; faux s'il y était déjà.
    pub fn allow_domain(&self, domain: &Domain, now: UnixSeconds) -> Result<bool> {
        self.insert_allow(domain, "user", now)
    }

    /// Retire `domain` de la liste blanche, quelle que soit l'origine de
    /// l'exception ; faux s'il n'y était pas.
    pub fn disallow_domain(&self, domain: &Domain) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM rules WHERE kind = 'allow' AND domain = ?1",
            [domain.as_str()],
        )?;
        Ok(changed > 0)
    }

    /// Les domaines de la liste blanche.
    pub fn allowed_domains(&self) -> Result<Vec<Domain>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT domain FROM rules WHERE kind = 'allow' ORDER BY domain")?;
        let domains = stmt
            .query_map([], |row| parse_column(row, 0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(domains)
    }

    fn insert_allow(&self, domain: &Domain, origin: &str, now: UnixSeconds) -> Result<bool> {
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO rules (kind, domain, origin, created_at) VALUES ('allow', ?1, ?2, ?3)",
            params![domain.as_str(), origin, now],
        )?;
        Ok(changed > 0)
    }

    // ---- Sources de listes ----------------------------------------------

    /// Ajoute une source de liste à télécharger.
    pub fn add_list_source(
        &self,
        name: &str,
        url: &str,
        category: ListCategory,
        now: UnixSeconds,
    ) -> Result<()> {
        validate_list_name(name)?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO list_sources (name, url, category, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, url, category.as_str(), now],
        )?;
        if inserted == 0 {
            return Err(StoreError::ListExists(name.to_owned()));
        }
        Ok(())
    }

    /// Les sources de listes, par nom.
    pub fn list_sources(&self) -> Result<Vec<ListSource>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{LIST_SOURCE_COLUMNS} ORDER BY name"))?;
        let sources = stmt
            .query_map([], list_source_from_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(sources)
    }

    /// La source `name`.
    pub fn list_source(&self, name: &str) -> Result<Option<ListSource>> {
        Ok(self
            .conn
            .query_row(
                &format!("{LIST_SOURCE_COLUMNS} WHERE name = ?1"),
                [name],
                list_source_from_row,
            )
            .optional()?)
    }

    /// Supprime la source `name` (son historique de versions est gardé).
    pub fn remove_list_source(&self, name: &str) -> Result<()> {
        let changed = self
            .conn
            .execute("DELETE FROM list_sources WHERE name = ?1", [name])?;
        found(changed, || format!("liste « {name} »"))
    }

    /// Active ou désactive la source `name`.
    pub fn set_list_source_enabled(&self, name: &str, enabled: bool) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE list_sources SET enabled = ?2 WHERE name = ?1",
            params![name, enabled],
        )?;
        found(changed, || format!("liste « {name} »"))
    }

    /// Exige (ou n'exige plus, avec `None`) une signature faite avec la clé
    /// publique `public_key` (base64 minisign, vérifiée par l'appelant) pour
    /// la source `name`. La version en service n'ayant pas été vérifiée avec
    /// cette clé, la prochaine mise à jour la retélécharge et la vérifie.
    pub fn set_list_public_key(&self, name: &str, public_key: Option<&str>) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE list_sources SET public_key = ?2, signed_at = NULL, etag = NULL, sha256 = NULL
             WHERE name = ?1",
            params![name, public_key],
        )?;
        found(changed, || format!("liste « {name} »"))
    }

    /// Note une vérification de la source `name` : sans changement si
    /// `error` est `None`, échouée sinon.
    pub fn record_list_check(&self, name: &str, error: Option<&str>, now: UnixSeconds) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE list_sources SET last_checked = ?2, last_error = ?3 WHERE name = ?1",
            params![name, now, error],
        )?;
        found(changed, || format!("liste « {name} »"))
    }

    /// Note l'installation d'une nouvelle version de la source `name`, et
    /// l'ajoute à l'historique des versions.
    pub fn record_list_update(
        &mut self,
        name: &str,
        sha256: &str,
        etag: Option<&str>,
        rules: u64,
        now: UnixSeconds,
    ) -> Result<()> {
        self.record_signed_list_update(name, sha256, etag, rules, None, now)
    }

    /// Comme [`Store::record_list_update`], pour une version dont la
    /// signature a été vérifiée (`signed_at` : son heure signée).
    pub fn record_signed_list_update(
        &mut self,
        name: &str,
        sha256: &str,
        etag: Option<&str>,
        rules: u64,
        signed_at: Option<UnixSeconds>,
        now: UnixSeconds,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE list_sources
             SET sha256 = ?2, etag = ?3, rules = ?4, last_checked = ?5, last_updated = ?5, last_error = NULL,
                 signed_at = coalesce(?6, signed_at)
             WHERE name = ?1",
            params![name, sha256, etag, signed(rules), now, signed_at],
        )?;
        found(changed, || format!("liste « {name} »"))?;
        tx.execute(
            "INSERT INTO updates (component, version, installed_at, signature_ok) VALUES (?1, ?2, ?3, ?4)",
            params![format!("list:{name}"), sha256, now, signed_at.is_some()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Note le retour de la source `name` à sa version précédente.
    pub fn record_list_rollback(
        &mut self,
        name: &str,
        sha256: &str,
        rules: u64,
        now: UnixSeconds,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE list_sources SET sha256 = ?2, etag = NULL, rules = ?3, last_updated = ?4 WHERE name = ?1",
            params![name, sha256, signed(rules), now],
        )?;
        found(changed, || format!("liste « {name} »"))?;
        tx.execute(
            "UPDATE updates SET rolled_back = 1
             WHERE id = (SELECT max(id) FROM updates WHERE component = ?1 AND rolled_back = 0)",
            [format!("list:{name}")],
        )?;
        // La version remise en service garde l'état de sa signature.
        tx.execute(
            "INSERT INTO updates (component, version, installed_at, signature_ok)
             VALUES (?1, ?2, ?3, coalesce((SELECT signature_ok FROM updates
                                           WHERE component = ?1 AND version = ?2
                                           ORDER BY id DESC LIMIT 1), 0))",
            params![format!("list:{name}"), sha256, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Les `limit` dernières versions installées de la source `name` :
    /// (date, empreinte SHA-256, annulée).
    pub fn list_versions(&self, name: &str, limit: u32) -> Result<Vec<(UnixSeconds, String, bool)>> {
        let mut stmt = self.conn.prepare(
            "SELECT installed_at, version, rolled_back FROM updates
             WHERE component = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let versions = stmt
            .query_map(params![format!("list:{name}"), limit], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(versions)
    }

    // ---- Pause -----------------------------------------------------------

    /// Met la protection en pause jusqu'à `until`.
    pub fn pause_until(&self, until: UnixSeconds) -> Result<()> {
        self.set_setting(PAUSED_UNTIL, &until.to_string())
    }

    /// Reprend la protection.
    pub fn resume(&self) -> Result<()> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", [PAUSED_UNTIL])?;
        Ok(())
    }

    /// La fin de la pause en cours à la date `now`, s'il y en a une.
    pub fn paused_until(&self, now: UnixSeconds) -> Result<Option<UnixSeconds>> {
        let until = self
            .setting(PAUSED_UNTIL)?
            .and_then(|v| v.parse::<UnixSeconds>().ok());
        Ok(until.filter(|until| *until > now))
    }

    // ---- Appareils appairés à l'API ------------------------------------

    /// Appaire un appareil : `token_sha256` est l'empreinte de son jeton.
    pub fn add_api_client(&self, name: &str, token_sha256: &str, now: UnixSeconds) -> Result<ApiClient> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(StoreError::Inconsistent(
                "nom d'appareil appairé : 1 à 64 caractères",
            ));
        }
        if token_sha256.len() != 64 {
            return Err(StoreError::Inconsistent("empreinte de jeton"));
        }
        self.conn.execute(
            "INSERT INTO api_clients (name, token_sha256, created_at) VALUES (?1, ?2, ?3)",
            params![name, token_sha256, now],
        )?;
        Ok(ApiClient {
            id: self.conn.last_insert_rowid(),
            name: name.to_owned(),
            created_at: now,
            last_seen: None,
        })
    }

    /// Les appareils appairés, du plus ancien au plus récent.
    pub fn api_clients(&self) -> Result<Vec<ApiClient>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, created_at, last_seen FROM api_clients ORDER BY id")?;
        let clients = stmt
            .query_map([], |row| {
                Ok(ApiClient {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: row.get(2)?,
                    last_seen: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(clients)
    }

    /// L'appareil appairé dont le jeton a cette empreinte ; note sa venue
    /// (au plus une écriture par minute).
    pub fn api_client_seen(&self, token_sha256: &str, now: UnixSeconds) -> Result<Option<i64>> {
        let found: Option<(i64, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT id, last_seen FROM api_clients WHERE token_sha256 = ?1",
                [token_sha256],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((id, last_seen)) = found else {
            return Ok(None);
        };
        if last_seen.is_none_or(|seen| now - seen >= 60) {
            self.conn
                .execute("UPDATE api_clients SET last_seen = ?1 WHERE id = ?2", [now, id])?;
        }
        Ok(Some(id))
    }

    /// Révoque un appareil appairé : son jeton cesse de fonctionner.
    pub fn remove_api_client(&self, id: i64) -> Result<()> {
        if self.conn.execute("DELETE FROM api_clients WHERE id = ?1", [id])? == 0 {
            return Err(StoreError::NotFound(format!("appareil appairé {id}")));
        }
        Ok(())
    }

    /// Supprime le réglage `key`.
    pub fn remove_setting(&self, key: &str) -> Result<()> {
        self.conn.execute("DELETE FROM settings WHERE key = ?1", [key])?;
        Ok(())
    }

    // ---- Préférences -----------------------------------------------------

    /// La préférence `key`.
    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    /// Change la préférence `key`.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    // ---- Décision --------------------------------------------------------

    /// Le contexte de décision pour cet appareil et cette plateforme, à la
    /// date `now`, avec les capacités données par le centre de compatibilité.
    pub fn context(
        &self,
        device: Option<DeviceId>,
        platform: Option<&str>,
        capabilities: Capabilities,
        now: UnixSeconds,
    ) -> Result<Context> {
        let device_excluded = match device {
            Some(id) => self
                .conn
                .query_row(
                    "SELECT excluded FROM devices WHERE id = ?1",
                    [id.to_string()],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(false),
            None => false,
        };
        let platform_allowlisted = match platform {
            Some(slug) => self
                .conn
                .query_row(
                    "SELECT allowlisted FROM platforms WHERE slug = ?1",
                    [slug],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(false),
            None => false,
        };
        Ok(Context {
            capabilities,
            protection_paused: self.paused_until(now)?.is_some(),
            device_excluded,
            platform_allowlisted,
        })
    }

    // ---- Détections et statistiques --------------------------------------

    /// Enregistre une détection et met à jour les statistiques du jour, en
    /// une seule transaction. Renvoie l'identifiant de l'enregistrement.
    ///
    /// Un résultat « neutralisé » est refusé si l'action ne neutralise rien :
    /// le temps économisé ne peut venir que d'une neutralisation réelle.
    pub fn record(&mut self, record: &DetectionRecord) -> Result<i64> {
        let ids = self.record_many(std::slice::from_ref(record))?;
        ids.first()
            .copied()
            .ok_or(StoreError::Inconsistent("aucun enregistrement"))
    }

    /// Enregistre plusieurs détections en une seule transaction : toutes ou
    /// aucune. Renvoie leurs identifiants.
    pub fn record_many(&mut self, records: &[DetectionRecord]) -> Result<Vec<i64>> {
        if records
            .iter()
            .any(|r| r.outcome.kind() == OutcomeKind::Neutralized && !r.decision.action.neutralizes())
        {
            return Err(StoreError::Inconsistent(
                "résultat « neutralisé » pour une action qui ne neutralise rien",
            ));
        }
        let tx = self.conn.transaction()?;
        let mut ids = Vec::with_capacity(records.len());
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO detections
                   (at, kind, confidence, source, platform, device_id, action, reason, outcome, measured_ms, blocked_host)
                 VALUES (?1, ?2, ?3, ?4, ?5,
                         (SELECT id FROM devices WHERE id = ?6),
                         ?7, ?8, ?9, ?10, ?11)",
            )?;
            for record in records {
                insert.execute(params![
                    record.at,
                    record.kind.as_str(),
                    record.confidence.percent(),
                    record.source.as_str(),
                    record.platform,
                    record.device.map(|d| d.to_string()),
                    record.decision.action.as_str(),
                    record.decision.reason.as_str(),
                    record.outcome.kind().as_str(),
                    record.outcome.measured().map(millis),
                    record.blocked_host,
                ])?;
                ids.push(tx.last_insert_rowid());
                add_statistics(
                    &tx,
                    day_of(record.at),
                    Statistics::of(record.kind, record.outcome),
                )?;
            }
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Les `limit` détections les plus récentes, avec leur identifiant.
    pub fn recent_detections(&self, limit: u32) -> Result<Vec<(i64, DetectionRecord)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, at, kind, confidence, source, platform, device_id, action, reason, outcome,
                    measured_ms, blocked_host
             FROM detections ORDER BY at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit], |row| Ok((row.get(0)?, detection_from_row(row)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Note les requêtes reçues de chaque adresse depuis le dernier appel.
    pub fn record_network_clients(&mut self, seen: &[(IpAddr, u64)], now: UnixSeconds) -> Result<()> {
        if seen.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut upsert = tx.prepare_cached(
                "INSERT INTO network_clients (address, first_seen, last_seen, queries) VALUES (?1, ?2, ?2, ?3)
                 ON CONFLICT (address) DO UPDATE SET last_seen = ?2, queries = queries + ?3",
            )?;
            for (address, queries) in seen {
                upsert.execute(params![address.to_canonical().to_string(), now, signed(*queries)])?;
            }
        }
        // Borne : les appareils vus le moins récemment partent d'abord.
        tx.execute(
            "DELETE FROM network_clients WHERE address IN
               (SELECT address FROM network_clients ORDER BY last_seen DESC LIMIT -1 OFFSET ?1)",
            [MAX_NETWORK_CLIENTS as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Enregistre l'adresse matérielle et le nom trouvés pour `address`
    /// (`hostname` à `None` : cherché, pas trouvé ; le nom déjà connu reste).
    ///
    /// Une adresse matérielle connue remplacée par une autre signale un autre
    /// appareil à la même adresse (bail DHCP réattribué) : le nom de l'ancien
    /// est remplacé par `hostname`, même absent, et ses compteurs repartent
    /// de zéro.
    pub fn set_network_client_details(
        &self,
        address: IpAddr,
        mac: Option<&str>,
        hostname: Option<&str>,
        now: UnixSeconds,
    ) -> Result<()> {
        // Dans un UPDATE, `mac` désigne toujours l'ancienne valeur.
        self.conn.execute(
            "UPDATE network_clients SET
               hostname = CASE WHEN ?2 IS NOT NULL AND mac IS NOT NULL AND mac <> ?2
                               THEN ?3 ELSE coalesce(?3, hostname) END,
               first_seen = CASE WHEN ?2 IS NOT NULL AND mac IS NOT NULL AND mac <> ?2
                                 THEN last_seen ELSE first_seen END,
               queries = CASE WHEN ?2 IS NOT NULL AND mac IS NOT NULL AND mac <> ?2
                              THEN 0 ELSE queries END,
               mac = coalesce(?2, mac),
               named_at = ?4
             WHERE address = ?1",
            params![address.to_canonical().to_string(), mac, hostname, now],
        )?;
        Ok(())
    }

    /// Les appareils vus sur le réseau, les plus récents d'abord, avec
    /// l'appareil déclaré à la même adresse.
    pub fn network_clients(&self) -> Result<Vec<NetworkClient>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.address, c.first_seen, c.last_seen, c.queries, c.mac, c.hostname, c.named_at, d.id
             FROM network_clients c LEFT JOIN devices d ON d.address = c.address
             ORDER BY c.last_seen DESC, c.address",
        )?;
        let clients = stmt
            .query_map([], |row| {
                Ok(NetworkClient {
                    address: parse_column(row, 0)?,
                    first_seen: row.get(1)?,
                    last_seen: row.get(2)?,
                    queries: unsigned(row.get(3)?),
                    mac: row.get(4)?,
                    hostname: row.get(5)?,
                    named_at: row.get(6)?,
                    device: row
                        .get::<_, Option<String>>(7)?
                        .map(|id| id.parse::<DeviceId>())
                        .transpose()
                        .map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                7,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(clients)
    }

    /// Oublie les appareils qui n'ont rien demandé depuis `before`.
    pub fn purge_network_clients_before(&self, before: UnixSeconds) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM network_clients WHERE last_seen < ?1", [before])?)
    }

    /// Supprime les détections antérieures à `before` ; les statistiques
    /// agrégées sont conservées. Renvoie le nombre de détections supprimées.
    pub fn purge_detections_before(&self, before: UnixSeconds) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM detections WHERE at < ?1", [before])?)
    }

    /// Signale que la détection `id` était un faux positif : le domaine
    /// bloqué passe sur la liste blanche, ce qui rétablit le fonctionnement
    /// normal. Renvoie ce domaine, ou `None` si rien n'avait été bloqué.
    pub fn report_false_positive(&self, id: i64, now: UnixSeconds) -> Result<Option<Domain>> {
        let host: Option<Option<String>> = self
            .conn
            .query_row("SELECT blocked_host FROM detections WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(host) = host else {
            return Err(StoreError::NotFound(format!("détection {id}")));
        };
        let Some(domain) = host.as_deref().and_then(|h| Domain::parse(h).ok()) else {
            return Ok(None);
        };
        self.insert_allow(&domain, "false-positive", now)?;
        self.log_security_event(
            "false-positive",
            &format!("{domain} ajouté à la liste blanche"),
            now,
        )?;
        Ok(Some(domain))
    }

    /// Les statistiques cumulées depuis l'installation.
    pub fn statistics(&self) -> Result<Statistics> {
        Ok(self.conn.query_row(
            "SELECT coalesce(sum(ads_detected), 0), coalesce(sum(ads_neutralized), 0),
                    coalesce(sum(trackers_blocked), 0), coalesce(sum(failures), 0),
                    coalesce(sum(time_saved_ms), 0)
             FROM statistics",
            [],
            |row| {
                Ok(Statistics {
                    ads_detected: unsigned(row.get(0)?),
                    ads_neutralized: unsigned(row.get(1)?),
                    trackers_blocked: unsigned(row.get(2)?),
                    failures: unsigned(row.get(3)?),
                    time_saved: Duration::from_millis(unsigned(row.get(4)?)),
                })
            },
        )?)
    }

    // ---- Sécurité --------------------------------------------------------

    /// Ajoute un événement au journal de sécurité.
    pub fn log_security_event(&self, kind: &str, detail: &str, now: UnixSeconds) -> Result<()> {
        self.conn.execute(
            "INSERT INTO security_events (at, kind, detail) VALUES (?1, ?2, ?3)",
            params![now, kind, detail],
        )?;
        Ok(())
    }

    /// Les `limit` derniers événements de sécurité : (date, nature, détail).
    pub fn security_events(&self, limit: u32) -> Result<Vec<(UnixSeconds, String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT at, kind, detail FROM security_events ORDER BY at DESC, id DESC LIMIT ?1")?;
        let events = stmt
            .query_map([limit], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(events)
    }
}

/// Réessaie `f` tant que la base est occupée par une autre connexion, au plus
/// [`BUSY_TIMEOUT`].
fn retry_busy<T>(mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        match f() {
            Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(e, _)))
                if matches!(e.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// Met la base au schéma courant. La version est lue sous verrou d'écriture
/// (transaction `IMMEDIATE`) : une autre connexion qui migre au même moment
/// est attendue, et ses migrations ne sont pas rejouées.
fn migrate(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema { found: version });
    }
    for (index, sql) in MIGRATIONS
        .iter()
        .enumerate()
        .skip(usize::try_from(version).unwrap_or(0))
    {
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", signed(index as u64 + 1))?;
    }
    tx.commit()?;
    Ok(())
}

fn add_statistics(tx: &Transaction<'_>, day: i64, s: Statistics) -> Result<()> {
    tx.execute(
        "INSERT INTO statistics (day, ads_detected, ads_neutralized, trackers_blocked, failures, time_saved_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (day) DO UPDATE SET
           ads_detected = ads_detected + excluded.ads_detected,
           ads_neutralized = ads_neutralized + excluded.ads_neutralized,
           trackers_blocked = trackers_blocked + excluded.trackers_blocked,
           failures = failures + excluded.failures,
           time_saved_ms = time_saved_ms + excluded.time_saved_ms",
        params![
            day,
            signed(s.ads_detected),
            signed(s.ads_neutralized),
            signed(s.trackers_blocked),
            signed(s.failures),
            millis(s.time_saved),
        ],
    )?;
    Ok(())
}

/// Les compteurs sont stockés en `INTEGER` signé (64 bits).
fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn unsigned(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn found(changed: usize, what: impl FnOnce() -> String) -> Result<()> {
    if changed == 0 {
        Err(StoreError::NotFound(what()))
    } else {
        Ok(())
    }
}

const LIST_SOURCE_COLUMNS: &str = "SELECT name, url, category, enabled, etag, sha256, rules, created_at,
                                          last_checked, last_updated, last_error, public_key, signed_at
                                   FROM list_sources";

fn list_source_from_row(row: &Row<'_>) -> rusqlite::Result<ListSource> {
    Ok(ListSource {
        name: row.get(0)?,
        url: row.get(1)?,
        category: parse_column(row, 2)?,
        enabled: row.get(3)?,
        etag: row.get(4)?,
        sha256: row.get(5)?,
        rules: unsigned(row.get(6)?),
        created_at: row.get(7)?,
        last_checked: row.get(8)?,
        last_updated: row.get(9)?,
        last_error: row.get(10)?,
        public_key: row.get(11)?,
        signed_at: row.get(12)?,
    })
}

const DEVICE_COLUMNS: &str =
    "SELECT id, name, kind, mode, engine_version, profile, excluded, created_at, last_sync_at, address
                              FROM devices";

fn device_from_row(row: &Row<'_>) -> rusqlite::Result<Device> {
    Ok(Device {
        id: parse_column(row, 0)?,
        name: row.get(1)?,
        kind: parse_column(row, 2)?,
        mode: parse_column::<Mode>(row, 3)?,
        engine_version: row.get(4)?,
        profile: row.get(5)?,
        excluded: row.get(6)?,
        created_at: row.get(7)?,
        last_sync_at: row.get(8)?,
        address: row
            .get::<_, Option<String>>(9)?
            .map(|a| a.parse::<IpAddr>())
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(e)))?,
    })
}

fn detection_from_row(row: &Row<'_>) -> rusqlite::Result<DetectionRecord> {
    let confidence: u8 = row.get(3)?;
    let device: Option<String> = row.get(6)?;
    let measured_ms: Option<i64> = row.get(10)?;
    Ok(DetectionRecord {
        at: row.get(1)?,
        kind: parse_column(row, 2)?,
        confidence: Confidence::new(confidence).ok_or_else(|| corrupt(3, "confiance hors bornes"))?,
        source: parse_column(row, 4)?,
        platform: row.get(5)?,
        device: device
            .map(|d| d.parse::<DeviceId>())
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(e)))?,
        decision: Decision {
            action: parse_column(row, 7)?,
            reason: parse_column::<Reason>(row, 8)?,
        },
        outcome: Outcome::from_parts(
            parse_column(row, 9)?,
            measured_ms.map(|ms| Duration::from_millis(unsigned(ms))),
        ),
        blocked_host: row.get(11)?,
    })
}

fn parse_column<T>(row: &Row<'_>, index: usize) -> rusqlite::Result<T>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let text: String = row.get(index)?;
    text.parse()
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(e)))
}

fn corrupt(index: usize, message: &'static str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(index, Type::Integer, message.into())
}
