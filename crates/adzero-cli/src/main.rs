//! `adzero` : administration locale d'ADZERO.
//!
//! Sur la passerelle Linux, c'est l'interface d'administration en attendant
//! le Control Center ; pendant le développement, c'est le moyen d'exercer le
//! moteur de bout en bout.

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use adzero_compatibility::Matrix;
use adzero_core::time::{format_duration, now};
use adzero_core::{Device, DeviceId, DeviceKind};
use adzero_network::{Config, FilterHandle, ListFile, Maintenance, Server};
use adzero_rules::{AllowOrigin, Domain, ListCategory, RuleSet, Verdict, parse_list};
use adzero_security::{PublicKey, SecretKey, trusted_comment};
use adzero_storage::{ListSource, Store};
use adzero_update::{
    HttpFetcher, ListDir, OFFERED_SETTING, Profile, Rejection, UpdateOutcome, add_catalog, catalog,
    check_url, rollback, update, update_all,
};
use clap::{Parser, Subcommand};

type CliResult = Result<(), Box<dyn Error>>;

/// ADZERO : détection et réduction des publicités, en local.
#[derive(Parser)]
#[command(name = "adzero", version, about)]
struct Cli {
    /// Base de données locale (par défaut : $ADZERO_DB, sinon
    /// ~/.local/share/adzero/adzero.db).
    #[arg(long, global = true, value_name = "FICHIER")]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Crée la base locale et installe le catalogue des plateformes.
    Init,
    /// Tableau de bord : état général, appareils, statistiques.
    Status,
    /// Gestion des appareils.
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Liste blanche par plateforme.
    #[command(subcommand)]
    Platform(PlatformCommand),
    /// Liste blanche par domaine.
    #[command(subcommand)]
    Allow(AllowCommand),
    /// Listes de filtrage.
    #[command(subcommand)]
    Rules(RulesCommand),
    /// Centre de compatibilité.
    Compat {
        /// Seulement cette plateforme (slug, par exemple `netflix`).
        #[arg(long)]
        platform: Option<String>,
        /// Seulement ce type d'appareil (par exemple `android-tv`).
        #[arg(long)]
        device: Option<DeviceKind>,
    },
    /// Historique des détections.
    History {
        /// Nombre de détections affichées.
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Statistiques.
    Stats,
    /// Désactive temporairement la protection.
    Pause {
        /// Durée de la pause, en minutes.
        minutes: u32,
    },
    /// Reprend la protection.
    Resume,
    /// Démarre le serveur DNS filtrant de la passerelle (jusqu'à l'arrêt du processus).
    Serve(ServeArgs),
    /// Listes de filtrage téléchargées : sources, mises à jour, retour arrière.
    #[command(subcommand)]
    Lists(ListsCommand),
    /// Signale qu'une détection de l'historique était une erreur : le domaine
    /// bloqué passe sur la liste blanche.
    FalsePositive {
        /// Numéro de la détection (colonne « n° » de `adzero history`).
        id: i64,
    },
    /// API locale (HTTP/JSON), centre de contrôle et appareils appairés.
    #[command(subcommand)]
    Api(ApiCommand),
    /// Diagnostic de la passerelle : ce qui va, ce qui ne va pas, et quoi
    /// faire (à joindre à une demande d'assistance avec --json).
    Doctor(DoctorArgs),
    /// Signatures minisign : clés, signature et vérification de listes ou de paquets.
    #[command(subcommand)]
    Signature(SignatureCommand),
    /// Met à jour le logiciel de la passerelle (paquet Debian signé), sans
    /// rien demander : lancé chaque jour par adzero-upgrade.timer.
    Upgrade(UpgradeArgs),
}

#[derive(clap::Args)]
struct DoctorArgs {
    /// Résolveur amont à vérifier (sinon ADZERO_UPSTREAM, ou le fichier de configuration).
    #[arg(long, env = "ADZERO_UPSTREAM", value_parser = parse_dns_server)]
    upstream: Option<SocketAddr>,
    /// Adresse d'écoute de la passerelle (sinon ADZERO_LISTEN, le fichier de
    /// configuration, ou 0.0.0.0:53).
    #[arg(long, env = "ADZERO_LISTEN")]
    listen: Option<SocketAddr>,
    /// Fichier de configuration du service, lu pour ce qui n'est pas donné.
    #[arg(
        long,
        env = "ADZERO_ENV_FILE",
        default_value = "/etc/adzero/adzero.env",
        value_name = "FICHIER"
    )]
    config: PathBuf,
    /// Résultat en JSON (pour l'assistance).
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct UpgradeArgs {
    /// Vérifie seulement : n'installe rien.
    #[arg(long)]
    check: bool,
    /// Mise à jour automatique : 1 (oui) ou 0 (non). Sinon la variable
    /// ADZERO_AUTO_UPGRADE (environnement, puis fichier de configuration ;
    /// absente ou vide : oui). ADZERO_AUTO_UPGRADE=0 la coupe (`--check`
    /// reste possible) ; `--auto 1` installe quand même, à la main.
    #[arg(
        long,
        action = clap::ArgAction::Set,
        value_parser = parse_switch,
        value_name = "OUI/NON"
    )]
    auto: Option<bool>,
    /// Adresse des publications, terminée par / (sinon ADZERO_UPGRADE_URL, le
    /// fichier de configuration, ou les publications d'ADZERO).
    #[arg(long, env = "ADZERO_UPGRADE_URL", value_name = "ADRESSE")]
    url: Option<String>,
    /// Clé publique des publications : fichier .pub ou ligne en base64 (sinon
    /// ADZERO_UPGRADE_KEY, le fichier de configuration, ou
    /// /usr/share/adzero/adzero.pub).
    #[arg(long, env = "ADZERO_UPGRADE_KEY", value_name = "CLÉ")]
    key: Option<String>,
    /// Fichier de configuration du service, lu pour ce qui n'est pas donné
    /// (comme le fait adzero-upgrade.service).
    #[arg(
        long,
        env = "ADZERO_ENV_FILE",
        default_value = "/etc/adzero/adzero.env",
        value_name = "FICHIER"
    )]
    config: PathBuf,
}

#[derive(Subcommand)]
enum SignatureCommand {
    /// Crée une paire de clés : NOM.key (secrète, non chiffrée, à garder
    /// hors du dépôt) et NOM.pub (publique, à diffuser).
    Keygen {
        /// Nom des fichiers, sans extension.
        #[arg(default_value = "adzero")]
        name: PathBuf,
    },
    /// Signe un fichier : écrit FICHIER.minisig, avec l'heure de signature.
    Sign {
        /// Fichier à signer.
        file: PathBuf,
        /// Clé secrète (fichier de `adzero signature keygen` ou de `minisign -G -W`).
        #[arg(long, value_name = "FICHIER")]
        key: PathBuf,
    },
    /// Vérifie un fichier avec sa signature FICHIER.minisig.
    Verify {
        /// Fichier signé.
        file: PathBuf,
        /// Clé publique : la ligne en base64 ou le fichier .pub.
        #[arg(long = "public-key", value_name = "CLÉ")]
        public_key: String,
        /// Signature, si elle n'est pas à côté du fichier.
        #[arg(long, value_name = "FICHIER")]
        signature: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ApiCommand {
    /// Crée un nouveau jeton principal ; le précédent cesse de fonctionner.
    Token,
    /// Crée un code d'appairage (10 minutes, usage unique) pour ouvrir le
    /// centre de contrôle sur un nouvel appareil.
    Pair,
    /// Liste les appareils appairés.
    Clients,
    /// Révoque un appareil appairé : son accès cesse aussitôt.
    Revoke {
        /// Numéro de l'appareil (colonne « n° » de `adzero api clients`).
        id: i64,
    },
    /// Affiche l'autorité de certification du centre de contrôle (créée au
    /// besoin) : nom, empreinte à comparer sur l'iPhone, fichier.
    Certificate,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Adresse d'écoute, UDP et TCP.
    #[arg(long, env = "ADZERO_LISTEN", default_value = "0.0.0.0:53")]
    listen: SocketAddr,
    /// Résolveur amont, par exemple le routeur : 192.168.1.1 (port 53 par défaut).
    #[arg(long, env = "ADZERO_UPSTREAM", value_parser = parse_dns_server)]
    upstream: Option<SocketAddr>,
    /// Liste locale de domaines publicitaires (hosts, domaines ou Adblock) ;
    /// répétable, ou séparée par des virgules dans la variable.
    #[arg(
        long = "ads",
        env = "ADZERO_ADS",
        value_delimiter = ',',
        value_name = "FICHIER"
    )]
    ads: Vec<PathBuf>,
    /// Liste locale de traqueurs ; répétable.
    #[arg(
        long = "trackers",
        env = "ADZERO_TRACKERS",
        value_delimiter = ',',
        value_name = "FICHIER"
    )]
    trackers: Vec<PathBuf>,
    /// Durée de conservation de l'historique détaillé, en jours.
    #[arg(long, env = "ADZERO_RETENTION_DAYS", default_value_t = adzero_network::DEFAULT_RETENTION_DAYS)]
    retention_days: u32,
    /// Ajoute au démarrage les listes recommandées (publicités du monde
    /// entier et de chaque région) jamais proposées ; `--catalog false` ou
    /// ADZERO_CATALOG=0 pour s'en passer. Voir `adzero lists catalog`.
    #[arg(
        long,
        env = "ADZERO_CATALOG",
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = parse_switch_on_by_default,
        value_name = "OUI/NON"
    )]
    catalog: bool,
    /// Note les appareils du réseau local qui interrogent la passerelle
    /// (adresse, adresse matérielle, nom donné par le routeur ; jamais ce
    /// qu'ils demandent) : `adzero device discovered`. ADZERO_DISCOVERY=0
    /// pour s'en passer.
    #[arg(
        long,
        env = "ADZERO_DISCOVERY",
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = parse_switch_on_by_default,
        value_name = "OUI/NON"
    )]
    discovery: bool,
    /// Intervalle de mise à jour des listes téléchargées, en heures (0 : jamais).
    #[arg(long, env = "ADZERO_UPDATE_HOURS", default_value_t = 24)]
    update_hours: u32,
    /// Démarre aussi l'API locale à cette adresse (127.0.0.1:8053 par exemple ;
    /// adresse locale seulement). Jeton : `adzero api token`.
    #[arg(long, env = "ADZERO_API", value_name = "ADRESSE")]
    api: Option<SocketAddr>,
    /// Démarre le centre de contrôle chiffré (HTTPS) sur cette adresse
    /// privée de la passerelle : 192.168.1.10 (port 8443 par défaut).
    #[arg(long, env = "ADZERO_CONTROL", value_name = "ADRESSE", value_parser = parse_control)]
    control: Option<SocketAddr>,
}

#[derive(Subcommand)]
enum ListsCommand {
    /// Ajoute une source de liste à télécharger.
    Add {
        /// Nom court (a-z, 0-9, « - »).
        name: String,
        /// Adresse HTTPS de la liste.
        url: String,
        /// Catégorie : ads (publicités) ou trackers (traqueurs).
        #[arg(long, default_value = "ads")]
        category: ListCategory,
        /// Exige une signature minisign faite avec cette clé publique (la
        /// ligne en base64 ou le fichier .pub) ; voir `adzero lists key`.
        #[arg(long = "public-key", value_name = "CLÉ")]
        public_key: Option<String>,
    },
    /// Exige une signature pour une liste (clé publique minisign), affiche la
    /// clé exigée, ou n'en exige plus (`--remove`).
    Key {
        /// Nom de la source.
        name: String,
        /// Clé publique : la ligne en base64 (`RW...`) ou le fichier .pub.
        #[arg(conflicts_with = "remove")]
        public_key: Option<String>,
        /// N'exige plus de signature.
        #[arg(long)]
        remove: bool,
    },
    /// Liste les sources et l'état de leur dernière mise à jour.
    List,
    /// Supprime une source et ses fichiers.
    Remove {
        /// Nom de la source.
        name: String,
    },
    /// Réactive une source.
    Enable {
        /// Nom de la source.
        name: String,
    },
    /// Désactive une source (elle n'est plus utilisée ni mise à jour).
    Disable {
        /// Nom de la source.
        name: String,
    },
    /// Télécharge les nouvelles versions : toutes les sources actives, ou une seule.
    Update {
        /// Nom de la source.
        name: Option<String>,
        /// Accepte une version qui a perdu plus de la moitié de ses règles.
        #[arg(long, requires = "name")]
        force: bool,
    },
    /// Remet en service la version précédente d'une liste.
    Rollback {
        /// Nom de la source.
        name: String,
    },
    /// Catalogue des listes recommandées : publicités du monde entier et de
    /// chaque région, ajoutées automatiquement au démarrage de la passerelle.
    Catalog {
        /// Ajoute maintenant celles qui n'ont jamais été proposées.
        #[arg(long)]
        add: bool,
    },
    /// Historique des versions d'une liste.
    History {
        /// Nom de la source.
        name: String,
    },
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Enregistre un appareil.
    Add {
        /// Nom (« Salon », « Téléphone »...).
        name: String,
        /// Type : apple-tv, android-tv, google-tv, iphone, ipad, tizen, webos, gateway, other.
        #[arg(long)]
        kind: DeviceKind,
        /// Adresse IP sur le réseau domestique, pour que la passerelle le reconnaisse.
        #[arg(long)]
        address: Option<IpAddr>,
    },
    /// Donne à un appareil son adresse IP sur le réseau domestique.
    Address {
        /// Nom ou début de l'identifiant.
        device: String,
        /// Adresse IP (de préférence réservée dans le routeur).
        #[arg(required_unless_present = "clear")]
        address: Option<IpAddr>,
        /// Retire l'adresse.
        #[arg(long, conflicts_with = "address")]
        clear: bool,
    },
    /// Liste les appareils.
    List,
    /// Les appareils vus sur le réseau (ils interrogent la passerelle), avec
    /// leur nom donné par le routeur et la commande pour les déclarer.
    Discovered,
    /// Renomme un appareil.
    Rename {
        /// Nom actuel ou début de l'identifiant.
        device: String,
        /// Nouveau nom.
        name: String,
    },
    /// Exclut un appareil de la protection.
    Exclude {
        /// Nom ou début de l'identifiant.
        device: String,
    },
    /// Remet un appareil sous protection.
    Include {
        /// Nom ou début de l'identifiant.
        device: String,
    },
    /// Supprime un appareil.
    Remove {
        /// Nom ou début de l'identifiant.
        device: String,
    },
}

#[derive(Subcommand)]
enum PlatformCommand {
    /// Liste les plateformes du catalogue.
    List,
    /// Met une plateforme sur la liste blanche : ADZERO n'y agit plus.
    Allow {
        /// Slug de la plateforme.
        platform: String,
    },
    /// Retire une plateforme de la liste blanche.
    Disallow {
        /// Slug de la plateforme.
        platform: String,
    },
}

#[derive(Subcommand)]
enum AllowCommand {
    /// Ajoute un domaine (et ses sous-domaines) à la liste blanche.
    Add {
        /// Domaine.
        domain: Domain,
    },
    /// Retire un domaine de la liste blanche.
    Remove {
        /// Domaine.
        domain: Domain,
    },
    /// Affiche la liste blanche.
    List,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Lit une liste de filtrage et signale les lignes écartées.
    Lint {
        /// Fichier de liste (hosts, domaines ou Adblock).
        file: PathBuf,
    },
    /// Indique ce qu'ADZERO ferait d'un nom d'hôte.
    Check {
        /// Nom d'hôte.
        host: Domain,
        /// Listes de filtrage à utiliser.
        #[arg(long = "list", value_name = "FICHIER")]
        lists: Vec<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> CliResult {
    // Les signatures n'ont pas besoin de la base.
    let command = match cli.command {
        Command::Signature(command) => return signature(command),
        Command::Upgrade(args) => return upgrade(args),
        command => command,
    };
    let cli = Cli { command, ..cli };
    let path = db_path(cli.db);
    let matrix = Matrix::builtin();
    let mut store = open(&path, &matrix)?;
    let now = now();
    match cli.command {
        Command::Init => {
            println!("Base locale prête : {}", path.display());
            println!("{} plateformes au catalogue.", matrix.platforms().len());
        }
        Command::Status => status(&store, &matrix, now)?,
        Command::Device(command) => device(&store, command, now)?,
        Command::Platform(command) => platform(&store, &matrix, command)?,
        Command::Allow(command) => allow(&store, command, now)?,
        Command::Rules(command) => rules(&store, command)?,
        Command::Compat { platform, device } => compat(&matrix, platform.as_deref(), device)?,
        Command::History { limit } => history(&store, limit)?,
        Command::Stats => stats(&store)?,
        Command::Pause { minutes } => {
            if minutes == 0 {
                return Err("la durée de la pause doit être d'au moins une minute".into());
            }
            store.pause_until(now + i64::from(minutes) * 60)?;
            store.log_security_event("pause", &format!("protection en pause pour {minutes} min"), now)?;
            println!("Protection en pause pour {minutes} min.");
        }
        Command::Resume => {
            store.resume()?;
            println!("Protection active.");
        }
        Command::Serve(args) => serve(store, &path, args)?,
        Command::Lists(command) => lists(&mut store, &path, command, now)?,
        // Traitées avant l'ouverture de la base (voir plus haut).
        Command::Signature(command) => signature(command)?,
        Command::Upgrade(args) => upgrade(args)?,
        Command::Doctor(args) => doctor(&store, args, now)?,
        Command::FalsePositive { id } => match store.report_false_positive(id, now)? {
            Some(domain) => println!("{domain} est sur la liste blanche : il ne sera plus bloqué."),
            None => println!("La détection {id} n'avait rien bloqué : rien à restaurer."),
        },
        Command::Api(ApiCommand::Token) => {
            let token = adzero_api::new_token(&store)?;
            println!("{token}");
            eprintln!(
                "Jeton de l'API locale : à garder secret, il ne sera plus affiché \
                 (seule son empreinte est conservée). En-tête : Authorization: Bearer <jeton>"
            );
        }
        Command::Api(ApiCommand::Pair) => {
            let code = adzero_api::new_pairing_code(&store, now)?;
            println!("{}", code.code);
            eprintln!(
                "Code d'appairage, valable 10 minutes et une seule fois : à saisir dans le \
                 centre de contrôle, sur l'appareil à appairer (5 essais au plus)."
            );
        }
        Command::Api(ApiCommand::Clients) => {
            let clients = store.api_clients()?;
            if clients.is_empty() {
                println!("Aucun appareil appairé. Pour en ajouter un : adzero api pair");
            }
            for c in clients {
                let seen = c
                    .last_seen
                    .map_or_else(|| "jamais vu".to_owned(), |t| format!("vu {}", ago(now, t)));
                println!(
                    "n° {:<4} {:<32} appairé {}, {seen}",
                    c.id,
                    c.name,
                    ago(now, c.created_at)
                );
            }
        }
        Command::Api(ApiCommand::Revoke { id }) => {
            store.remove_api_client(id)?;
            println!("Appareil n° {id} révoqué : son accès a cessé.");
        }
        Command::Api(ApiCommand::Certificate) => {
            let authority = adzero_api::certs::Authority::load_or_create(&control_dir(&path), now)
                .map_err(|e| format!("autorité du centre de contrôle : {e}"))?;
            println!("Autorité : {}", authority.common_name());
            println!("Empreinte SHA-256 : {}", authority.fingerprint());
            println!("Certificat : {}", authority.dir().join("ca.pem").display());
        }
    }
    Ok(())
}

/// La base d'une installation système de la passerelle.
const SYSTEM_DB: &str = "/var/lib/adzero/adzero.db";

fn db_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("ADZERO_DB") {
        return PathBuf::from(path);
    }
    // Installation système (paquet, service systemd) : le dossier suffit,
    // la base n'existe qu'après la première commande. Un dossier illisible
    // (droits de l'utilisateur adzero) compte aussi : l'ouverture expliquera
    // comment faire.
    let system = PathBuf::from(SYSTEM_DB);
    if let Some(dir) = system.parent() {
        match std::fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => return system,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return system,
            _ => {}
        }
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")));
    match base {
        Some(base) => base.join("adzero").join("adzero.db"),
        None => PathBuf::from("adzero.db"),
    }
}

fn open(path: &std::path::Path, matrix: &Matrix) -> Result<Store, Box<dyn Error>> {
    let opened = (|| -> Result<Store, Box<dyn Error>> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Store::open(path)?)
    })();
    let mut store = opened.map_err(|e| -> Box<dyn Error> {
        if path == Path::new(SYSTEM_DB) {
            format!("{e}\n  la passerelle est installée comme service : sudo -u adzero adzero ...").into()
        } else {
            e
        }
    })?;
    store.sync_platforms(
        matrix
            .platforms()
            .iter()
            .map(|p| (p.slug.as_str(), p.name.as_str(), p.category.as_str())),
    )?;
    Ok(store)
}

fn status(store: &Store, matrix: &Matrix, now: i64) -> CliResult {
    let devices = store.devices()?;
    let stats = store.statistics()?;
    let protection = match store.paused_until(now)? {
        Some(until) => format!("en pause (encore {} min)", (until - now + 59) / 60),
        None => "active".to_owned(),
    };
    println!("ADZERO {}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("  Protection               {protection}");
    println!(
        "  Appareils                {} ({} exclus)",
        devices.len(),
        devices.iter().filter(|d| d.excluded).count()
    );
    println!("  Publicités détectées     {}", stats.ads_detected);
    println!("  Publicités neutralisées  {}", stats.ads_neutralized);
    println!("  Traqueurs bloqués        {}", stats.trackers_blocked);
    println!("  Temps économisé mesuré   {}", format_duration(stats.time_saved));
    println!(
        "  Plateformes              {} au catalogue, {} fiches vérifiées",
        matrix.platforms().len(),
        matrix.entries().iter().filter(|e| e.verified.is_some()).count()
    );
    println!("  Moteur                   local, sans cloud");
    Ok(())
}

fn find_device(store: &Store, query: &str) -> Result<Device, Box<dyn Error>> {
    let devices = store.devices()?;
    let by_name: Vec<&Device> = devices
        .iter()
        .filter(|d| d.name.to_lowercase() == query.trim().to_lowercase())
        .collect();
    let matches: Vec<&Device> = if !by_name.is_empty() {
        by_name
    } else if query.len() >= 4 {
        let query = query.to_ascii_lowercase();
        devices
            .iter()
            .filter(|d| d.id.to_string().starts_with(&query))
            .collect()
    } else {
        Vec::new()
    };
    match matches.as_slice() {
        [device] => Ok((*device).clone()),
        [] => Err(format!("aucun appareil « {query} » (voir `adzero device list`)").into()),
        _ => Err(format!("plusieurs appareils correspondent à « {query} » : préciser l'identifiant").into()),
    }
}

fn device(store: &Store, command: DeviceCommand, now: i64) -> CliResult {
    match command {
        DeviceCommand::Add { name, kind, address } => {
            let device = store.add_device(&name, kind, now)?;
            if let Some(address) = address
                && let Err(e) = store.set_device_address(device.id, Some(address))
            {
                store.remove_device(device.id)?;
                return Err(e.into());
            }
            println!(
                "Appareil « {} » enregistré ({}, mode {}) : {}",
                device.name,
                device.kind.label(),
                device.mode,
                device.id
            );
        }
        DeviceCommand::List => {
            let devices = store.devices()?;
            if devices.is_empty() {
                println!("Aucun appareil. Ajouter : adzero device add \"Salon\" --kind apple-tv");
            }
            for d in devices {
                println!(
                    "{}  {:<20} {:<18} {:<8} {:<16} {}",
                    short(d.id),
                    d.name,
                    d.kind.label(),
                    d.mode,
                    d.address.map(|a| a.to_string()).unwrap_or_else(|| "—".to_owned()),
                    if d.excluded { "exclu" } else { "protégé" }
                );
            }
        }
        DeviceCommand::Discovered => {
            let clients = store.network_clients()?;
            if clients.is_empty() {
                println!(
                    "Aucun appareil vu pour l'instant : la passerelle note ceux du réseau local \
                     qui l'interrogent (service en marche, DNS du routeur réglé sur la passerelle)."
                );
            }
            let devices = store.devices()?;
            for c in clients {
                let name = c.hostname.as_deref().unwrap_or("(nom inconnu)");
                let state = match c.device.and_then(|id| devices.iter().find(|d| d.id == id)) {
                    Some(d) => format!("déclaré : {}", d.name),
                    None => "non déclaré".to_owned(),
                };
                println!(
                    "{:<16} {:<28} {:<17} {:>7} req.  vu {}  {state}",
                    c.address.to_string(),
                    name,
                    c.mac.as_deref().unwrap_or("—"),
                    c.queries,
                    format_age(now - c.last_seen),
                );
                if c.device.is_none() {
                    let label = c
                        .hostname
                        .as_deref()
                        .map(|h| h.split('.').next().unwrap_or(h).to_owned())
                        .unwrap_or_else(|| format!("Appareil {}", c.address));
                    let kind = c
                        .hostname
                        .as_deref()
                        .and_then(DeviceKind::guess_from_name)
                        .unwrap_or(DeviceKind::Other);
                    println!(
                        "{:<16} adzero device add \"{label}\" --kind {kind} --address {}",
                        "", c.address
                    );
                }
            }
        }
        DeviceCommand::Address {
            device,
            address,
            clear,
        } => {
            let d = find_device(store, &device)?;
            let address = if clear { None } else { address };
            store.set_device_address(d.id, address)?;
            match address {
                Some(a) => println!("« {} » est reconnu à l'adresse {a}.", d.name),
                None => println!("« {} » n'a plus d'adresse.", d.name),
            }
        }
        DeviceCommand::Rename { device, name } => {
            let d = find_device(store, &device)?;
            store.rename_device(d.id, &name)?;
            println!("« {} » s'appelle maintenant « {} ».", d.name, name.trim());
        }
        DeviceCommand::Exclude { device } => {
            let d = find_device(store, &device)?;
            store.set_device_excluded(d.id, true)?;
            println!("« {} » est exclu de la protection.", d.name);
        }
        DeviceCommand::Include { device } => {
            let d = find_device(store, &device)?;
            store.set_device_excluded(d.id, false)?;
            println!("« {} » est de nouveau protégé.", d.name);
        }
        DeviceCommand::Remove { device } => {
            let d = find_device(store, &device)?;
            store.remove_device(d.id)?;
            println!("« {} » est supprimé.", d.name);
        }
    }
    Ok(())
}

fn short(id: DeviceId) -> String {
    id.to_string()[..8].to_owned()
}

fn platform(store: &Store, matrix: &Matrix, command: PlatformCommand) -> CliResult {
    let known = |slug: &str| -> Result<(), Box<dyn Error>> {
        if matrix.platform(slug).is_none() {
            let slugs: Vec<&str> = matrix.platforms().iter().map(|p| p.slug.as_str()).collect();
            return Err(format!(
                "plateforme « {slug} » inconnue (plateformes : {})",
                slugs.join(", ")
            )
            .into());
        }
        Ok(())
    };
    match command {
        PlatformCommand::List => {
            let allowlisted = store.allowlisted_platforms()?;
            for p in matrix.platforms() {
                let mark = if allowlisted.contains(&p.slug) {
                    "liste blanche"
                } else {
                    ""
                };
                println!("{:<14} {:<34} {:<13} {mark}", p.slug, p.name, p.category);
            }
        }
        PlatformCommand::Allow { platform } => {
            known(&platform)?;
            store.set_platform_allowlisted(&platform, true)?;
            println!("{platform} est sur la liste blanche : ADZERO n'y agit plus.");
        }
        PlatformCommand::Disallow { platform } => {
            known(&platform)?;
            store.set_platform_allowlisted(&platform, false)?;
            println!("{platform} n'est plus sur la liste blanche.");
        }
    }
    Ok(())
}

fn allow(store: &Store, command: AllowCommand, now: i64) -> CliResult {
    match command {
        AllowCommand::Add { domain } => {
            if domain.label_count() < 2 {
                return Err(format!(
                    "« {domain} » couvrirait tout un domaine de premier niveau : indiquer un domaine précis"
                )
                .into());
            }
            if store.allow_domain(&domain, now)? {
                println!("{domain} et ses sous-domaines ne seront jamais bloqués.");
            } else {
                println!("{domain} est déjà sur la liste blanche.");
            }
        }
        AllowCommand::Remove { domain } => {
            if store.disallow_domain(&domain)? {
                println!("{domain} est retiré de la liste blanche.");
            } else {
                println!("{domain} n'était pas sur la liste blanche.");
            }
        }
        AllowCommand::List => {
            let domains = store.allowed_domains()?;
            if domains.is_empty() {
                println!("La liste blanche est vide.");
            }
            for domain in domains {
                println!("{domain}");
            }
        }
    }
    Ok(())
}

fn rules(store: &Store, command: RulesCommand) -> CliResult {
    match command {
        RulesCommand::Lint { file } => {
            let text = read(&file)?;
            let list = parse_list(&text);
            println!(
                "{} : {} règles retenues, {} lignes écartées",
                file.display(),
                list.rules.len(),
                list.skipped.len()
            );
            for s in &list.skipped {
                println!("  ligne {} : {}", s.line, s.reason.explain());
            }
        }
        RulesCommand::Check { host, lists } => {
            let mut set = RuleSet::new();
            for file in &lists {
                set.add_list(&parse_list(&read(file)?));
            }
            for domain in store.allowed_domains()? {
                set.allow_user(&domain);
            }
            match set.check(&host) {
                Verdict::Block { rule, category } => {
                    let category = match category {
                        ListCategory::Ads => "publicité",
                        ListCategory::Trackers => "traqueur",
                    };
                    println!("{host} : bloqué, {category} (règle {rule})");
                }
                Verdict::Allow {
                    rule,
                    origin: AllowOrigin::User,
                } => {
                    println!("{host} : autorisé (liste blanche : {rule})");
                }
                Verdict::Allow {
                    rule,
                    origin: AllowOrigin::List,
                } => {
                    println!("{host} : autorisé (exception de liste : {rule})");
                }
                Verdict::Allow {
                    rule,
                    origin: AllowOrigin::Essential,
                } => {
                    println!("{host} : autorisé (domaine essentiel au réseau : {rule})");
                }
                Verdict::NoMatch => println!("{host} : aucune règle, la requête passe"),
            }
        }
    }
    Ok(())
}

fn read(file: &std::path::Path) -> Result<String, Box<dyn Error>> {
    std::fs::read_to_string(file).map_err(|e| format!("{} : {e}", file.display()).into())
}

fn compat(matrix: &Matrix, platform: Option<&str>, device: Option<DeviceKind>) -> CliResult {
    if let Some(slug) = platform
        && matrix.platform(slug).is_none()
    {
        return Err(format!("plateforme « {slug} » inconnue").into());
    }
    let platforms: Vec<_> = matrix
        .platforms()
        .iter()
        .filter(|p| platform.is_none_or(|slug| p.slug == slug))
        .collect();
    let devices: Vec<DeviceKind> = match device {
        Some(kind) => vec![kind],
        None => DeviceKind::ALL
            .iter()
            .copied()
            .filter(|k| *k != DeviceKind::Other)
            .collect(),
    };
    let detailed = platform.is_some() && device.is_some();
    for p in platforms {
        for kind in &devices {
            let e = matrix.entry(&p.slug, *kind);
            if detailed {
                println!("{} sur {} : {}", p.name, kind.label(), e.status.label());
                println!("  Filtrage réseau          {}", e.network_filtering.label());
                println!("  Détection publicitaire   {}", e.ad_detection.label());
                println!("  Suppression automatique  {}", e.automatic_removal.label());
                println!("  Contrôle du lecteur      {}", e.player_control.label());
                match &e.verified {
                    Some(v) => println!("  Vérifié le {} ({})", v.date, v.report),
                    None => println!("  Aucun test documenté"),
                }
                if let Some(notes) = &e.notes {
                    println!("  {notes}");
                }
            } else {
                println!("{:<34} {:<18} {}", p.name, kind.label(), e.status.label());
            }
        }
    }
    Ok(())
}

fn history(store: &Store, limit: u32) -> CliResult {
    let records = store.recent_detections(limit)?;
    if records.is_empty() {
        println!("Aucune détection.");
        return Ok(());
    }
    println!("    n°  nature                            conf.  plateforme     décision");
    for (id, r) in records {
        println!(
            "{id:>6}  {:<32} {:>6}  {:<14} {}{}",
            r.kind.label(),
            r.confidence.to_string(),
            r.platform.as_deref().unwrap_or("—"),
            r.decision.reason.explain(),
            r.blocked_host.map(|h| format!(" ({h})")).unwrap_or_default()
        );
    }
    Ok(())
}

fn stats(store: &Store) -> CliResult {
    let s = store.statistics()?;
    println!("Publicités détectées      {}", s.ads_detected);
    println!("Publicités neutralisées   {}", s.ads_neutralized);
    println!("Traqueurs bloqués         {}", s.trackers_blocked);
    println!("Actions échouées          {}", s.failures);
    println!("Temps économisé mesuré    {}", format_duration(s.time_saved));
    println!();
    println!("Le temps économisé ne compte que les publicités neutralisées dont la durée a été mesurée.");
    Ok(())
}

fn parse_dns_server(text: &str) -> Result<SocketAddr, String> {
    text.parse::<SocketAddr>()
        .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("« {text} » n'est pas une adresse (exemples : 192.168.1.1, 9.9.9.9:53)"))
}

/// Un réglage oui/non (option ou variable de /etc/adzero/adzero.env) : `1`/`0`,
/// `oui`/`non`, `true`/`false`, `yes`/`no`, `on`/`off`, sans distinction de
/// casse. Le même analyseur sert au service, à la mise à jour et au diagnostic.
fn parse_switch(text: &str) -> Result<bool, String> {
    match text.trim().to_lowercase().as_str() {
        "1" | "oui" | "o" | "vrai" | "true" | "t" | "yes" | "y" | "on" => Ok(true),
        "0" | "non" | "n" | "faux" | "false" | "f" | "no" | "off" => Ok(false),
        _ => Err(format!("« {text} » : indiquer 1 (oui) ou 0 (non)")),
    }
}

/// Un réglage oui/non facultatif : une valeur vide (`ADZERO_DISCOVERY=` dans
/// /etc/adzero/adzero.env, que systemd transmet vide) compte comme absente,
/// pour le service comme pour la mise à jour et le diagnostic.
fn parse_optional_switch(text: &str) -> Result<Option<bool>, String> {
    if text.trim().is_empty() {
        Ok(None)
    } else {
        parse_switch(text).map(Some)
    }
}

/// Un réglage oui/non du service, actif par défaut (vide : actif).
fn parse_switch_on_by_default(text: &str) -> Result<bool, String> {
    Ok(parse_optional_switch(text)?.unwrap_or(true))
}

/// « il y a 5 min », « il y a 3 j ».
fn ago(now: i64, then: i64) -> String {
    match (now - then).max(0) {
        s if s < 60 => "à l'instant".to_owned(),
        s if s < 3600 => format!("il y a {} min", s / 60),
        s if s < 86_400 => format!("il y a {} h", s / 3600),
        s => format!("il y a {} j", s / 86_400),
    }
}

/// Accepte `192.168.1.10` (port 8443) ou `192.168.1.10:9443`.
fn parse_control(text: &str) -> Result<SocketAddr, String> {
    text.parse::<SocketAddr>()
        .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 8443)))
        .map_err(|_| format!("« {text} » n'est pas une adresse (exemples : 192.168.1.10, 192.168.1.10:8443)"))
}

/// Le dossier de l'autorité du centre de contrôle, à côté de la base.
fn control_dir(db: &Path) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join("control")
}

fn lists_dir(db: &Path) -> Result<ListDir, Box<dyn Error>> {
    Ok(ListDir::beside(db)?)
}

fn serve(store: Store, db: &Path, args: ServeArgs) -> CliResult {
    let ServeArgs {
        listen,
        upstream,
        ads,
        trackers,
        retention_days,
        update_hours,
        api,
        control,
        catalog,
        discovery,
    } = args;
    let upstream = upstream.ok_or(
        "résolveur amont manquant : --upstream ADRESSE, ou ADZERO_UPSTREAM \
         (pour le service : dans /etc/adzero/adzero.env)",
    )?;
    note_version_change(&store)?;
    if catalog {
        let added = add_catalog(&store, Profile::Gateway, now())?;
        if !added.is_empty() {
            println!(
                "{} listes recommandées ajoutées (publicités du monde entier et de chaque région) : {}.",
                added.len(),
                added.join(", ")
            );
        }
    }
    let sources: Vec<ListSource> = store.list_sources()?.into_iter().filter(|s| s.enabled).collect();
    let has_api_token = adzero_api::has_token(&store)?;
    if ads.is_empty() && trackers.is_empty() && sources.is_empty() {
        return Err(
            "aucune liste de filtrage : indiquer --ads FICHIER ou --trackers FICHIER, \
                    ou ajouter une source avec `adzero lists add`"
                .into(),
        );
    }
    if upstream == listen || (upstream.ip().is_loopback() && upstream.port() == listen.port()) {
        return Err("le résolveur amont ne peut pas être ADZERO lui-même".into());
    }
    let dir = lists_dir(db)?;
    store.set_setting(
        adzero_network::doctor::LOCAL_LISTS_SETTING,
        &(ads.len() + trackers.len()).to_string(),
    )?;
    let mut lists: Vec<ListFile> = ads
        .into_iter()
        .map(|path| ListFile {
            path,
            category: ListCategory::Ads,
        })
        .chain(trackers.into_iter().map(|path| ListFile {
            path,
            category: ListCategory::Trackers,
        }))
        .collect();
    for source in &sources {
        lists.push(ListFile {
            path: dir.ensure_exists(&source.name)?,
            category: source.category,
        });
    }
    let filter = FilterHandle::default();
    let (records, received) = sync_channel(10_000);
    let mut maintenance = Maintenance::new(store, lists, filter.clone(), received)?;
    maintenance.retention_days = retention_days;
    for list in maintenance.lists() {
        let category = match list.category {
            ListCategory::Ads => "publicités",
            ListCategory::Trackers => "traqueurs",
        };
        println!(
            "{} ({category}) : {} règles, {} lignes écartées",
            list.path.display(),
            list.rules,
            list.skipped
        );
    }
    let config = Config::new(listen, upstream);
    if discovery {
        maintenance.clients = Some(config.clients.clone());
        let db = db.to_owned();
        std::thread::Builder::new()
            .name("adzero-discovery".to_owned())
            .spawn(move || discovery_loop(&db, upstream))?;
    }
    let server = Server::start(config, filter, records).map_err(|e| {
        let hint = if listen.port() < 1024 {
            " (le port 53 demande les droits d'administration ou la capacité CAP_NET_BIND_SERVICE)"
        } else {
            ""
        };
        format!("écoute sur {listen} impossible : {e}{hint}")
    })?;
    println!(
        "ADZERO filtre le DNS sur {} (UDP et TCP), résolveur amont {upstream}.",
        server.udp_addr()
    );
    println!("Les listes, la liste blanche, les appareils et la pause sont relus toutes les 5 s.");
    if update_hours > 0 && !sources.is_empty() {
        let (db, every) = (db.to_owned(), Duration::from_secs(u64::from(update_hours) * 3600));
        std::thread::Builder::new()
            .name("adzero-update".to_owned())
            .spawn(move || update_loop(&db, &dir, every))?;
        println!("Listes téléchargées mises à jour maintenant, puis toutes les {update_hours} h.");
    }
    let api = match api {
        Some(addr) => {
            let api =
                adzero_api::serve(addr, db).map_err(|e| format!("API locale sur {addr} impossible : {e}"))?;
            println!("API locale sur http://{}/api/v1/.", api.addr());
            if !has_api_token {
                println!("L'API refusera les requêtes tant qu'aucun jeton n'existe : adzero api token");
            }
            Some(api)
        }
        None => None,
    };
    let control = match control {
        Some(addr) => {
            let control = adzero_api::serve_control(addr, db, &control_dir(db))
                .map_err(|e| format!("centre de contrôle sur {addr} impossible : {e}"))?;
            if let Some(info) = control.control() {
                println!("Centre de contrôle : {}/", info.origin);
                println!(
                    "Installation sur un iPhone (une fois) : ouvrir {} dans Safari. \
                     Autorité « {} », empreinte SHA-256 : {}",
                    info.setup, info.authority, info.fingerprint
                );
            }
            println!("Pour appairer un appareil : adzero api pair");
            Some(control)
        }
        None => None,
    };
    // SIGINT (Ctrl-C) et SIGTERM (systemd) : arrêt propre, dernières
    // détections écrites.
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))?;
    maintenance.run(&stop);
    server.stop();
    for server in [api, control].into_iter().flatten() {
        server.stop();
    }
    println!("ADZERO arrêté proprement.");
    Ok(())
}

/// Complète chaque minute les appareils vus : adresse matérielle (table ARP)
/// et nom donné par le routeur (DNS inverse vers le résolveur amont).
fn discovery_loop(db: &Path, upstream: SocketAddr) {
    loop {
        std::thread::sleep(Duration::from_secs(60));
        let arp = std::fs::read_to_string("/proc/net/arp")
            .map(|t| adzero_network::discovery::parse_arp(&t))
            .unwrap_or_default();
        let result = Store::open(db).map_err(|e| e.to_string()).and_then(|store| {
            adzero_network::discovery::enrich(&store, upstream, &arp, Duration::from_secs(2), now())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("adzero : appareils du réseau non complétés : {e}");
        }
    }
}

/// Met à jour les listes téléchargées, puis recommence après `every` (plus
/// tôt après un échec : [`update_delay`]). La passerelle relit d'elle-même
/// les fichiers installés.
fn update_loop(db: &Path, dir: &ListDir, every: Duration) {
    let mut failures: u32 = 0;
    loop {
        let failed = match Store::open(db) {
            Ok(mut store) => match update_all(&mut store, dir, &HttpFetcher::default(), now()) {
                Ok(outcomes) => {
                    for (name, outcome) in &outcomes {
                        println!("{}", describe_update(name, outcome));
                    }
                    outcomes
                        .iter()
                        .any(|(_, o)| matches!(o, UpdateOutcome::Failed(_)))
                }
                Err(e) => {
                    eprintln!("adzero : mise à jour des listes impossible : {e}");
                    true
                }
            },
            Err(e) => {
                eprintln!("adzero : mise à jour des listes impossible : {e}");
                true
            }
        };
        failures = if failed { failures.saturating_add(1) } else { 0 };
        let delay = update_delay(every, failures);
        if failed && delay < every {
            println!(
                "Listes : nouvel essai dans {} min (téléchargement en échec).",
                delay.as_secs() / 60
            );
        }
        std::thread::sleep(delay);
    }
}

/// Premier nouvel essai après un téléchargement des listes en échec.
const UPDATE_RETRY: Duration = Duration::from_secs(5 * 60);

/// Attente avant le passage suivant : `every` après un passage réussi ;
/// après `failures` passages en échec de suite (réseau coupé au démarrage,
/// serveur en panne), 5 min, puis le double à chaque échec, jamais plus que
/// `every`. Ainsi, des listes jamais téléchargées ne restent pas vides un
/// jour entier.
fn update_delay(every: Duration, failures: u32) -> Duration {
    if failures == 0 {
        return every;
    }
    let factor = 1u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
    UPDATE_RETRY.saturating_mul(factor).min(every)
}

fn describe_update(name: &str, outcome: &UpdateOutcome) -> String {
    match outcome {
        UpdateOutcome::Installed {
            rules,
            previous_rules: 0,
            ..
        } => format!("{name} : installée, {rules} règles"),
        UpdateOutcome::Installed {
            rules,
            previous_rules,
            ..
        } => format!("{name} : nouvelle version, {rules} règles (avant : {previous_rules})"),
        UpdateOutcome::Unchanged => format!("{name} : à jour"),
        UpdateOutcome::Rejected(Rejection::RolledBack) => format!(
            "{name} : retour arrière en vigueur, la version annulée n'est pas réinstallée ; \
             la version en service reste (une nouvelle version de la source s'installera)"
        ),
        UpdateOutcome::Rejected(r) => format!("{name} : version refusée, {r} ; la version en service reste"),
        UpdateOutcome::Failed(e) => format!("{name} : échec, {e} ; la version en service reste"),
    }
}

fn format_age(seconds: i64) -> String {
    match seconds.max(0) {
        s if s < 120 => "à l'instant".to_owned(),
        s if s < 7200 => format!("il y a {} min", s / 60),
        s if s < 2 * 86_400 => format!("il y a {} h", s / 3600),
        s => format!("il y a {} j", s / 86_400),
    }
}

fn lists(store: &mut Store, db: &Path, command: ListsCommand, now: i64) -> CliResult {
    let dir = lists_dir(db)?;
    let source = |store: &Store, name: &str| -> Result<ListSource, Box<dyn Error>> {
        store
            .list_source(name)?
            .ok_or_else(|| format!("aucune liste « {name} » (voir `adzero lists list`)").into())
    };
    match command {
        ListsCommand::Add {
            name,
            url,
            category,
            public_key,
        } => {
            check_url(&url)?;
            let key = public_key.as_deref().map(read_public_key).transpose()?;
            store.add_list_source(&name, &url, category, now)?;
            if let Some(key) = &key {
                store.set_list_public_key(&name, Some(&key.to_base64()))?;
            }
            println!(
                "Liste « {name} » ({}) ajoutée{}. Télécharger : adzero lists update {name}",
                category.label(),
                key.map(|k| format!(", signature exigée (clé {})", k.id()))
                    .unwrap_or_default()
            );
        }
        ListsCommand::Key {
            name,
            public_key,
            remove,
        } => {
            let current = source(store, &name)?;
            if remove {
                store.set_list_public_key(&name, None)?;
                store.log_security_event("list-key", &format!("{name} : signature plus exigée"), now)?;
                println!("« {name} » : signature plus exigée.");
            } else if let Some(text) = public_key {
                let key = read_public_key(&text)?;
                store.set_list_public_key(&name, Some(&key.to_base64()))?;
                store.log_security_event("list-key", &format!("{name} : clé {}", key.id()), now)?;
                println!(
                    "« {name} » : signature exigée (clé {}). La version en service sera \
                     retéléchargée et vérifiée à la prochaine mise à jour : adzero lists update {name}",
                    key.id()
                );
            } else {
                match current.public_key.as_deref().map(PublicKey::parse) {
                    Some(Ok(key)) => println!(
                        "« {name} » : signature exigée (clé {})\n{}",
                        key.id(),
                        key.to_base64()
                    ),
                    Some(Err(e)) => {
                        return Err(format!("« {name} » : clé enregistrée illisible ({e})").into());
                    }
                    None => println!("« {name} » : aucune signature exigée."),
                }
            }
        }
        ListsCommand::List => {
            let sources = store.list_sources()?;
            if sources.is_empty() {
                println!("Aucune liste téléchargée. Ajouter : adzero lists add NOM https://...");
            }
            for s in sources {
                let mut state = match (&s.last_error, s.last_updated) {
                    (Some(e), _) => format!("dernière vérification : {e}"),
                    (None, Some(at)) => format!("mise à jour {}", format_age(now - at)),
                    (None, None) => "jamais téléchargée".to_owned(),
                };
                if let Some(key) = s.public_key.as_deref().and_then(|k| PublicKey::parse(k).ok()) {
                    state.push_str(&format!(" ; signée (clé {})", key.id()));
                }
                println!(
                    "{:<16} {:<10} {:<9} {:>8} règles  {state}",
                    s.name,
                    s.category.label(),
                    if s.enabled { "active" } else { "inactive" },
                    s.rules
                );
                println!("{:<16} {}", "", s.url);
            }
        }
        ListsCommand::Remove { name } => {
            store.remove_list_source(&name)?;
            dir.remove(&name)?;
            // Le service en marche ne recharge ses listes que quand un
            // fichier change : celui qui disparaît n'en déclenche pas, ses
            // règles partent au rechargement suivant (Maintenance::refresh).
            println!(
                "Liste « {name} » supprimée. Ses règles quittent le filtre au prochain rechargement \
                 des listes (mise à jour d'une autre liste) ou au redémarrage de la passerelle \
                 (sudo systemctl restart adzero)."
            );
        }
        ListsCommand::Enable { name } => {
            store.set_list_source_enabled(&name, true)?;
            println!("Liste « {name} » active (prise en compte au prochain démarrage de la passerelle).");
        }
        ListsCommand::Disable { name } => {
            store.set_list_source_enabled(&name, false)?;
            println!("Liste « {name} » désactivée (prise en compte au prochain démarrage de la passerelle).");
        }
        ListsCommand::Update { name, force } => {
            let outcomes = match name {
                Some(name) => {
                    let s = source(store, &name)?;
                    vec![(
                        name,
                        update(store, &dir, &HttpFetcher::default(), &s, force, now)?,
                    )]
                }
                None => update_all(store, &dir, &HttpFetcher::default(), now)?,
            };
            if outcomes.is_empty() {
                println!("Aucune liste active.");
            }
            let mut failures = 0;
            for (name, outcome) in &outcomes {
                println!("{}", describe_update(name, outcome));
                // Un retour arrière en vigueur est le choix de l'utilisateur, pas un échec.
                let held = matches!(outcome, UpdateOutcome::Rejected(Rejection::RolledBack));
                if !held && matches!(outcome, UpdateOutcome::Rejected(_) | UpdateOutcome::Failed(_)) {
                    failures += 1;
                }
            }
            if failures > 0 {
                return Err(format!("{failures} liste(s) non mise(s) à jour").into());
            }
        }
        ListsCommand::Rollback { name } => {
            let s = source(store, &name)?;
            match rollback(store, &dir, &s, now)? {
                Some((rules, sha256)) => {
                    println!(
                        "« {name} » : version précédente en service ({rules} règles, {}).",
                        &sha256[..12]
                    );
                }
                None => return Err(format!("« {name} » n'a pas de version précédente").into()),
            }
        }
        ListsCommand::Catalog { add } => {
            if add {
                let added = add_catalog(store, Profile::Gateway, now)?;
                println!(
                    "{} liste(s) ajoutée(s). Télécharger : adzero lists update",
                    added.len()
                );
            }
            let offered = store.setting(OFFERED_SETTING)?.unwrap_or_default();
            for list in catalog().iter().filter(|l| l.gateway) {
                let state = match store.list_source(&list.name)? {
                    Some(s) if s.url == list.url => "ajoutée",
                    Some(_) => "nom déjà pris par une autre source",
                    None if offered.split(',').any(|n| n == list.name) => "retirée",
                    None => "à ajouter",
                };
                println!("{:<20} {:<40} {state}", list.name, list.zone);
                println!("{:<20} {}", "", list.title);
            }
        }
        ListsCommand::History { name } => {
            source(store, &name)?;
            for (at, sha256, rolled_back) in store.list_versions(&name, 20)? {
                println!(
                    "{:<16} {}{}",
                    format_age(now - at),
                    &sha256[..12.min(sha256.len())],
                    if rolled_back { "  (annulée)" } else { "" }
                );
            }
        }
    }
    Ok(())
}

/// Une clé publique donnée en argument : un fichier .pub, ou la ligne en base64.
fn read_public_key(text: &str) -> Result<PublicKey, Box<dyn Error>> {
    let path = Path::new(text);
    let content = if !text.starts_with("RW") && path.is_file() {
        std::fs::read_to_string(path)?
    } else {
        text.to_owned()
    };
    Ok(PublicKey::parse(&content).map_err(|e| format!("clé publique : {e}"))?)
}

fn signature_path(file: &Path) -> PathBuf {
    with_suffix(file, ".minisig")
}

/// `file` suivi de `suffix` : `publication-2026.12` → `publication-2026.12.key`
/// (et non `publication-2026.key`, comme le ferait `with_extension`).
fn with_suffix(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn signature(command: SignatureCommand) -> CliResult {
    match command {
        SignatureCommand::Keygen { name } => {
            let secret_path = with_suffix(&name, ".key");
            let public_path = with_suffix(&name, ".pub");
            for path in [&secret_path, &public_path] {
                if path.exists() {
                    return Err(format!("{} existe déjà : rien n'est écrasé", path.display()).into());
                }
            }
            let secret = SecretKey::generate().map_err(|e| format!("générateur aléatoire : {e}"))?;
            let public = secret.public_key();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            std::io::Write::write_all(&mut options.open(&secret_path)?, secret.to_file().as_bytes())?;
            std::fs::write(&public_path, public.to_file())?;
            println!("{}", public.to_base64());
            eprintln!(
                "Clé {} : secrète dans {} (non chiffrée, à garder hors du dépôt, par exemple \
                 dans un secret de la CI), publique dans {} (la ligne ci-dessus, à diffuser).",
                public.id(),
                secret_path.display(),
                public_path.display()
            );
        }
        SignatureCommand::Sign { file, key } => {
            let secret = SecretKey::parse(&std::fs::read_to_string(&key)?)
                .map_err(|e| format!("{} : {e}", key.display()))?;
            let data = std::fs::read(&file)?;
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let timestamp = u64::try_from(now()).unwrap_or(0);
            let signature = secret.sign(&data, &trusted_comment(timestamp, &name))?;
            let out = signature_path(&file);
            std::fs::write(&out, signature)?;
            println!(
                "{} signé (clé {}) : {}",
                file.display(),
                secret.public_key().id(),
                out.display()
            );
        }
        SignatureCommand::Verify {
            file,
            public_key,
            signature,
        } => {
            let key = read_public_key(&public_key)?;
            let sig_path = signature.unwrap_or_else(|| signature_path(&file));
            let text =
                std::fs::read_to_string(&sig_path).map_err(|e| format!("{} : {e}", sig_path.display()))?;
            let verified = adzero_security::verify(&key, &std::fs::read(&file)?, &text)
                .map_err(|e| format!("{} : {e}", file.display()))?;
            println!("{} : signature valide (clé {})", file.display(), key.id());
            println!("commentaire de confiance : {}", verified.trusted_comment);
        }
    }
    Ok(())
}

/// Note dans le journal de sécurité un changement de version du logiciel
/// (mise à jour automatique ou manuelle), au démarrage du service.
fn note_version_change(store: &Store) -> CliResult {
    const KEY: &str = "gateway.version";
    let current = env!("CARGO_PKG_VERSION");
    match store.setting(KEY)? {
        Some(previous) if previous == current => return Ok(()),
        Some(previous) => {
            store.log_security_event(
                "upgrade",
                &format!("logiciel mis à jour : {previous} → {current}"),
                now(),
            )?;
            println!("Logiciel mis à jour : {previous} → {current}.");
        }
        None => {}
    }
    store.set_setting(KEY, current)?;
    Ok(())
}

/// Taille maximale d'un paquet téléchargé.
const MAX_PACKAGE_BYTES: usize = 64 * 1024 * 1024;

/// Clé publique des publications installée par le paquet.
const DEFAULT_UPGRADE_KEY: &str = "/usr/share/adzero/adzero.pub";

fn upgrade(args: UpgradeArgs) -> CliResult {
    use adzero_update::release::{DEFAULT_RELEASES_URL, Upgrade, check_upgrade, debian_arch};

    let current = env!("CARGO_PKG_VERSION");
    // Comme adzero-upgrade.service : ce qui n'est ni en option ni dans
    // l'environnement est lu dans /etc/adzero/adzero.env (`sudo adzero upgrade`).
    let file = read_env_file(&args.config);
    let (auto, origin) = auto_upgrade(args.auto, &file, &args.config)?;
    // Vides (`ADZERO_UPGRADE_URL=` transmis par systemd) : comme absentes.
    let url = args
        .url
        .filter(|v| !v.trim().is_empty())
        .or_else(|| file_setting(&file, "ADZERO_UPGRADE_URL"))
        .unwrap_or_else(|| DEFAULT_RELEASES_URL.to_owned());
    let key_name = args
        .key
        .filter(|v| !v.trim().is_empty())
        .or_else(|| file_setting(&file, "ADZERO_UPGRADE_KEY"))
        .unwrap_or_else(|| DEFAULT_UPGRADE_KEY.to_owned());
    if !auto && !args.check {
        println!(
            "Mise à jour automatique désactivée ({origin}) ; version {current}, rien n'est installé.\n\
             Installer quand même la dernière version : sudo adzero upgrade --auto 1 \
             (vérifier seulement : adzero upgrade --check)."
        );
        return Ok(());
    }
    if !args.check {
        // Une installation interrompue (paquet décompressé, jamais configuré)
        // est terminée avant tout : sinon le nouveau binaire se dirait « à
        // jour » et le service garderait l'ancien code.
        finish_configuration()?;
    }
    let installed_before = package_state();
    let key_text = if Path::new(&key_name).is_file() {
        std::fs::read_to_string(&key_name)?
    } else if key_name.starts_with("RW") {
        key_name.clone()
    } else {
        // Paquet construit sans clé de publication : rien ne peut être vérifié,
        // donc rien n'est installé.
        println!(
            "Mises à jour automatiques inactives : aucune clé publique ({key_name}) ; version {current}."
        );
        return Ok(());
    };
    let key = PublicKey::parse(&key_text).map_err(|e| format!("clé publique {key_name} : {e}"))?;
    let arch = debian_arch().ok_or("architecture sans paquet Debian")?;
    let fetcher = HttpFetcher::new(Duration::from_secs(300));
    let outcome = check_upgrade(&fetcher, &url, &key, current, arch, MAX_PACKAGE_BYTES).map_err(|e| {
        let state = package_state();
        format!(
            "mise à jour : {e} ; {}",
            describe_failure(installed_before.as_ref(), state.as_ref(), current, None)
        )
    })?;
    let (version, file, package) = match outcome {
        Upgrade::UpToDate { latest } => {
            println!("À jour : version {current} (dernière publiée : {latest}).");
            return Ok(());
        }
        Upgrade::Ready {
            version,
            file,
            package,
        } => (version, file, package),
    };
    if args.check {
        println!("Version {version} disponible (en service : {current}) ; paquet vérifié.");
        return Ok(());
    }
    let dir = std::env::temp_dir().join(format!("adzero-upgrade-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let path = dir.join(&file);
    let result = (|| -> CliResult {
        std::fs::write(&path, &package)?;
        // Le paquet dit bien ce que le manifeste annonce.
        let fields = std::process::Command::new("dpkg-deb")
            .args(["--field"])
            .arg(&path)
            .args(["Package", "Version"])
            .output()?;
        let fields = String::from_utf8_lossy(&fields.stdout);
        let has = |line: &str| fields.lines().any(|l| l.trim() == line);
        if !has("Package: adzero") || !has(&format!("Version: {version}")) {
            return Err(format!("{file} : contenu inattendu ({})", fields.trim()).into());
        }
        // Retiré (apt remove, apt purge) pendant le téléchargement : la
        // volonté de l'administrateur l'emporte, rien n'est réinstallé.
        if removed_meanwhile(installed_before.as_ref(), package_state().as_ref()) {
            return Err("le paquet adzero a été retiré pendant le téléchargement".into());
        }
        let status = dpkg_command().arg("--install").arg(&path).status()?;
        if !status.success() {
            return Err(format!("dpkg --install {file} : {status}").into());
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        // Ce qui est réellement en place, selon dpkg : l'ancienne version,
        // la nouvelle (configurée ou non), ou plus rien (paquet retiré).
        let state = package_state();
        let outcome = describe_failure(installed_before.as_ref(), state.as_ref(), current, Some(&version));
        return Err(format!("mise à jour vers {version} : {e} ; {outcome}").into());
    }
    println!("Mis à jour : {current} → {version}.");
    Ok(())
}

/// Le réglage de mise à jour automatique, et d'où il vient : option, sinon
/// variable d'environnement, sinon fichier de configuration (comme
/// adzero-upgrade.service), sinon oui. Une valeur vide compte comme absente,
/// comme dans `adzero doctor` (`upgrade_check`).
fn auto_upgrade(
    option: Option<bool>,
    file: &std::collections::HashMap<String, String>,
    config: &Path,
) -> Result<(bool, String), String> {
    const NAME: &str = "ADZERO_AUTO_UPGRADE";
    if let Some(auto) = option {
        return Ok((auto, format!("--auto {}", u8::from(auto))));
    }
    let from_env = std::env::var(NAME).ok().filter(|v| !v.trim().is_empty());
    let (value, origin) = match from_env {
        Some(v) => (v.clone(), format!("{NAME}={v} dans l'environnement")),
        None => match file_setting(file, NAME) {
            Some(v) => (v.clone(), format!("{NAME}={v} dans {}", config.display())),
            None => return Ok((true, format!("{NAME} absent"))),
        },
    };
    let auto = parse_switch(&value).map_err(|e| format!("{origin} : {e}"))?;
    Ok((auto, origin))
}

/// Ce qui reste en place après l'échec d'une mise à jour, d'après l'état du
/// paquet avant (`before`) et maintenant (`now`) ; `version` : la version
/// qu'on installait, si le paquet a été téléchargé.
fn describe_failure(
    before: Option<&PackageState>,
    now: Option<&PackageState>,
    current: &str,
    version: Option<&str>,
) -> String {
    match now {
        // Pas d'installation par paquet (binaire copié à la main) : rien n'a changé.
        None if before.is_none() => format!("la version {current} reste"),
        None => "le paquet adzero n'est plus installé : rien n'est réinstallé".to_owned(),
        Some(state) if state.needs_configure() => format!(
            "paquet {} décompressé mais pas configuré ({}) ; nouvel essai au prochain \
             passage (ou : sudo dpkg --configure adzero)",
            state.version, state.status
        ),
        Some(state) if state.status.ends_with(" installed") => {
            if version == Some(state.version.as_str()) {
                // dpkg a échoué après la configuration (un déclencheur, par exemple).
                format!(
                    "la version {} est pourtant installée et configurée ({}) ; détail : \
                     /var/log/dpkg.log et sudo dpkg --audit",
                    state.version, state.status
                )
            } else if state.version == current {
                format!("la version {current} reste")
            } else {
                format!("version installée : {} ({})", state.version, state.status)
            }
        }
        Some(state) if !state.wanted() || removed_meanwhile(before, now) => format!(
            "le paquet adzero n'est plus installé ({}) : rien n'est réinstallé",
            state.status
        ),
        Some(state) => format!("paquet adzero {} ({})", state.version, state.status),
    }
}

/// dpkg sans aucune question : sous adzero-upgrade.service, l'entrée
/// standard est vide, et une question (fichier de configuration modifié par
/// l'administrateur et changé par la nouvelle version) arrêterait dpkg au
/// milieu de l'installation. La configuration de l'administrateur est
/// gardée ; celle de la nouvelle version est posée à côté
/// (`/etc/adzero/adzero.env.dpkg-dist`).
fn dpkg_command() -> std::process::Command {
    let mut command = std::process::Command::new("dpkg");
    command
        .args(["--force-confdef", "--force-confold"])
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(std::process::Stdio::null());
    command
}

/// Le paquet adzero selon dpkg.
#[derive(Debug, Clone, PartialEq)]
struct PackageState {
    version: String,
    /// `install ok installed`, `install ok unpacked`, `deinstall ok config-files`…
    status: String,
}

impl PackageState {
    /// Voulu installé (ni retiré, ni en cours de retrait).
    fn wanted(&self) -> bool {
        self.status.starts_with("install ")
    }

    /// Décompressé, mais sa configuration n'a pas été faite jusqu'au bout.
    fn needs_configure(&self) -> bool {
        self.wanted() && (self.status.ends_with(" unpacked") || self.status.ends_with(" half-configured"))
    }
}

/// L'état du paquet adzero ; `None` hors d'une installation par paquet.
fn package_state() -> Option<PackageState> {
    let out = std::process::Command::new("dpkg-query")
        .args(["--show", "--showformat=${Version}\t${Status}", "adzero"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_package_state(&String::from_utf8_lossy(&out.stdout))
}

fn parse_package_state(text: &str) -> Option<PackageState> {
    let (version, status) = text.trim().split_once('\t')?;
    Some(PackageState {
        version: version.trim().to_owned(),
        status: status.trim().to_owned(),
    })
}

/// Le paquet était voulu installé au début de la mise à jour, et ne l'est
/// plus : il a été retiré entre-temps.
fn removed_meanwhile(before: Option<&PackageState>, now: Option<&PackageState>) -> bool {
    before.is_some_and(PackageState::wanted) && !now.is_some_and(PackageState::wanted)
}

/// Termine la configuration d'un paquet décompressé mais non configuré
/// (installation interrompue).
fn finish_configuration() -> CliResult {
    let Some(state) = package_state().filter(PackageState::needs_configure) else {
        return Ok(());
    };
    println!(
        "Paquet {} décompressé mais pas configuré ({}) : configuration.",
        state.version, state.status
    );
    let status = dpkg_command().args(["--configure", "adzero"]).status()?;
    if !status.success() {
        return Err(format!("dpkg --configure adzero : {status} ; nouvel essai au prochain passage").into());
    }
    println!("Paquet {} configuré.", state.version);
    Ok(())
}

/// Les variables d'un fichier `CLÉ=valeur` (celui du service systemd), lues
/// comme systemd (`EnvironmentFile=`) : lignes `#` et `;` ignorées, une paire
/// de guillemets simples ou doubles autour de la valeur retirée.
fn read_env_file(path: &Path) -> std::collections::HashMap<String, String> {
    parse_env_file(&std::fs::read_to_string(path).unwrap_or_default())
}

fn parse_env_file(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), unquote(v.trim()).to_owned()))
        .collect()
}

/// `'valeur'` ou `"valeur"` → `valeur`.
fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value.strip_prefix(quote).and_then(|v| v.strip_suffix(quote)) {
            return inner;
        }
    }
    value
}

/// Un réglage du fichier de configuration (vide : absent, comme une
/// variable d'environnement vide).
fn file_setting(file: &std::collections::HashMap<String, String>, name: &str) -> Option<String> {
    file.get(name).filter(|v| !v.trim().is_empty()).cloned()
}

/// Un réglage du service : variable d'environnement, sinon fichier de
/// configuration.
fn setting(file: &std::collections::HashMap<String, String>, name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| file_setting(file, name))
}

/// Les réglages oui/non du service illisibles : il refuse de démarrer.
fn switches_check(file: &std::collections::HashMap<String, String>) -> Option<adzero_network::doctor::Check> {
    use adzero_network::doctor::{Check, Level};
    let bad: Vec<String> = ["ADZERO_CATALOG", "ADZERO_DISCOVERY"]
        .iter()
        .filter_map(|name| {
            let value = setting(file, name)?;
            parse_switch(&value).is_err().then(|| format!("{name}={value}"))
        })
        .collect();
    (!bad.is_empty()).then(|| Check {
        id: "config",
        level: Level::Error,
        summary: format!(
            "Réglage illisible : {} ; le service ne démarre pas.",
            bad.join(", ")
        ),
        remedy: Some(
            "Indiquer 1 (oui) ou 0 (non) dans /etc/adzero/adzero.env, puis : sudo systemctl restart adzero"
                .to_owned(),
        ),
    })
}

/// La mise à jour automatique du logiciel : clé publique, réglage, minuteur.
fn upgrade_check(
    env: &std::collections::HashMap<String, String>,
    config: &Path,
) -> adzero_network::doctor::Check {
    use adzero_network::doctor::{Check, Level};
    let problem = |summary: &str, remedy: &str| Check {
        id: "upgrade",
        level: Level::Warning,
        summary: summary.to_owned(),
        remedy: Some(remedy.to_owned()),
    };
    // Lus comme `adzero upgrade` les lit (même fonction, même ordre).
    let auto = auto_upgrade(None, env, config);
    let key = setting(env, "ADZERO_UPGRADE_KEY").unwrap_or_else(|| DEFAULT_UPGRADE_KEY.to_owned());
    let has_key = key.starts_with("RW") || Path::new(&key).is_file();
    let timer = Path::new("/run/systemd/system").is_dir().then(|| {
        std::process::Command::new("systemctl")
            .args(["is-enabled", "--quiet", "adzero-upgrade.timer"])
            .status()
            .is_ok_and(|s| s.success())
    });
    if let Err(e) = &auto {
        problem(
            &format!("Réglage illisible ({e}) : la mise à jour automatique échoue chaque jour."),
            "Indiquer ADZERO_AUTO_UPGRADE=1 (oui) ou 0 (non) dans /etc/adzero/adzero.env.",
        )
    } else if let Ok((false, origin)) = &auto {
        problem(
            &format!("La mise à jour automatique du logiciel est coupée ({origin})."),
            "La rétablir : retirer ADZERO_AUTO_UPGRADE=0 de /etc/adzero/adzero.env ; \
             installer une version à la main : sudo adzero upgrade --auto 1",
        )
    } else if !has_key {
        problem(
            "La mise à jour automatique est inactive : aucune clé publique pour vérifier les nouvelles versions.",
            "Installer un paquet publié par ADZERO (il contient la clé) ; voir documentation/mises-a-jour.md.",
        )
    } else if timer == Some(false) {
        problem(
            "Le minuteur de mise à jour automatique n'est pas activé.",
            "L'activer : sudo systemctl enable --now adzero-upgrade.timer",
        )
    } else {
        Check {
            id: "upgrade",
            level: Level::Ok,
            summary: "La mise à jour automatique du logiciel est active (paquets signés).".to_owned(),
            remedy: None,
        }
    }
}

/// Corrige le contrôle « lists » de la base avec les listes locales du
/// fichier de configuration (ADZERO_ADS, ADZERO_TRACKERS) : la base ne
/// connaît que leur nombre au dernier démarrage, pas leurs fichiers. Un
/// fichier absent empêche le service de démarrer (`Maintenance::new`),
/// quelles que soient les autres listes.
fn local_lists_check(lists: &mut adzero_network::doctor::Check, local: &[String]) {
    use adzero_network::doctor::{Check, Level};
    let missing: Vec<&str> = local
        .iter()
        .map(String::as_str)
        .filter(|p| !Path::new(p).is_file())
        .collect();
    let remedy = "Corriger ADZERO_ADS / ADZERO_TRACKERS dans /etc/adzero/adzero.env, puis : \
                  sudo systemctl restart adzero";
    if lists.summary.starts_with("Aucune liste") {
        // Aucune liste téléchargée : les listes locales sont tout le filtre.
        *lists = if missing.is_empty() {
            Check {
                id: "lists",
                level: Level::Ok,
                summary: format!("Listes locales : {}.", local.join(", ")),
                remedy: None,
            }
        } else {
            Check {
                id: "lists",
                level: Level::Error,
                summary: format!("Listes locales introuvables : {}.", missing.join(", ")),
                remedy: Some(remedy.to_owned()),
            }
        };
    } else if !missing.is_empty() {
        // Listes téléchargées aussi (à jour ou jamais téléchargées, comme
        // le catalogue avant le premier accès à Internet).
        *lists = Check {
            id: "lists",
            level: Level::Error,
            summary: format!(
                "Listes locales introuvables : {} ; le service refuse de démarrer tant qu'elles manquent. {}",
                missing.join(", "),
                lists.summary
            ),
            remedy: Some(remedy.to_owned()),
        };
    }
}

fn doctor(store: &Store, args: DoctorArgs, now: i64) -> CliResult {
    use adzero_network::doctor::{Level, dns_checks, store_checks};

    let env = read_env_file(&args.config);
    let upstream = args
        .upstream
        .or_else(|| env.get("ADZERO_UPSTREAM").and_then(|v| parse_dns_server(v).ok()));
    let listen = args
        .listen
        .or_else(|| env.get("ADZERO_LISTEN").and_then(|v| v.parse().ok()))
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 53)));
    let mut checks = store_checks(store, now)?;
    // Listes locales du service (ADZERO_ADS, ADZERO_TRACKERS) : elles comptent aussi.
    let local: Vec<String> = ["ADZERO_ADS", "ADZERO_TRACKERS"]
        .iter()
        .filter_map(|k| setting(&env, k))
        .flat_map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(lists) = checks.iter_mut().find(|c| c.id == "lists")
        && !local.is_empty()
    {
        local_lists_check(lists, &local);
    }
    checks.extend(dns_checks(upstream, listen, Duration::from_secs(2)));
    checks.extend(switches_check(&env));
    checks.push(upgrade_check(&env, &args.config));
    checks.sort_by_key(|c| std::cmp::Reverse(c.level));
    let errors = checks.iter().filter(|c| c.level == Level::Error).count();
    let warnings = checks.iter().filter(|c| c.level == Level::Warning).count();
    if args.json {
        let json = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "at": now,
            "errors": errors,
            "warnings": warnings,
            "checks": checks.iter().map(|c| serde_json::json!({
                "id": c.id,
                "level": c.level.as_str(),
                "summary": c.summary,
                "remedy": c.remedy,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        println!("ADZERO {} — diagnostic\n", env!("CARGO_PKG_VERSION"));
        for c in &checks {
            let mark = match c.level {
                Level::Ok => "✓",
                Level::Warning => "!",
                Level::Error => "✗",
            };
            println!("  {mark} {}", c.summary);
            if let Some(remedy) = &c.remedy {
                println!("      → {remedy}");
            }
        }
        println!();
        match (errors, warnings) {
            (0, 0) => println!("Tout va bien."),
            (0, w) => println!("Fonctionne ; {w} point(s) à surveiller."),
            (e, w) => println!("{e} problème(s) à corriger, {w} point(s) à surveiller."),
        }
    }
    if errors > 0 {
        return Err(format!("{errors} problème(s) à corriger").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn reglages_oui_non() {
        for yes in ["1", "oui", "OUI", "Oui", "true", "yes", "on", "y", "t", " 1 "] {
            assert_eq!(parse_switch(yes), Ok(true), "{yes}");
        }
        for no in ["0", "non", "NON", "false", "no", "off", "n", "f"] {
            assert_eq!(parse_switch(no), Ok(false), "{no}");
        }
        assert!(parse_switch("peut-être").is_err());
        assert!(parse_switch("").is_err());

        // Les options qui affichent <OUI/NON> acceptent oui et non.
        let cli = Cli::try_parse_from(["adzero", "serve", "--discovery", "non", "--catalog", "oui"]).unwrap();
        let Command::Serve(serve) = cli.command else {
            panic!("serve attendu");
        };
        assert!(!serve.discovery && serve.catalog);
        let cli = Cli::try_parse_from(["adzero", "upgrade", "--auto", "non"]).unwrap();
        let Command::Upgrade(upgrade) = cli.command else {
            panic!("upgrade attendu");
        };
        assert_eq!(upgrade.auto, Some(false));
    }

    #[test]
    fn reglage_vide_vaut_absent() {
        // `ADZERO_DISCOVERY=` dans adzero.env : systemd transmet une valeur
        // vide ; le service démarre avec la valeur par défaut.
        assert_eq!(parse_optional_switch(""), Ok(None));
        assert_eq!(parse_optional_switch("  "), Ok(None));
        assert_eq!(parse_optional_switch("non"), Ok(Some(false)));
        assert!(parse_optional_switch("peut-être").is_err());
        assert_eq!(parse_switch_on_by_default(""), Ok(true));
        assert_eq!(parse_switch_on_by_default("0"), Ok(false));
        let cli = Cli::try_parse_from(["adzero", "serve", "--discovery", "", "--catalog", " "]).unwrap();
        let Command::Serve(serve) = cli.command else {
            panic!("serve attendu");
        };
        assert!(serve.discovery && serve.catalog);

        // Mise à jour : vide dans le fichier, comme absent : oui.
        let config = Path::new("/etc/adzero/adzero.env");
        let file = parse_env_file("ADZERO_AUTO_UPGRADE=\n");
        assert!(file_setting(&file, "ADZERO_AUTO_UPGRADE").is_none());
        let file = parse_env_file("ADZERO_AUTO_UPGRADE=0\n");
        let (auto, origin) = auto_upgrade(Some(true), &file, config).unwrap();
        assert!(auto && origin.contains("--auto"), "{origin}");
    }

    #[test]
    fn echec_de_mise_a_jour_decrit_l_etat_reel() {
        let state = |text: &str| parse_package_state(text).unwrap();
        let old = state("0.13.0\tinstall ok installed");
        // Rien n'a changé.
        let text = describe_failure(Some(&old), Some(&old), "0.13.0", Some("0.14.0"));
        assert_eq!(text, "la version 0.13.0 reste");
        assert_eq!(
            describe_failure(None, None, "0.13.0", None),
            "la version 0.13.0 reste"
        );
        // Retiré ou purgé pendant le téléchargement : pas « la version reste ».
        for now in [Some(state("0.13.0\tdeinstall ok config-files")), None] {
            let text = describe_failure(Some(&old), now.as_ref(), "0.13.0", Some("0.14.0"));
            assert!(text.contains("n'est plus installé"), "{text}");
            assert!(!text.contains("reste"), "{text}");
        }
        // Décompressé, pas configuré.
        let unpacked = state("0.14.0\tinstall ok unpacked");
        let text = describe_failure(Some(&old), Some(&unpacked), "0.13.0", Some("0.14.0"));
        assert!(
            text.contains("pas configuré") && text.contains("dpkg --configure"),
            "{text}"
        );
        // dpkg échoue après la configuration : la nouvelle version est là.
        let new = state("0.14.0\tinstall ok installed");
        let text = describe_failure(Some(&old), Some(&new), "0.13.0", Some("0.14.0"));
        assert!(
            text.contains("0.14.0 est pourtant installée et configurée"),
            "{text}"
        );
        assert!(
            !text.contains("pas configuré") && !text.contains("reste"),
            "{text}"
        );
        // Mis en attente (hold) : toujours installé.
        let held = state("0.13.0\thold ok installed");
        let text = describe_failure(Some(&held), Some(&held), "0.13.0", Some("0.14.0"));
        assert_eq!(text, "la version 0.13.0 reste");
    }

    #[test]
    fn listes_locales_absentes_signalees() {
        use adzero_network::doctor::{Check, Level};
        let dir = std::env::temp_dir().join(format!("adzero-cli-local-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let present = dir.join("pubs.txt");
        std::fs::write(&present, "ads.example.com\n").unwrap();
        let present = present.to_string_lossy().into_owned();
        let missing = dir.join("absente.txt").to_string_lossy().into_owned();
        // Listes locales et catalogue jamais téléchargé.
        let never = || Check {
            id: "lists",
            level: Level::Warning,
            summary: "1 liste locale (fichiers) en service ; 3 listes actives pas encore téléchargées : \
                      seules les listes locales filtrent."
                .to_owned(),
            remedy: Some("Télécharger maintenant : adzero lists update".to_owned()),
        };
        let mut check = never();
        local_lists_check(&mut check, std::slice::from_ref(&present));
        assert_eq!(check.level, Level::Warning, "{}", check.summary);
        let mut check = never();
        local_lists_check(&mut check, &[present.clone(), missing.clone()]);
        assert_eq!(check.level, Level::Error);
        assert!(check.summary.contains(&missing) && !check.summary.contains(&present));
        // Aucune liste en base : les listes locales sont tout le filtre.
        let none = || Check {
            id: "lists",
            level: Level::Error,
            summary: "Aucune liste de filtrage active : rien n'est bloqué.".to_owned(),
            remedy: None,
        };
        let mut check = none();
        local_lists_check(&mut check, std::slice::from_ref(&present));
        assert_eq!(check.level, Level::Ok);
        let mut check = none();
        local_lists_check(&mut check, std::slice::from_ref(&missing));
        assert_eq!(check.level, Level::Error);
        assert!(check.summary.contains(&missing));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fichier_de_configuration_lu_comme_systemd() {
        let env = parse_env_file(
            "# commentaire\n; autre commentaire\nADZERO_UPSTREAM='192.168.1.1'\n\
             ADZERO_LISTEN=\"127.0.0.1:5300\"\nADZERO_ADS=/etc/adzero/a.txt\n;ADZERO_API=127.0.0.1:8053\n\
             ADZERO_CONTROL='\n",
        );
        assert_eq!(env["ADZERO_UPSTREAM"], "192.168.1.1");
        assert_eq!(env["ADZERO_LISTEN"], "127.0.0.1:5300");
        assert_eq!(env["ADZERO_ADS"], "/etc/adzero/a.txt");
        assert!(!env.contains_key(";ADZERO_API") && !env.contains_key("ADZERO_API"));
        // Un guillemet seul n'est pas une paire : gardé tel quel.
        assert_eq!(env["ADZERO_CONTROL"], "'");
        assert!(parse_dns_server(&env["ADZERO_UPSTREAM"]).is_ok());
    }

    #[test]
    fn nouvel_essai_des_listes_apres_un_echec() {
        let day = Duration::from_secs(24 * 3600);
        assert_eq!(update_delay(day, 0), day);
        assert_eq!(update_delay(day, 1), Duration::from_secs(5 * 60));
        assert_eq!(update_delay(day, 2), Duration::from_secs(10 * 60));
        assert_eq!(update_delay(day, 3), Duration::from_secs(20 * 60));
        // Jamais plus que l'intervalle choisi, même après des jours d'échecs.
        assert_eq!(update_delay(day, 10), day);
        assert_eq!(update_delay(day, u32::MAX), day);
        let hour = Duration::from_secs(3600);
        assert_eq!(update_delay(hour, 5), hour);
    }

    #[test]
    fn noms_des_cles() {
        let name = Path::new("cles/publication-2026.12");
        assert_eq!(
            with_suffix(name, ".key"),
            Path::new("cles/publication-2026.12.key")
        );
        assert_eq!(
            with_suffix(name, ".pub"),
            Path::new("cles/publication-2026.12.pub")
        );
        assert_eq!(signature_path(Path::new("a.deb")), Path::new("a.deb.minisig"));
    }

    #[test]
    fn dpkg_sans_question() {
        let command = dpkg_command();
        let args: Vec<_> = command.get_args().collect();
        assert!(
            args.contains(&std::ffi::OsStr::new("--force-confdef")),
            "{args:?}"
        );
        assert!(
            args.contains(&std::ffi::OsStr::new("--force-confold")),
            "{args:?}"
        );
        assert!(
            command
                .get_envs()
                .any(|(k, v)| k == "DEBIAN_FRONTEND" && v == Some(std::ffi::OsStr::new("noninteractive")))
        );
    }

    #[test]
    fn etat_du_paquet() {
        let installed = parse_package_state("0.13.0\tinstall ok installed\n").unwrap();
        assert_eq!(installed.version, "0.13.0");
        assert!(installed.wanted() && !installed.needs_configure());
        let unpacked = parse_package_state("0.14.0\tinstall ok unpacked").unwrap();
        assert!(unpacked.needs_configure());
        assert!(
            parse_package_state("0.14.0\tinstall ok half-configured")
                .unwrap()
                .needs_configure()
        );
        let removed = parse_package_state("0.13.0\tdeinstall ok config-files").unwrap();
        assert!(!removed.wanted() && !removed.needs_configure());
        assert!(parse_package_state("").is_none());

        // Retiré ou purgé pendant le téléchargement : rien n'est réinstallé.
        assert!(removed_meanwhile(Some(&installed), Some(&removed)));
        assert!(removed_meanwhile(Some(&installed), None));
        assert!(!removed_meanwhile(Some(&installed), Some(&installed)));
        // Installé depuis les sources (pas de paquet) : rien ne change.
        assert!(!removed_meanwhile(None, None));
    }
}
