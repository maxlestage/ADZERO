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
    HttpFetcher, ListDir, OFFERED_SETTING, Profile, UpdateOutcome, add_catalog, catalog, check_url, rollback,
    update, update_all,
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
    /// Mise à jour automatique ; ADZERO_AUTO_UPGRADE=0 la coupe (`--check` reste possible).
    #[arg(
        long,
        env = "ADZERO_AUTO_UPGRADE",
        default_value_t = true,
        action = clap::ArgAction::Set,
        value_parser = clap::builder::BoolishValueParser::new(),
        value_name = "OUI/NON"
    )]
    auto: bool,
    /// Adresse des publications (terminée par /).
    #[arg(long, env = "ADZERO_UPGRADE_URL", default_value = adzero_update::release::DEFAULT_RELEASES_URL)]
    url: String,
    /// Clé publique des publications : fichier .pub ou ligne en base64.
    #[arg(
        long,
        env = "ADZERO_UPGRADE_KEY",
        default_value = "/usr/share/adzero/adzero.pub",
        value_name = "CLÉ"
    )]
    key: String,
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
        value_parser = clap::builder::BoolishValueParser::new(),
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
        value_parser = clap::builder::BoolishValueParser::new(),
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

/// Met à jour les listes téléchargées, puis recommence après `every`. La
/// passerelle relit d'elle-même les fichiers installés.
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

fn update_loop(db: &Path, dir: &ListDir, every: Duration) {
    loop {
        match Store::open(db) {
            Ok(mut store) => match update_all(&mut store, dir, &HttpFetcher::default(), now()) {
                Ok(outcomes) => {
                    for (name, outcome) in outcomes {
                        println!("{}", describe_update(&name, &outcome));
                    }
                }
                Err(e) => eprintln!("adzero : mise à jour des listes impossible : {e}"),
            },
            Err(e) => eprintln!("adzero : mise à jour des listes impossible : {e}"),
        }
        std::thread::sleep(every);
    }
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
            println!("Liste « {name} » supprimée.");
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
                if matches!(outcome, UpdateOutcome::Rejected(_) | UpdateOutcome::Failed(_)) {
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
    let mut name = file.as_os_str().to_owned();
    name.push(".minisig");
    PathBuf::from(name)
}

fn signature(command: SignatureCommand) -> CliResult {
    match command {
        SignatureCommand::Keygen { name } => {
            let secret_path = name.with_extension("key");
            let public_path = name.with_extension("pub");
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

fn upgrade(args: UpgradeArgs) -> CliResult {
    use adzero_update::release::{Upgrade, check_upgrade, debian_arch};

    let current = env!("CARGO_PKG_VERSION");
    if !args.auto && !args.check {
        println!("Mise à jour automatique désactivée (ADZERO_AUTO_UPGRADE=0) ; version {current}.");
        return Ok(());
    }
    let key_text = if Path::new(&args.key).is_file() {
        std::fs::read_to_string(&args.key)?
    } else if args.key.starts_with("RW") {
        args.key.clone()
    } else {
        // Paquet construit sans clé de publication : rien ne peut être vérifié,
        // donc rien n'est installé.
        println!(
            "Mises à jour automatiques inactives : aucune clé publique ({}) ; version {current}.",
            args.key
        );
        return Ok(());
    };
    let key = PublicKey::parse(&key_text).map_err(|e| format!("clé publique {} : {e}", args.key))?;
    let arch = debian_arch().ok_or("architecture sans paquet Debian")?;
    let fetcher = HttpFetcher::new(Duration::from_secs(300));
    let outcome = check_upgrade(&fetcher, &args.url, &key, current, arch, MAX_PACKAGE_BYTES)
        .map_err(|e| format!("mise à jour : {e} ; la version {current} reste"))?;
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
        let status = std::process::Command::new("dpkg")
            .arg("--install")
            .arg(&path)
            .status()?;
        if !status.success() {
            return Err(format!("dpkg --install {file} : {status}").into());
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result.map_err(|e| format!("mise à jour vers {version} : {e} ; la version {current} reste"))?;
    println!("Mis à jour : {current} → {version}.");
    Ok(())
}

/// Les variables d'un fichier `CLÉ=valeur` (celui du service systemd).
fn read_env_file(path: &Path) -> std::collections::HashMap<String, String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().trim_matches('"').to_owned()))
        .collect()
}

/// La mise à jour automatique du logiciel : clé publique, réglage, minuteur.
fn upgrade_check(env: &std::collections::HashMap<String, String>) -> adzero_network::doctor::Check {
    use adzero_network::doctor::{Check, Level};
    let problem = |summary: &str, remedy: &str| Check {
        id: "upgrade",
        level: Level::Warning,
        summary: summary.to_owned(),
        remedy: Some(remedy.to_owned()),
    };
    let off = std::env::var("ADZERO_AUTO_UPGRADE")
        .ok()
        .or_else(|| env.get("ADZERO_AUTO_UPGRADE").cloned())
        .is_some_and(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "non" | "off"
            )
        });
    let key = std::env::var("ADZERO_UPGRADE_KEY")
        .ok()
        .or_else(|| env.get("ADZERO_UPGRADE_KEY").cloned())
        .unwrap_or_else(|| "/usr/share/adzero/adzero.pub".to_owned());
    let has_key = key.starts_with("RW") || Path::new(&key).is_file();
    let timer = Path::new("/run/systemd/system").is_dir().then(|| {
        std::process::Command::new("systemctl")
            .args(["is-enabled", "--quiet", "adzero-upgrade.timer"])
            .status()
            .is_ok_and(|s| s.success())
    });
    if off {
        problem(
            "La mise à jour automatique du logiciel est coupée (ADZERO_AUTO_UPGRADE=0).",
            "La rétablir : retirer ADZERO_AUTO_UPGRADE=0 de /etc/adzero/adzero.env.",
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
        .filter_map(|k| std::env::var(k).ok().or_else(|| env.get(*k).cloned()))
        .flat_map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(lists) = checks
        .iter_mut()
        .find(|c| c.id == "lists" && c.summary.starts_with("Aucune liste"))
        && !local.is_empty()
    {
        let missing: Vec<&String> = local.iter().filter(|p| !Path::new(p).is_file()).collect();
        *lists = if missing.is_empty() {
            adzero_network::doctor::Check {
                id: "lists",
                level: Level::Ok,
                summary: format!("Listes locales : {}.", local.join(", ")),
                remedy: None,
            }
        } else {
            adzero_network::doctor::Check {
                id: "lists",
                level: Level::Error,
                summary: format!(
                    "Listes locales introuvables : {}.",
                    missing.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
                ),
                remedy: Some("Corriger ADZERO_ADS / ADZERO_TRACKERS dans /etc/adzero/adzero.env".to_owned()),
            }
        };
    }
    checks.extend(dns_checks(upstream, listen, Duration::from_secs(2)));
    checks.push(upgrade_check(&env));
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
