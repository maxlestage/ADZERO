//! `adzero` : administration locale d'ADZERO.
//!
//! Sur la passerelle Linux, c'est l'interface d'administration en attendant
//! le Control Center ; pendant le développement, c'est le moyen d'exercer le
//! moteur de bout en bout.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use adzero_compatibility::Matrix;
use adzero_core::time::{format_duration, now};
use adzero_core::{Device, DeviceId, DeviceKind};
use adzero_rules::{AllowOrigin, Domain, RuleSet, Verdict, parse_list};
use adzero_storage::Store;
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
    /// Signale qu'une détection de l'historique était une erreur : le domaine
    /// bloqué passe sur la liste blanche.
    FalsePositive {
        /// Numéro de la détection (colonne « n° » de `adzero history`).
        id: i64,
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
    },
    /// Liste les appareils.
    List,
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
    let path = db_path(cli.db);
    let matrix = Matrix::builtin();
    let store = open(&path, &matrix)?;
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
        Command::FalsePositive { id } => match store.report_false_positive(id, now)? {
            Some(domain) => println!("{domain} est sur la liste blanche : il ne sera plus bloqué."),
            None => println!("La détection {id} n'avait rien bloqué : rien à restaurer."),
        },
    }
    Ok(())
}

fn db_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("ADZERO_DB") {
        return PathBuf::from(path);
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
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut store = Store::open(path)?;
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
        DeviceCommand::Add { name, kind } => {
            let device = store.add_device(&name, kind, now)?;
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
                    "{}  {:<20} {:<18} {:<8} {}",
                    short(d.id),
                    d.name,
                    d.kind.label(),
                    d.mode,
                    if d.excluded { "exclu" } else { "protégé" }
                );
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
                Verdict::Block { rule } => println!("{host} : bloqué (règle {rule})"),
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
