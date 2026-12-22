//! Diagnostic de la passerelle : chaque vérification dit ce qui va, ce qui
//! ne va pas, et quoi faire, en français, pour l'utilisateur ou l'assistance.
//!
//! [`store_checks`] ne lit que la base (le centre de contrôle l'affiche) ;
//! [`dns_checks`] interroge le résolveur amont et la passerelle elle-même
//! (`adzero doctor`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use adzero_core::time::{DAY, UnixSeconds};
use adzero_dns::{build_query, is_response_to, qtype};
use adzero_storage::{Store, StoreError};

/// Gravité d'une vérification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Tout va bien.
    Ok,
    /// Fonctionne, mais à surveiller ou à améliorer.
    Warning,
    /// Ne fonctionne pas : la protection est absente ou réduite.
    Error,
}

impl Level {
    /// Le nom stable (`ok`, `warning`, `error`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warning => "warning",
            Level::Error => "error",
        }
    }
}

/// Une vérification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Identifiant stable (`clock`, `lists`...).
    pub id: &'static str,
    /// Gravité.
    pub level: Level,
    /// Le constat, en une phrase.
    pub summary: String,
    /// Quoi faire, s'il y a quelque chose à faire.
    pub remedy: Option<String>,
}

impl Check {
    fn ok(id: &'static str, summary: impl Into<String>) -> Check {
        Check {
            id,
            level: Level::Ok,
            summary: summary.into(),
            remedy: None,
        }
    }

    fn problem(
        id: &'static str,
        level: Level,
        summary: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Check {
        Check {
            id,
            level,
            summary: summary.into(),
            remedy: Some(remedy.into()),
        }
    }
}

/// Réglage : nombre de listes locales (fichiers) du service, noté au démarrage.
pub const LOCAL_LISTS_SETTING: &str = "gateway.local_lists";

/// Réglage : découverte des appareils du réseau active (`1`) ou non (`0`),
/// notée au démarrage de la maintenance. Sans elle, la base ne sait pas
/// quels appareils interrogent la passerelle.
pub const DISCOVERY_SETTING: &str = "gateway.discovery";

/// 1er janvier 2026 : une horloge antérieure est fausse.
const SANE_CLOCK: UnixSeconds = 1_767_225_600;
/// Une liste plus vieille que cela n'est plus mise à jour.
const STALE_LIST: UnixSeconds = 3 * DAY;

/// « 1 liste », « 3 listes ».
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n > 1 { many } else { one })
}

/// Les vérifications qui ne lisent que la base.
pub fn store_checks(store: &Store, now: UnixSeconds) -> Result<Vec<Check>, StoreError> {
    let mut checks = Vec::new();

    checks.push(if now < SANE_CLOCK {
        Check::problem(
            "clock",
            Level::Error,
            "L'horloge du système est fausse : les téléchargements HTTPS et les signatures échoueront.",
            "Activer la mise à l'heure automatique : sudo timedatectl set-ntp true",
        )
    } else {
        Check::ok("clock", "L'horloge du système est à l'heure.")
    });

    checks.push(match store.paused_until(now)? {
        Some(until) => Check::problem(
            "protection",
            Level::Warning,
            format!(
                "La protection est en pause (encore {} min).",
                (until - now + 59) / 60
            ),
            "Reprendre : adzero resume, ou le bouton « Reprendre » du centre de contrôle.",
        ),
        None => Check::ok("protection", "La protection est active."),
    });

    let sources: Vec<_> = store.list_sources()?.into_iter().filter(|s| s.enabled).collect();
    let rules: u64 = sources.iter().map(|s| s.rules).sum();
    let names = |f: &dyn Fn(&adzero_storage::ListSource) -> bool| -> Vec<String> {
        sources.iter().filter(|s| f(s)).map(|s| s.name.clone()).collect()
    };
    let never = names(&|s| s.last_updated.is_none());
    let rolled_back = |s: &adzero_storage::ListSource| {
        s.last_error
            .as_deref()
            .is_some_and(|e| e.starts_with(adzero_storage::LIST_ROLLBACK_NOTE))
    };
    // Un retour arrière en vigueur est un choix de l'utilisateur : signalé, pas compté en échec.
    let held = names(&|s| rolled_back(s));
    let failing = names(&|s| s.last_error.is_some() && s.last_updated.is_some() && !rolled_back(s));
    // Une liste en retour arrière garde exprès une version ancienne : sa
    // fraîcheur se juge à sa dernière vérification, pas à sa dernière installation.
    let stale = names(&|s| {
        let last = if rolled_back(s) {
            s.last_checked
        } else {
            s.last_updated
        };
        last.is_some_and(|at| now - at > STALE_LIST)
    });
    let held_note = if held.is_empty() {
        String::new()
    } else {
        format!(" ; retour arrière en vigueur (voulu) : {}", held.join(", "))
    };
    let local: usize = store
        .setting(LOCAL_LISTS_SETTING)?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    checks.push(if sources.is_empty() && local > 0 {
        Check::ok(
            "lists",
            format!(
                "{} (fichiers) ; aucune liste téléchargée.",
                count(local, "liste locale", "listes locales")
            ),
        )
    } else if sources.is_empty() {
        Check::problem(
            "lists",
            Level::Error,
            "Aucune liste de filtrage active : rien n'est bloqué.",
            "Ajouter les listes recommandées : adzero lists catalog --add, puis adzero lists update",
        )
    } else if never.len() == sources.len() && local > 0 {
        Check::problem(
            "lists",
            Level::Warning,
            format!(
                "{} (fichiers) en service ; {} pas encore téléchargée{} : seules les listes locales filtrent.",
                count(local, "liste locale", "listes locales"),
                count(sources.len(), "liste active", "listes actives"),
                if sources.len() > 1 { "s" } else { "" }
            ),
            "Télécharger maintenant : adzero lists update (la passerelle a besoin d'Internet)",
        )
    } else if never.len() == sources.len() {
        Check::problem(
            "lists",
            Level::Error,
            format!(
                "{}, mais aucune n'a encore été téléchargée : rien n'est bloqué.",
                count(sources.len(), "liste active", "listes actives")
            ),
            "Télécharger maintenant : adzero lists update (la passerelle a besoin d'Internet)",
        )
    } else if !never.is_empty() || !failing.is_empty() || !stale.is_empty() {
        let mut parts = Vec::new();
        if !never.is_empty() {
            parts.push(format!("jamais téléchargées : {}", never.join(", ")));
        }
        if !failing.is_empty() {
            parts.push(format!("dernière mise à jour en échec : {}", failing.join(", ")));
        }
        if !stale.is_empty() {
            parts.push(format!(
                "pas mises à jour depuis plus de 3 jours : {}",
                stale.join(", ")
            ));
        }
        Check::problem(
            "lists",
            Level::Warning,
            format!(
                "{} ({rules} règles) ; {}{held_note}.",
                count(sources.len(), "liste active", "listes actives"),
                parts.join(" ; ")
            ),
            "Voir le détail : adzero lists list ; réessayer : adzero lists update",
        )
    } else {
        Check::ok(
            "lists",
            format!(
                "{} et à jour ({rules} règles){held_note}.",
                count(sources.len(), "liste active", "listes actives")
            ),
        )
    });

    let discovery = store.setting(DISCOVERY_SETTING)?;
    let seen = store
        .network_clients()?
        .iter()
        .filter(|c| now - c.last_seen <= DAY)
        .count();
    checks.push(if discovery.as_deref() == Some("0") && seen == 0 {
        // Sans découverte, la base ne voit aucun appareil : ce n'est pas un
        // signe que le routeur est mal réglé.
        Check::ok(
            "network",
            "Découverte des appareils désactivée (ADZERO_DISCOVERY=0) : l'usage de la passerelle \
             par le réseau n'est pas vérifié.",
        )
    } else if seen == 0 {
        Check::problem(
            "network",
            Level::Warning,
            "Aucun appareil du réseau n'a interrogé la passerelle depuis 24 heures.",
            "Dans le routeur, donner l'adresse de la passerelle comme serveur DNS (réglages DHCP), \
             puis redémarrer le Wi-Fi des appareils. Voir le guide, « Régler le routeur ».",
        )
    } else {
        Check::ok(
            "network",
            format!(
                "{} la passerelle (24 dernières heures).",
                count(
                    seen,
                    "appareil du réseau utilise",
                    "appareils du réseau utilisent"
                )
            ),
        )
    });

    Ok(checks)
}

/// Interroge `server` (une requête A pour `example.com`) ; renvoie le délai
/// de réponse. Une réponse en échec (SERVFAIL, REFUSED...) est une erreur :
/// le serveur répond, mais ne résout rien.
pub fn probe_dns(server: SocketAddr, timeout: Duration) -> Result<Duration, String> {
    let (elapsed, rcode) = probe(server, timeout)?;
    if resolves(rcode) {
        Ok(elapsed)
    } else {
        Err(format!("réponse en échec ({})", rcode_name(rcode)))
    }
}

/// Codes de retour DNS (RFC 1035, 4.1.1).
const NOERROR: u8 = 0;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const REFUSED: u8 = 5;

/// Une réponse qui résout : le nom existe (NOERROR) ou n'existe pas (NXDOMAIN).
fn resolves(rcode: u8) -> bool {
    matches!(rcode, NOERROR | NXDOMAIN)
}

/// « code 2, SERVFAIL ».
fn rcode_name(rcode: u8) -> String {
    let name = match rcode {
        NOERROR => "NOERROR",
        1 => "FORMERR",
        SERVFAIL => "SERVFAIL",
        NXDOMAIN => "NXDOMAIN",
        4 => "NOTIMP",
        REFUSED => "REFUSED",
        _ => return format!("code {rcode}"),
    };
    format!("code {rcode}, {name}")
}

/// Interroge `server` ; renvoie le délai de réponse et le code de retour.
fn probe(server: SocketAddr, timeout: Duration) -> Result<(Duration, u8), String> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    socket.connect(server).map_err(|e| e.to_string())?;
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| e.to_string())?;
    let query = build_query(u16::from_be_bytes(id), "example.com", qtype::A);
    let start = Instant::now();
    socket.send(&query).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1232];
    for _ in 0..4 {
        let len = socket.recv(&mut buf).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "pas de réponse".to_owned(),
            std::io::ErrorKind::ConnectionRefused => "connexion refusée (rien n'écoute)".to_owned(),
            _ => e.to_string(),
        })?;
        if is_response_to(&buf[..len], &query) {
            return Ok((start.elapsed(), buf[3] & 0x0F));
        }
    }
    Err("réponses qui ne correspondent pas à la question".to_owned())
}

/// L'adresse à interroger pour joindre un serveur qui écoute sur `listen`
/// (`0.0.0.0` : la machine elle-même).
pub fn local_target(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// Les vérifications DNS : le résolveur amont répond-il, et la passerelle ?
pub fn dns_checks(upstream: Option<SocketAddr>, listen: SocketAddr, timeout: Duration) -> Vec<Check> {
    let ms = |d: Duration| d.as_millis();
    let upstream_check = match upstream {
        None => Check::problem(
            "upstream",
            Level::Error,
            "Aucun résolveur amont : la passerelle ne peut rien résoudre.",
            "Indiquer l'adresse du routeur : ADZERO_UPSTREAM=192.168.1.1 dans /etc/adzero/adzero.env, \
             puis sudo systemctl restart adzero",
        ),
        Some(server) => match probe(server, timeout) {
            Ok((d, rcode)) if resolves(rcode) => Check::ok(
                "upstream",
                format!("Le résolveur amont {server} répond ({} ms).", ms(d)),
            ),
            Ok((_, rcode)) => Check::problem(
                "upstream",
                Level::Error,
                format!(
                    "Le résolveur amont {server} répond, mais refuse ou échoue ({}) : aucun nom ne se résout.",
                    rcode_name(rcode)
                ),
                "Vérifier que ce résolveur accepte les requêtes de la passerelle et qu'il a accès à \
                 Internet ; sinon, changer ADZERO_UPSTREAM dans /etc/adzero/adzero.env (l'adresse du \
                 routeur, ou un résolveur public comme 9.9.9.9).",
            ),
            Err(e) => Check::problem(
                "upstream",
                Level::Error,
                format!("Le résolveur amont {server} ne répond pas : {e}."),
                "Vérifier ADZERO_UPSTREAM dans /etc/adzero/adzero.env (l'adresse du routeur, ou un \
                 résolveur public comme 9.9.9.9).",
            ),
        },
    };
    let target = local_target(listen);
    // La passerelle attend l'amont jusqu'à son propre délai avant de répondre
    // SERVFAIL : la sonder plus longtemps, pour ne pas la dire muette quand
    // c'est l'amont qui l'est.
    let listen_timeout = timeout.max(crate::server::DEFAULT_TIMEOUT) + Duration::from_secs(1);
    // Toute réponse compte, SERVFAIL compris : la passerelle écoute (un
    // échec de l'amont est signalé par la vérification précédente).
    let listen_check = match probe(target, listen_timeout) {
        Ok((d, rcode)) if resolves(rcode) => Check::ok(
            "listen",
            format!("La passerelle répond sur {target} ({} ms).", ms(d)),
        ),
        Ok((d, rcode)) => Check::ok(
            "listen",
            format!(
                "La passerelle répond sur {target} ({} ms), mais relaie un échec de l'amont ({}).",
                ms(d),
                rcode_name(rcode)
            ),
        ),
        Err(e) => Check::problem(
            "listen",
            Level::Error,
            format!("La passerelle ne répond pas sur {target} : {e}."),
            "Le service est-il démarré ? sudo systemctl status adzero ; journal : journalctl -u adzero",
        ),
    };
    vec![upstream_check, listen_check]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use adzero_rules::ListCategory;

    const NOW: UnixSeconds = 1_800_000_000;

    fn level(checks: &[Check], id: &str) -> Level {
        checks.iter().find(|c| c.id == id).unwrap().level
    }

    #[test]
    fn base_neuve_puis_en_marche() {
        let mut store = Store::open_in_memory().unwrap();
        let checks = store_checks(&store, NOW).unwrap();
        assert_eq!(level(&checks, "clock"), Level::Ok);
        assert_eq!(level(&checks, "protection"), Level::Ok);
        assert_eq!(level(&checks, "lists"), Level::Error);
        assert_eq!(level(&checks, "network"), Level::Warning);
        assert!(
            checks
                .iter()
                .all(|c| (c.level == Level::Ok) == c.remedy.is_none())
        );

        store
            .add_list_source("pubs", "https://exemple.org/l.txt", ListCategory::Ads, NOW)
            .unwrap();
        assert_eq!(
            level(&store_checks(&store, NOW).unwrap(), "lists"),
            Level::Error,
            "jamais téléchargée"
        );
        store
            .record_list_update("pubs", &"a".repeat(64), None, 1200, NOW)
            .unwrap();
        store
            .record_network_clients(&[("192.168.1.23".parse().unwrap(), 4)], NOW)
            .unwrap();
        let checks = store_checks(&store, NOW + 60).unwrap();
        assert!(checks.iter().all(|c| c.level == Level::Ok), "{checks:?}");
        assert!(checks.iter().any(|c| c.summary.contains("1200 règles")));

        // Quatre jours plus tard, sans mise à jour ni appareil : avertissements.
        let later = store_checks(&store, NOW + 4 * DAY).unwrap();
        assert_eq!(level(&later, "lists"), Level::Warning);
        assert_eq!(level(&later, "network"), Level::Warning);

        // Retour arrière en vigueur : signalé, mais ni échec ni liste trop vieille.
        let held = format!(
            "{} : la source sert encore la version annulée",
            adzero_storage::LIST_ROLLBACK_NOTE
        );
        store.record_list_check("pubs", Some(&held), NOW + 60).unwrap();
        let checks = store_checks(&store, NOW + 60).unwrap();
        let lists = checks.iter().find(|c| c.id == "lists").unwrap();
        assert_eq!(lists.level, Level::Ok, "{lists:?}");
        assert!(
            lists.summary.contains("retour arrière en vigueur (voulu) : pubs"),
            "{lists:?}"
        );
        // Plus vérifiée depuis 4 jours (boucle de mise à jour arrêtée) : trop vieille.
        let later = store_checks(&store, NOW + 60 + 4 * DAY).unwrap();
        let lists = later.iter().find(|c| c.id == "lists").unwrap();
        assert_eq!(lists.level, Level::Warning, "{lists:?}");
        assert!(lists.summary.contains("plus de 3 jours : pubs"), "{lists:?}");
        store.record_list_check("pubs", None, NOW + 60).unwrap();

        let fresh = Store::open_in_memory().unwrap();
        fresh.set_setting(LOCAL_LISTS_SETTING, "2").unwrap();
        assert_eq!(
            level(&store_checks(&fresh, NOW).unwrap(), "lists"),
            Level::Ok,
            "listes locales"
        );

        // Découverte désactivée : ne pas accuser le routeur.
        store.set_setting(DISCOVERY_SETTING, "0").unwrap();
        let later = store_checks(&store, NOW + 4 * DAY).unwrap();
        assert_eq!(level(&later, "network"), Level::Ok, "{later:?}");
        store.set_setting(DISCOVERY_SETTING, "1").unwrap();
        let later = store_checks(&store, NOW + 4 * DAY).unwrap();
        assert_eq!(level(&later, "network"), Level::Warning);

        store.pause_until(NOW + 600).unwrap();
        assert_eq!(
            level(&store_checks(&store, NOW).unwrap(), "protection"),
            Level::Warning
        );
        assert_eq!(
            level(&store_checks(&store, 1_000_000_000).unwrap(), "clock"),
            Level::Error
        );
    }

    #[test]
    fn listes_locales_avant_le_premier_telechargement() {
        let store = Store::open_in_memory().unwrap();
        store
            .add_list_source("pubs", "https://exemple.org/l.txt", ListCategory::Ads, NOW)
            .unwrap();
        assert_eq!(level(&store_checks(&store, NOW).unwrap(), "lists"), Level::Error);
        // Une liste locale filtre déjà : ce n'est pas « rien n'est bloqué ».
        store.set_setting(LOCAL_LISTS_SETTING, "1").unwrap();
        let checks = store_checks(&store, NOW).unwrap();
        let lists = checks.iter().find(|c| c.id == "lists").unwrap();
        assert_eq!(lists.level, Level::Warning, "{lists:?}");
        assert!(!lists.summary.contains("rien n'est bloqué"), "{lists:?}");
        assert!(lists.summary.contains("1 liste locale"), "{lists:?}");
    }

    /// Un faux résolveur qui répond toujours avec le code `rcode`.
    fn resolver(rcode: u8) -> SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = server.recv_from(&mut buf) {
                let mut out = buf[..len].to_vec();
                out[2] |= 0x80;
                out[3] = (out[3] & 0xF0) | rcode;
                let _ = server.send_to(&out, from);
            }
        });
        addr
    }

    #[test]
    fn resolveur_qui_refuse_ou_echoue() {
        let timeout = Duration::from_millis(500);
        assert!(probe_dns(resolver(NXDOMAIN), timeout).is_ok());
        for rcode in [SERVFAIL, REFUSED] {
            let addr = resolver(rcode);
            let e = probe_dns(addr, timeout).unwrap_err();
            assert!(e.contains(&format!("code {rcode}")), "{e}");
            let checks = dns_checks(Some(addr), addr, timeout);
            let upstream = checks.iter().find(|c| c.id == "upstream").unwrap();
            assert_eq!(upstream.level, Level::Error, "{upstream:?}");
            assert!(upstream.summary.contains("refuse ou échoue"), "{upstream:?}");
            // La passerelle qui relaie SERVFAIL répond bien.
            assert_eq!(level(&checks, "listen"), Level::Ok, "{checks:?}");
        }
    }

    /// Amont muet : la passerelle répond SERVFAIL au bout de son propre délai,
    /// et le diagnostic ne la dit pas arrêtée.
    #[test]
    fn amont_muet_passerelle_en_service() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = silent.local_addr().unwrap();
        let (records, _received) = std::sync::mpsc::sync_channel(10);
        let server = crate::Server::start(
            crate::Config::new("127.0.0.1:0".parse().unwrap(), upstream),
            crate::FilterHandle::default(),
            records,
        )
        .unwrap();
        let checks = dns_checks(Some(upstream), server.udp_addr(), Duration::from_millis(500));
        server.stop();
        drop(silent);
        assert_eq!(level(&checks, "upstream"), Level::Error, "{checks:?}");
        assert_eq!(level(&checks, "listen"), Level::Ok, "{checks:?}");
    }

    #[test]
    fn sondes_dns() {
        // Un résolveur qui répond, et une adresse où rien n'écoute.
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = server.recv_from(&mut buf) {
                let mut out = buf[..len].to_vec();
                out[2] |= 0x80;
                let _ = server.send_to(&out, from);
            }
        });
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let nobody = silent.local_addr().unwrap();
        drop(silent);
        let timeout = Duration::from_millis(500);
        assert!(probe_dns(addr, timeout).is_ok());
        assert!(probe_dns(nobody, timeout).is_err());
        let checks = dns_checks(Some(addr), addr, timeout);
        assert!(checks.iter().all(|c| c.level == Level::Ok), "{checks:?}");
        let checks = dns_checks(None, nobody, timeout);
        assert!(
            checks
                .iter()
                .all(|c| c.level == Level::Error && c.remedy.is_some())
        );
        assert_eq!(
            local_target("0.0.0.0:53".parse().unwrap()),
            "127.0.0.1:53".parse().unwrap()
        );
        assert_eq!(
            local_target("[::]:53".parse().unwrap()),
            "[::1]:53".parse().unwrap()
        );
    }
}
