//! Les appareils du réseau domestique : ceux qui interrogent la passerelle.
//!
//! Le serveur DNS note l'adresse de chaque client du réseau local
//! ([`ClientLog`], borné, sans rien de ce qu'il demande) ; la maintenance
//! l'écrit dans la base toutes les quelques secondes ; [`enrich`] y ajoute
//! l'adresse matérielle (table ARP du système) et le nom donné par le
//! routeur (DNS inverse).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use adzero_core::time::{DAY, UnixSeconds};
use adzero_dns::is_response_to;
use adzero_dns::reverse::{ptr_answer, ptr_query};
use adzero_storage::{Store, StoreError};

/// Adresses différentes gardées au plus entre deux écritures.
const MAX_PENDING: usize = 4096;

/// Un nom introuvable est recherché de nouveau au bout d'un jour.
const RENAME_AFTER: UnixSeconds = DAY;

/// Un nom trouvé est vérifié de nouveau au bout d'une semaine (le routeur a
/// pu le changer, ou donner l'adresse à un autre appareil).
const REFRESH_NAME_AFTER: UnixSeconds = 7 * DAY;

/// Les clients vus depuis la dernière écriture : adresse et nombre de requêtes.
#[derive(Debug, Clone, Default)]
pub struct ClientLog(Arc<Mutex<HashMap<IpAddr, u64>>>);

impl ClientLog {
    /// Note une requête de `client`, s'il est sur le réseau local.
    pub fn note(&self, client: IpAddr) {
        let client = client.to_canonical();
        if !is_home_address(client) {
            return;
        }
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() >= MAX_PENDING && !seen.contains_key(&client) {
            return;
        }
        *seen.entry(client).or_default() += 1;
    }

    /// Les clients vus depuis le dernier appel.
    pub fn take(&self) -> Vec<(IpAddr, u64)> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        seen.drain().collect()
    }
}

/// Une adresse du réseau domestique : privée (RFC 1918), locale au lien, ou
/// IPv6 locale unique (`fc00::/7`). Ni la passerelle elle-même (boucle
/// locale), ni Internet.
pub fn is_home_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            first & 0xFE00 == 0xFC00 || first & 0xFFC0 == 0xFE80
        }
    }
}

/// Lit la table ARP de Linux (`/proc/net/arp`) : adresse IPv4 → adresse
/// matérielle, entrées complètes seulement.
pub fn parse_arp(text: &str) -> HashMap<IpAddr, String> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [ip, _, flags, mac, ..] = fields.as_slice() else {
                return None;
            };
            let flags = u32::from_str_radix(flags.trim_start_matches("0x"), 16).ok()?;
            let mac = mac.to_ascii_lowercase();
            let valid = mac.len() == 17
                && mac
                    .split(':')
                    .all(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))
                && mac != "00:00:00:00:00:00";
            (flags & 0x2 != 0 && valid).then(|| Some((ip.parse().ok()?, mac)))?
        })
        .collect()
}

/// Le nom de `ip` selon le résolveur `upstream` (le routeur), ou `None`.
pub fn lookup_name(upstream: SocketAddr, ip: IpAddr, timeout: Duration) -> Option<String> {
    let bind: SocketAddr = if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }
        .parse()
        .ok()?;
    let socket = UdpSocket::bind(bind).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.connect(upstream).ok()?;
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).ok()?;
    let query = ptr_query(u16::from_be_bytes(id), ip);
    socket.send(&query).ok()?;
    let mut buf = [0u8; 1232];
    // Quelques réponses au plus : une réponse étrangère est ignorée ; la
    // nôtre, avec ou sans nom, termine la recherche.
    for _ in 0..4 {
        let len = socket.recv(&mut buf).ok()?;
        if is_response_to(&buf[..len], &query) {
            return ptr_answer(&buf[..len], &query);
        }
    }
    None
}

/// Complète les appareils vus : adresse matérielle d'après `arp`, et nom
/// d'après `upstream` pour ceux dont le nom n'a jamais été cherché, cherché
/// sans succès il y a plus d'un jour, trouvé il y a plus d'une semaine, ou
/// dont l'adresse matérielle a changé (un autre appareil a repris l'adresse :
/// le nom de l'ancien ne lui est pas laissé). Renvoie le nombre d'appareils
/// complétés.
pub fn enrich(
    store: &Store,
    upstream: SocketAddr,
    arp: &HashMap<IpAddr, String>,
    timeout: Duration,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let mut done = 0;
    for client in store.network_clients()? {
        let mac = arp
            .get(&client.address)
            .filter(|m| client.mac.as_ref() != Some(*m));
        let other_device = mac.is_some() && client.mac.is_some();
        let delay = if client.hostname.is_some() {
            REFRESH_NAME_AFTER
        } else {
            RENAME_AFTER
        };
        let rename = other_device || client.named_at.is_none_or(|at| now - at >= delay);
        if mac.is_none() && !rename {
            continue;
        }
        let hostname = rename
            .then(|| lookup_name(upstream, client.address, timeout))
            .flatten();
        store.set_network_client_details(
            client.address,
            mac.map(String::as_str),
            hostname.as_deref(),
            now,
        )?;
        done += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn adresses_du_reseau_local() {
        for home in [
            "192.168.1.23",
            "10.0.0.2",
            "172.16.5.1",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.0.9",
        ] {
            assert!(is_home_address(ip(home)), "{home}");
        }
        for other in ["127.0.0.1", "::1", "8.8.8.8", "2001:db8::1", "172.32.0.1"] {
            assert!(!is_home_address(ip(other)), "{other}");
        }
    }

    #[test]
    fn journal_borne() {
        let log = ClientLog::default();
        log.note(ip("192.168.1.23"));
        log.note(ip("::ffff:192.168.1.23"));
        log.note(ip("127.0.0.1"));
        log.note(ip("8.8.8.8"));
        assert_eq!(log.take(), vec![(ip("192.168.1.23"), 2)]);
        assert!(log.take().is_empty());
        for i in 0..MAX_PENDING as u32 + 50 {
            log.note(IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + i)));
        }
        assert_eq!(log.take().len(), MAX_PENDING);
    }

    #[test]
    fn table_arp() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.1.23     0x1         0x2         A4:5E:60:11:22:33     *        eth0\n\
                    192.168.1.24     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
                    192.168.1.25     0x1         0x2         pas-une-adresse       *        eth0\n\
                    ligne incomplète\n";
        let arp = parse_arp(text);
        assert_eq!(arp.len(), 1);
        assert_eq!(arp[&ip("192.168.1.23")], "a4:5e:60:11:22:33");
    }

    #[test]
    fn noms_et_adresses_materielles() {
        // Un « routeur » qui donne un nom à 192.168.1.23 et aucun à .24.
        let router = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = router.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = router.recv_from(&mut buf) {
                let query = buf[..len].to_vec();
                let mut out = query.clone();
                out[2] = 0x81;
                out[3] = 0x80;
                if query.windows(3).any(|w| w == b"\x0223") {
                    out[6..8].copy_from_slice(&1u16.to_be_bytes());
                    let rdata = b"\x09LGwebOSTV\x03lan\x00";
                    out.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
                    out.extend_from_slice(rdata);
                } else {
                    out[3] = 0x83; // NXDOMAIN
                }
                let _ = router.send_to(&out, from);
            }
        });
        let mut store = Store::open_in_memory().unwrap();
        store
            .record_network_clients(&[(ip("192.168.1.23"), 3), (ip("192.168.1.24"), 1)], 1000)
            .unwrap();
        let arp = HashMap::from([(ip("192.168.1.23"), "a4:5e:60:11:22:33".to_owned())]);
        let timeout = Duration::from_secs(2);
        assert_eq!(enrich(&store, upstream, &arp, timeout, 1000).unwrap(), 2);
        let clients = store.network_clients().unwrap();
        let tv = clients.iter().find(|c| c.address == ip("192.168.1.23")).unwrap();
        assert_eq!(
            (tv.hostname.as_deref(), tv.mac.as_deref()),
            (Some("lgwebostv.lan"), Some("a4:5e:60:11:22:33"))
        );
        // Rien à refaire tout de suite ; le nom manquant est recherché un jour plus tard.
        assert_eq!(enrich(&store, upstream, &arp, timeout, 1060).unwrap(), 0);
        assert_eq!(enrich(&store, upstream, &arp, timeout, 1000 + DAY).unwrap(), 1);
    }

    /// Un « routeur » qui donne le nom courant de `name` à toute adresse
    /// (NXDOMAIN s'il n'y en a pas).
    fn router(name: Arc<Mutex<Option<&'static str>>>) -> SocketAddr {
        let router = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream = router.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = router.recv_from(&mut buf) {
                let mut out = buf[..len].to_vec();
                out[2] = 0x81;
                out[3] = 0x80;
                match *name.lock().unwrap() {
                    Some(name) => {
                        let mut rdata = Vec::new();
                        for label in name.split('.') {
                            rdata.push(label.len() as u8);
                            rdata.extend_from_slice(label.as_bytes());
                        }
                        rdata.push(0);
                        out[6..8].copy_from_slice(&1u16.to_be_bytes());
                        out.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
                        out.extend_from_slice(&rdata);
                    }
                    None => out[3] = 0x83,
                }
                let _ = router.send_to(&out, from);
            }
        });
        upstream
    }

    #[test]
    fn adresse_reprise_par_un_autre_appareil() {
        let name = Arc::new(Mutex::new(Some("lgwebostv.lan")));
        let upstream = router(name.clone());
        let mut store = Store::open_in_memory().unwrap();
        let address = ip("192.168.1.23");
        store.record_network_clients(&[(address, 3)], 1000).unwrap();
        let timeout = Duration::from_secs(2);
        let tv = HashMap::from([(address, "a4:5e:60:11:22:33".to_owned())]);
        assert_eq!(enrich(&store, upstream, &tv, timeout, 1000).unwrap(), 1);
        let details = |store: &Store| {
            let c = store.network_clients().unwrap().remove(0);
            (c.mac, c.hostname)
        };
        assert_eq!(
            details(&store),
            (
                Some("a4:5e:60:11:22:33".to_owned()),
                Some("lgwebostv.lan".to_owned())
            )
        );

        // Le bail est donné à un téléphone sans nom : le nom du téléviseur
        // ne lui est pas laissé.
        *name.lock().unwrap() = None;
        let phone = HashMap::from([(address, "02:11:22:33:44:55".to_owned())]);
        assert_eq!(enrich(&store, upstream, &phone, timeout, 1060).unwrap(), 1);
        assert_eq!(details(&store), (Some("02:11:22:33:44:55".to_owned()), None));

        // Le routeur lui donne un nom : trouvé à la recherche suivante.
        *name.lock().unwrap() = Some("pixel.lan");
        assert_eq!(enrich(&store, upstream, &phone, timeout, 1120).unwrap(), 0);
        assert_eq!(enrich(&store, upstream, &phone, timeout, 1060 + DAY).unwrap(), 1);
        assert_eq!(
            details(&store),
            (Some("02:11:22:33:44:55".to_owned()), Some("pixel.lan".to_owned()))
        );

        // Un nom trouvé est vérifié de nouveau au bout d'une semaine.
        *name.lock().unwrap() = Some("pixel-de-max.lan");
        assert_eq!(
            enrich(&store, upstream, &phone, timeout, 1060 + 2 * DAY).unwrap(),
            0
        );
        assert_eq!(
            enrich(&store, upstream, &phone, timeout, 1060 + 8 * DAY).unwrap(),
            1
        );
        assert_eq!(details(&store).1.as_deref(), Some("pixel-de-max.lan"));
    }
}
