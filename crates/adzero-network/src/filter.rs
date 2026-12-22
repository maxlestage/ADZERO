//! Le filtre : ce qu'il faut faire d'une requête DNS reçue.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};

use adzero_core::time::UnixSeconds;
use adzero_core::{
    Action, Capabilities, Confidence, Context, Detection, DetectionKind, Device, DeviceId, Outcome, Policy,
    Source, Target, decide,
};
use adzero_dns::{blocked_response, parse_query};
use adzero_rules::{Domain, DomainSet, ListCategory, RuleSet, Verdict};
use adzero_storage::DetectionRecord;

/// Le filtrage DNS ne touche qu'aux requêtes, jamais à un lecteur.
const DNS_CAPABILITIES: Capabilities = Capabilities {
    network_filtering: true,
    official_skip: false,
};

/// Ce qu'il faut faire d'une requête.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evaluation {
    /// Transmettre la requête au résolveur amont.
    Forward,
    /// Transmettre la requête, et enregistrer la détection (signalement seul).
    ForwardAndRecord(DetectionRecord),
    /// Répondre `response` sans rien transmettre, et enregistrer la détection.
    Block {
        /// La réponse de blocage.
        response: Vec<u8>,
        /// La détection.
        record: DetectionRecord,
    },
}

/// Un instantané immuable de tout ce qui décide du filtrage : règles,
/// appareils, pause. Il est remplacé en bloc à chaque changement.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    rules: Arc<RuleSet>,
    allowed: DomainSet,
    devices: HashMap<IpAddr, (DeviceId, bool)>,
    paused_until: Option<UnixSeconds>,
    policy: Policy,
}

impl Filter {
    /// Le filtre formé de ces règles, de ces appareils (ceux qui ont une
    /// adresse) et de cette pause.
    ///
    /// Les règles des listes sont partagées (`Arc`) : changer la liste blanche
    /// ou un appareil ne les recopie pas.
    pub fn new(
        rules: impl Into<Arc<RuleSet>>,
        devices: &[Device],
        paused_until: Option<UnixSeconds>,
        policy: Policy,
    ) -> Filter {
        let devices = devices
            .iter()
            .filter_map(|d| Some((d.address?.to_canonical(), (d.id, d.excluded))))
            .collect();
        Filter {
            rules: rules.into(),
            allowed: DomainSet::new(),
            devices,
            paused_until,
            policy,
        }
    }

    /// Ajoute la liste blanche de l'utilisateur : ces domaines et leurs
    /// sous-domaines ne sont jamais bloqués.
    pub fn with_allowed<'a>(mut self, domains: impl IntoIterator<Item = &'a Domain>) -> Filter {
        for domain in domains {
            self.allowed.insert(domain);
        }
        self
    }

    /// Les règles des listes.
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Ce qu'il faut faire de `packet`, reçu de `client` à la date `now`.
    ///
    /// Tout ce qui n'est pas compris avec certitude est transmis (fail-open).
    pub fn evaluate(&self, packet: &[u8], client: IpAddr, now: UnixSeconds) -> Evaluation {
        let Ok(query) = parse_query(packet) else {
            return Evaluation::Forward;
        };
        if self.allowed.find(&query.name).is_some() {
            return Evaluation::Forward;
        }
        let Verdict::Block { category, .. } = self.rules.check(&query.name) else {
            return Evaluation::Forward;
        };
        let device = self.devices.get(&client.to_canonical()).copied();
        let detection = Detection {
            kind: match category {
                ListCategory::Ads => DetectionKind::AdRequest,
                ListCategory::Trackers => DetectionKind::Tracker,
            },
            confidence: Confidence::CERTAIN,
            source: Source::Network,
            target: Target::Request {
                host: query.name.to_string(),
            },
            platform: None,
            device: device.map(|(id, _)| id),
        };
        let context = Context {
            capabilities: DNS_CAPABILITIES,
            protection_paused: self.paused_until.is_some_and(|until| until > now),
            device_excluded: device.is_some_and(|(_, excluded)| excluded),
            platform_allowlisted: false,
        };
        let decision = decide(&detection, &context, &self.policy);
        match decision.action {
            Action::BlockRequest => Evaluation::Block {
                response: blocked_response(&query),
                record: DetectionRecord::new(
                    &detection,
                    decision,
                    Outcome::Neutralized { measured: None },
                    now,
                ),
            },
            Action::Report => Evaluation::ForwardAndRecord(DetectionRecord::new(
                &detection,
                decision,
                Outcome::NotNeutralized,
                now,
            )),
            Action::Pass | Action::OfficialSkip => Evaluation::Forward,
        }
    }
}

/// Le filtre en service, partagé entre le serveur et la maintenance.
#[derive(Debug, Clone, Default)]
pub struct FilterHandle(Arc<RwLock<Arc<Filter>>>);

impl FilterHandle {
    /// Un partage de `filter`.
    pub fn new(filter: Filter) -> FilterHandle {
        FilterHandle(Arc::new(RwLock::new(Arc::new(filter))))
    }

    /// Le filtre actuel.
    pub fn get(&self) -> Arc<Filter> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Remplace le filtre ; les requêtes en cours finissent avec l'ancien,
    /// qui est rendu.
    ///
    /// Le verrou n'est tenu que le temps d'échanger deux pointeurs : libérer
    /// un grand jeu de règles prend des dizaines de millisecondes, et les
    /// réponses DNS ne doivent pas l'attendre. L'appelant garde l'ancien
    /// filtre un moment (pour que la dernière référence ne soit pas lâchée
    /// par un fil DNS), puis le libère hors du chemin des réponses.
    #[must_use = "l'ancien filtre doit être libéré hors du chemin des réponses DNS"]
    pub fn set(&self, filter: Filter) -> Arc<Filter> {
        let filter = Arc::new(filter);
        let mut current = self.0.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *current, filter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adzero_core::{DeviceKind, Mode};
    use adzero_dns::{build_query, qtype};
    use adzero_rules::parse_list;

    const NOW: UnixSeconds = 1_800_000_000;
    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20));

    fn rules() -> RuleSet {
        let mut rules = RuleSet::new();
        rules.add_list_as(&parse_list("ads.example.com"), ListCategory::Ads);
        rules.add_list_as(&parse_list("t.example.net"), ListCategory::Trackers);
        rules
    }

    fn device(excluded: bool) -> Device {
        Device {
            id: DeviceId::from_bytes([7; 16]),
            name: "Salon".to_owned(),
            kind: DeviceKind::Tizen,
            mode: Mode::Gateway,
            engine_version: None,
            profile: "default".to_owned(),
            excluded,
            created_at: NOW,
            last_sync_at: None,
            address: Some(CLIENT),
        }
    }

    #[test]
    fn blocage_et_enregistrement() {
        let filter = Filter::new(rules(), &[device(false)], None, Policy::DEFAULT);
        let packet = build_query(1, "eu.ads.example.com", qtype::A);
        let Evaluation::Block { response, record } = filter.evaluate(&packet, CLIENT, NOW) else {
            panic!("bloqué attendu");
        };
        assert!(adzero_dns::is_response_to(&response, &packet));
        assert_eq!(record.kind, DetectionKind::AdRequest);
        assert_eq!(record.device, Some(DeviceId::from_bytes([7; 16])));
        assert_eq!(record.blocked_host.as_deref(), Some("eu.ads.example.com"));

        let packet = build_query(2, "t.example.net", qtype::AAAA);
        let Evaluation::Block { record, .. } = filter.evaluate(&packet, CLIENT, NOW) else {
            panic!("bloqué attendu");
        };
        assert_eq!(record.kind, DetectionKind::Tracker);
    }

    #[test]
    fn transmis() {
        let filter = Filter::new(rules(), &[], None, Policy::DEFAULT);
        let ok = build_query(1, "www.example.com", qtype::A);
        assert_eq!(filter.evaluate(&ok, CLIENT, NOW), Evaluation::Forward);
        // Fail-open : une requête illisible est transmise, même si elle vise un domaine bloqué.
        let mut odd = build_query(1, "ads.example.com", qtype::A);
        odd[5] = 2;
        assert_eq!(filter.evaluate(&odd, CLIENT, NOW), Evaluation::Forward);
        assert_eq!(filter.evaluate(&[1, 2, 3], CLIENT, NOW), Evaluation::Forward);
    }

    #[test]
    fn exclusion_et_pause() {
        let packet = build_query(1, "ads.example.com", qtype::A);
        let excluded = Filter::new(rules(), &[device(true)], None, Policy::DEFAULT);
        assert_eq!(excluded.evaluate(&packet, CLIENT, NOW), Evaluation::Forward);
        let other: IpAddr = "192.168.1.99".parse().unwrap_or(CLIENT);
        assert!(matches!(
            excluded.evaluate(&packet, other, NOW),
            Evaluation::Block { .. }
        ));
        // Une adresse IPv4 vue en IPv6 (::ffff:a.b.c.d) reste reconnue.
        let mapped: IpAddr = "::ffff:192.168.1.20".parse().unwrap_or(other);
        assert_eq!(excluded.evaluate(&packet, mapped, NOW), Evaluation::Forward);

        let paused = Filter::new(rules(), &[], Some(NOW + 60), Policy::DEFAULT);
        assert_eq!(paused.evaluate(&packet, CLIENT, NOW), Evaluation::Forward);
        assert!(matches!(
            paused.evaluate(&packet, CLIENT, NOW + 61),
            Evaluation::Block { .. }
        ));
    }

    #[test]
    fn liste_blanche_utilisateur() {
        let allowed = [Domain::parse("ads.example.com").unwrap_or_else(|e| panic!("{e}"))];
        let filter = Filter::new(rules(), &[], None, Policy::DEFAULT).with_allowed(&allowed);
        let packet = build_query(1, "eu.ads.example.com", qtype::A);
        assert_eq!(filter.evaluate(&packet, CLIENT, NOW), Evaluation::Forward);
        let packet = build_query(2, "t.example.net", qtype::A);
        assert!(matches!(
            filter.evaluate(&packet, CLIENT, NOW),
            Evaluation::Block { .. }
        ));
    }

    #[test]
    fn remplacement_du_filtre() {
        let handle = FilterHandle::default();
        let packet = build_query(1, "ads.example.com", qtype::A);
        assert_eq!(handle.get().evaluate(&packet, CLIENT, NOW), Evaluation::Forward);
        let old = handle.set(Filter::new(rules(), &[], None, Policy::DEFAULT));
        // L'ancien filtre est rendu, intact, pour être libéré hors du verrou.
        assert_eq!(old.evaluate(&packet, CLIENT, NOW), Evaluation::Forward);
        assert!(matches!(
            handle.get().evaluate(&packet, CLIENT, NOW),
            Evaluation::Block { .. }
        ));
    }
}
