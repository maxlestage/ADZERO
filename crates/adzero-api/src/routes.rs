//! Les points d'accès de l'API.

use std::cell::RefCell;
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use adzero_compatibility::Entry;
use adzero_core::{Device, DeviceId, DeviceKind, Statistics};
use adzero_rules::Domain;
use adzero_storage::{ApiClient, DetectionRecord, ListSource};
use adzero_update::{Fetched, Fetcher, UpdateOutcome, check_url, rollback, signature_url, update};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    Api, Caller, Request, Response, SharedFetcher, new_pairing_code, random_token, redeem_pairing_code,
    token_hash,
};

/// Nombre de détections renvoyées par défaut, et au plus.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 500;
/// Durée maximale d'une pause (une semaine).
const MAX_PAUSE_MINUTES: u32 = 7 * 24 * 60;

type Result<T> = std::result::Result<T, Response>;

pub(crate) fn route(api: &mut Api, request: &Request<'_>, now: i64, caller: Caller) -> Response {
    let Some(rest) = request.path.strip_prefix("/api/v1/") else {
        return Response::error(404, "point d'accès inconnu");
    };
    let segments: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
    let method = request.method;
    let result = match (method, segments.as_slice()) {
        ("GET", ["status"]) => status(api, now),
        ("GET", ["statistics"]) => statistics(api),
        ("GET", ["devices"]) => devices(api),
        ("POST", ["devices"]) => add_device(api, request.body, now),
        ("GET", ["devices", id]) => find_device(api, id).map(|d| Response::ok(device_json(&d))),
        ("PATCH", ["devices", id]) => update_device(api, id, request.body),
        ("DELETE", ["devices", id]) => remove_device(api, id),
        ("GET", ["network", "clients"]) => network_clients(api),
        ("GET", ["diagnostics"]) => diagnostics(api, now),
        ("GET", ["detections"]) => detections(api, request.query),
        ("POST", ["detections", id, "false-positive"]) => false_positive(api, id, now),
        ("GET", ["allowlist"]) => allowlist(api),
        ("POST", ["allowlist"]) => allow(api, request.body, now),
        ("DELETE", ["allowlist", domain]) => disallow(api, domain),
        ("GET", ["platforms"]) => platforms(api),
        ("PUT", ["platforms", slug, "allowlisted"]) => allowlist_platform(api, slug, request.body),
        ("GET", ["compatibility"]) => Ok(compatibility(api)),
        ("GET", ["lists"]) => lists(api),
        ("POST", ["lists", name, "update"]) => update_list(api, name, request.body, now),
        ("POST", ["lists", name, "rollback"]) => rollback_list(api, name, now),
        ("GET", ["pause"]) => pause_state(api, now),
        ("PUT", ["pause"]) => pause(api, request.body, now),
        ("DELETE", ["pause"]) => resume(api, now),
        ("GET", ["security-events"]) => security_events(api, request.query),
        ("GET", ["clients"]) => clients(api, caller),
        ("DELETE", ["clients", id]) => remove_client(api, id),
        ("POST", ["pairing"]) => pairing(api, now),
        (_, path) if known(path) => Err(Response::error(405, format!("méthode {method} non permise ici"))),
        _ => Err(Response::error(404, "point d'accès inconnu")),
    };
    result.unwrap_or_else(|response| response)
}

/// Vrai si le chemin existe (pour distinguer 404 et 405).
fn known(path: &[&str]) -> bool {
    matches!(
        path,
        ["health" | "status" | "statistics" | "devices" | "detections" | "allowlist"]
            | ["platforms" | "compatibility" | "lists" | "pause" | "security-events"]
            | ["clients" | "pairing" | "pair"]
            | ["clients", _]
            | ["devices" | "allowlist", _]
            | ["detections", _, "false-positive"]
            | ["network", "clients"]
            | ["diagnostics"]
            | ["platforms", _, "allowlisted"]
            | ["lists", _, "update" | "rollback"]
    )
}

fn body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| Response::error(400, format!("corps JSON invalide : {e}")))
}

fn bad_request(message: impl Into<String>) -> Response {
    Response::error(400, message)
}

// ---- État ------------------------------------------------------------------

fn statistics(api: &Api) -> Result<Response> {
    Ok(Response::ok(statistics_json(&api.store.statistics()?)))
}

fn statistics_json(s: &Statistics) -> Value {
    json!({
        "ads_detected": s.ads_detected,
        "ads_neutralized": s.ads_neutralized,
        "trackers_blocked": s.trackers_blocked,
        "failures": s.failures,
        "time_saved_seconds": s.time_saved.as_secs(),
    })
}

fn status(api: &Api, now: i64) -> Result<Response> {
    let devices = api.store.devices()?;
    let paused_until = api.store.paused_until(now)?;
    Ok(Response::ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "protection": {
            "active": paused_until.is_none(),
            "paused_until": paused_until,
        },
        "devices": {
            "total": devices.len(),
            "excluded": devices.iter().filter(|d| d.excluded).count(),
        },
        "statistics": statistics_json(&api.store.statistics()?),
        "platforms": {
            "catalog": api.matrix.platforms().len(),
            "verified_entries": api.matrix.entries().iter().filter(|e| e.verified.is_some()).count(),
        },
        "engine": "local",
    })))
}

// ---- Appareils -------------------------------------------------------------

fn device_json(d: &Device) -> Value {
    json!({
        "id": d.id.to_string(),
        "name": d.name,
        "kind": d.kind.as_str(),
        "kind_label": d.kind.label(),
        "mode": d.mode.as_str(),
        "engine_version": d.engine_version,
        "profile": d.profile,
        "excluded": d.excluded,
        "address": d.address.map(|a| a.to_string()),
        "created_at": d.created_at,
        "last_sync_at": d.last_sync_at,
    })
}

/// Le diagnostic de la passerelle tel que la base le permet ; les sondes
/// réseau (résolveur amont, écoute) sont faites par `adzero doctor`.
fn diagnostics(api: &Api, now: i64) -> Result<Response> {
    use adzero_network::doctor::{Level, store_checks};
    let mut checks = store_checks(&api.store, now)?;
    checks.sort_by_key(|c| std::cmp::Reverse(c.level));
    let count = |level| checks.iter().filter(|c| c.level == level).count();
    Ok(Response::ok(json!({
        "errors": count(Level::Error),
        "warnings": count(Level::Warning),
        "checks": checks.iter().map(|c| json!({
            "id": c.id,
            "level": c.level.as_str(),
            "summary": c.summary,
            "remedy": c.remedy,
        })).collect::<Vec<_>>(),
    })))
}

/// Les appareils vus sur le réseau, avec un nom et un type suggérés pour les
/// déclarer d'un geste.
fn network_clients(api: &Api) -> Result<Response> {
    let clients: Vec<Value> = api
        .store
        .network_clients()?
        .iter()
        .map(|c| {
            let short = c.hostname.as_deref().map(|h| h.split('.').next().unwrap_or(h));
            let kind = c
                .hostname
                .as_deref()
                .and_then(adzero_core::DeviceKind::guess_from_name)
                .unwrap_or(adzero_core::DeviceKind::Other);
            json!({
                "address": c.address.to_string(),
                "hostname": c.hostname,
                "mac": c.mac,
                "first_seen": c.first_seen,
                "last_seen": c.last_seen,
                "queries": c.queries,
                "device": c.device.map(|id| id.to_string()),
                "suggested_name": short.map_or_else(|| format!("Appareil {}", c.address), str::to_owned),
                "suggested_kind": kind.as_str(),
            })
        })
        .collect();
    Ok(Response::ok(json!({ "clients": clients })))
}

fn devices(api: &Api) -> Result<Response> {
    let devices: Vec<Value> = api.store.devices()?.iter().map(device_json).collect();
    Ok(Response::ok(json!({ "devices": devices })))
}

fn parse_id(id: &str) -> Result<DeviceId> {
    DeviceId::from_str(id).map_err(|_| bad_request(format!("identifiant d'appareil invalide : « {id} »")))
}

fn find_device(api: &Api, id: &str) -> Result<Device> {
    api.store
        .device(parse_id(id)?)?
        .ok_or_else(|| Response::error(404, format!("aucun appareil {id}")))
}

fn parse_address(text: &str) -> Result<IpAddr> {
    text.parse()
        .map_err(|_| bad_request(format!("« {text} » n'est pas une adresse IP")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDevice {
    name: String,
    kind: String,
    address: Option<String>,
}

fn add_device(api: &Api, bytes: &[u8], now: i64) -> Result<Response> {
    let new: NewDevice = body(bytes)?;
    let kind = DeviceKind::from_str(&new.kind).map_err(|_| {
        let kinds: Vec<&str> = DeviceKind::ALL.iter().map(|k| k.as_str()).collect();
        bad_request(format!(
            "type d'appareil inconnu « {} » ({})",
            new.kind,
            kinds.join(", ")
        ))
    })?;
    let address = new.address.as_deref().map(parse_address).transpose()?;
    let device = api.store.add_device(&new.name, kind, now)?;
    if let Some(address) = address
        && let Err(e) = api.store.set_device_address(device.id, Some(address))
    {
        api.store.remove_device(device.id)?;
        return Err(e.into());
    }
    let device = api.store.device(device.id)?.unwrap_or(device);
    Ok(Response::created(device_json(&device)))
}

/// Modification partielle : seuls les champs présents changent ;
/// `"address": null` retire l'adresse.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicePatch {
    name: Option<String>,
    excluded: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    address: Option<Option<String>>,
}

/// Distingue un champ absent (`None`) d'un champ `null` (`Some(None)`).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

fn update_device(api: &Api, id: &str, bytes: &[u8]) -> Result<Response> {
    let device = find_device(api, id)?;
    let patch: DevicePatch = body(bytes)?;
    // Tout est vérifié avant la première écriture.
    let address = match &patch.address {
        Some(Some(text)) => Some(Some(parse_address(text)?)),
        Some(None) => Some(None),
        None => None,
    };
    if let Some(name) = &patch.name {
        adzero_core::device::validate_name(name).map_err(|e| bad_request(e.to_string()))?;
    }
    if let Some(address) = address {
        api.store.set_device_address(device.id, address)?;
    }
    if let Some(name) = &patch.name {
        api.store.rename_device(device.id, name)?;
    }
    if let Some(excluded) = patch.excluded {
        api.store.set_device_excluded(device.id, excluded)?;
    }
    find_device(api, id).map(|d| Response::ok(device_json(&d)))
}

fn remove_device(api: &Api, id: &str) -> Result<Response> {
    let device = find_device(api, id)?;
    api.store.remove_device(device.id)?;
    Ok(Response::ok(json!({ "removed": device.id.to_string() })))
}

// ---- Historique ------------------------------------------------------------

fn limit(query: &str) -> Result<u32> {
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("limit=") {
            return match value.parse::<u32>() {
                Ok(n) if (1..=MAX_LIMIT).contains(&n) => Ok(n),
                _ => Err(bad_request(format!("limit doit être entre 1 et {MAX_LIMIT}"))),
            };
        }
    }
    Ok(DEFAULT_LIMIT)
}

fn detection_json(id: i64, r: &DetectionRecord) -> Value {
    json!({
        "id": id,
        "at": r.at,
        "kind": r.kind.as_str(),
        "kind_label": r.kind.label(),
        "confidence": r.confidence.percent(),
        "source": r.source.as_str(),
        "platform": r.platform,
        "device": r.device.map(|d| d.to_string()),
        "action": r.decision.action.as_str(),
        "reason": r.decision.reason.as_str(),
        "explanation": r.decision.reason.explain(),
        "outcome": r.outcome.kind().as_str(),
        "measured_seconds": r.outcome.measured().map(|d| d.as_secs()),
        "blocked_host": r.blocked_host,
    })
}

fn detections(api: &Api, query: &str) -> Result<Response> {
    let records = api.store.recent_detections(limit(query)?)?;
    let detections: Vec<Value> = records.iter().map(|(id, r)| detection_json(*id, r)).collect();
    Ok(Response::ok(json!({ "detections": detections })))
}

fn false_positive(api: &Api, id: &str, now: i64) -> Result<Response> {
    let id: i64 = id
        .parse()
        .map_err(|_| bad_request(format!("identifiant de détection invalide : « {id} »")))?;
    let domain = api.store.report_false_positive(id, now)?;
    Ok(Response::ok(
        json!({ "allowlisted": domain.map(|d| d.as_str().to_owned()) }),
    ))
}

fn security_events(api: &Api, query: &str) -> Result<Response> {
    let events: Vec<Value> = api
        .store
        .security_events(limit(query)?)?
        .into_iter()
        .map(|(at, kind, detail)| json!({ "at": at, "kind": kind, "detail": detail }))
        .collect();
    Ok(Response::ok(json!({ "events": events })))
}

// ---- Liste blanche ---------------------------------------------------------

fn allowlist(api: &Api) -> Result<Response> {
    let allowed = api.store.allowed_domains()?;
    let domains: Vec<&str> = allowed.iter().map(Domain::as_str).collect();
    Ok(Response::ok(json!({ "domains": domains })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewAllow {
    domain: String,
}

fn parse_domain(text: &str) -> Result<Domain> {
    Domain::parse(text).map_err(|e| bad_request(format!("« {text} » : {e}")))
}

fn allow(api: &Api, bytes: &[u8], now: i64) -> Result<Response> {
    let new: NewAllow = body(bytes)?;
    let domain = parse_domain(&new.domain)?;
    if domain.label_count() < 2 {
        return Err(bad_request(format!(
            "« {domain} » couvrirait tout un domaine de premier niveau : indiquer un domaine précis"
        )));
    }
    let added = api.store.allow_domain(&domain, now)?;
    let body = json!({ "domain": domain.as_str(), "added": added });
    Ok(if added {
        Response::created(body)
    } else {
        Response::ok(body)
    })
}

fn disallow(api: &Api, domain: &str) -> Result<Response> {
    let domain = parse_domain(domain)?;
    if !api.store.disallow_domain(&domain)? {
        return Err(Response::error(
            404,
            format!("{domain} n'est pas sur la liste blanche"),
        ));
    }
    Ok(Response::ok(json!({ "removed": domain.as_str() })))
}

// ---- Plateformes et compatibilité -----------------------------------------

fn platforms(api: &Api) -> Result<Response> {
    let allowlisted = api.store.allowlisted_platforms()?;
    let platforms: Vec<Value> = api
        .matrix
        .platforms()
        .iter()
        .map(|p| {
            json!({
                "slug": p.slug,
                "name": p.name,
                "category": p.category.as_str(),
                "allowlisted": allowlisted.contains(&p.slug),
            })
        })
        .collect();
    Ok(Response::ok(json!({ "platforms": platforms })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowlisted {
    allowlisted: bool,
}

fn allowlist_platform(api: &Api, slug: &str, bytes: &[u8]) -> Result<Response> {
    if api.matrix.platform(slug).is_none() {
        return Err(Response::error(404, format!("plateforme « {slug} » inconnue")));
    }
    let Allowlisted { allowlisted } = body(bytes)?;
    api.store.set_platform_allowlisted(slug, allowlisted)?;
    Ok(Response::ok(json!({ "slug": slug, "allowlisted": allowlisted })))
}

fn entry_json(e: &Entry) -> Value {
    json!({
        "platform": e.platform,
        "device": e.device.as_str(),
        "status": e.status.as_str(),
        "network_filtering": e.network_filtering.as_str(),
        "ad_detection": e.ad_detection.as_str(),
        "automatic_removal": e.automatic_removal.as_str(),
        "player_control": e.player_control.as_str(),
        "verified": e.verified.as_ref().map(|v| json!({ "date": v.date, "report": v.report })),
        "notes": e.notes,
    })
}

/// Seules les fiches écrites sont renvoyées : une combinaison absente est
/// « non testée », jamais présumée compatible.
fn compatibility(api: &Api) -> Response {
    let entries: Vec<Value> = api.matrix.entries().iter().map(entry_json).collect();
    Response::ok(json!({ "entries": entries, "default_status": "unknown" }))
}

// ---- Listes téléchargées ---------------------------------------------------

fn list_json(s: &ListSource) -> Value {
    json!({
        "name": s.name,
        "url": s.url,
        "category": s.category.as_str(),
        "enabled": s.enabled,
        "rules": s.rules,
        "sha256": s.sha256,
        "created_at": s.created_at,
        "last_checked": s.last_checked,
        "last_updated": s.last_updated,
        "last_error": s.last_error,
        // Retour arrière en vigueur : un choix de l'utilisateur, pas une erreur.
        "rolled_back": s
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with(adzero_storage::LIST_ROLLBACK_NOTE)),
        "signing_key_id": s
            .public_key
            .as_deref()
            .and_then(|k| adzero_security::PublicKey::parse(k).ok())
            .map(|k| k.id()),
        "signed_at": s.signed_at,
    })
}

fn lists(api: &Api) -> Result<Response> {
    let lists: Vec<Value> = api.store.list_sources()?.iter().map(list_json).collect();
    Ok(Response::ok(json!({ "lists": lists })))
}

fn list_source(api: &Api, name: &str) -> Result<ListSource> {
    api.store
        .list_source(name)?
        .ok_or_else(|| Response::error(404, format!("aucune liste « {name} »")))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct UpdateOptions {
    #[serde(default)]
    force: bool,
}

/// Le nom de la liste si `request` est `POST /api/v1/lists/{nom}/update`,
/// reconnu exactement comme dans [`route`].
pub(crate) fn list_update_target<'a>(request: &Request<'a>) -> Option<&'a str> {
    if request.method != "POST" {
        return None;
    }
    let rest = request.path.strip_prefix("/api/v1/")?;
    let segments: Vec<&'a str> = rest.trim_end_matches('/').split('/').collect();
    match segments.as_slice() {
        ["lists", name, "update"] => Some(name),
        _ => None,
    }
}

/// Marque une liste « en cours de mise à jour » ; la marque tombe avec lui.
pub(crate) struct Busy {
    updating: Arc<Mutex<HashSet<String>>>,
    name: String,
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.updating
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.name);
    }
}

/// Une mise à jour de liste préparée sous le verrou de l'API : ce qu'il faut
/// télécharger, sans la base.
pub(crate) struct ListDownload {
    name: String,
    url: String,
    etag: Option<String>,
    signed: bool,
    force: bool,
    fetcher: SharedFetcher,
    _busy: Busy,
}

/// Le résultat d'un téléchargement.
type Fetch = std::result::Result<Fetched, String>;

/// Ce qui a été téléchargé, hors du verrou.
pub(crate) struct Downloaded {
    download: ListDownload,
    list: Option<Fetch>,
    signature: Option<Fetch>,
}

/// Première étape, sous le verrou : la liste existe, les options sont
/// lisibles, aucune autre mise à jour de cette liste n'est en cours.
pub(crate) fn prepare_list_update(api: &Api, name: &str, bytes: &[u8]) -> Result<ListDownload> {
    let source = list_source(api, name)?;
    let UpdateOptions { force } = if bytes.is_empty() {
        UpdateOptions::default()
    } else {
        body(bytes)?
    };
    let Some(dir) = &api.lists else {
        return Err(Response::error(500, "dossier des listes indisponible"));
    };
    if !api
        .updating
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(source.name.clone())
    {
        return Err(Response::error(
            409,
            format!("« {name} » est déjà en cours de mise à jour : patienter"),
        ));
    }
    let busy = Busy {
        updating: api.updating.clone(),
        name: source.name.clone(),
    };
    // Exactement l'étiquette que `update` enverra (version en service, ou
    // version annulée après un retour arrière) : sinon le rejeu échouerait.
    let etag = adzero_update::request_etag(&api.store, dir, &source)?;
    Ok(ListDownload {
        name: source.name,
        url: source.url,
        etag,
        signed: source.public_key.is_some(),
        force,
        fetcher: api.fetcher.clone(),
        _busy: busy,
    })
}

/// Deuxième étape, **sans** le verrou de l'API : la liste et sa signature.
pub(crate) fn download(download: ListDownload) -> Downloaded {
    if check_url(&download.url).is_err() {
        // `update` refusera l'adresse sans rien télécharger.
        return Downloaded {
            download,
            list: None,
            signature: None,
        };
    }
    let list = download.fetcher.fetch(&download.url, download.etag.as_deref());
    let signature = (download.signed && matches!(list, Ok(Fetched::Body { .. })))
        .then(|| download.fetcher.fetch(&signature_url(&download.url), None));
    Downloaded {
        download,
        list: Some(list),
        signature,
    }
}

/// Rejoue pour `update` ce qui a été téléchargé hors du verrou. Une
/// adresse ou une étiquette qui ne correspond plus (la source a changé
/// entre-temps) échoue : la version en service reste.
struct Replay {
    url: String,
    etag: Option<String>,
    list: RefCell<Option<Fetch>>,
    signature: RefCell<Option<Fetch>>,
}

impl Fetcher for Replay {
    fn fetch(&self, url: &str, etag: Option<&str>) -> std::result::Result<Fetched, String> {
        let stored = if url == self.url && etag == self.etag.as_deref() {
            self.list.borrow_mut().take()
        } else if url == signature_url(&self.url) && etag.is_none() {
            self.signature.borrow_mut().take()
        } else {
            None
        };
        stored.unwrap_or_else(|| Err("la liste a changé pendant le téléchargement : réessayer".to_owned()))
    }
}

/// Troisième étape, sous le verrou : valider et installer ce qui a été
/// téléchargé, avec la source telle qu'elle est maintenant.
pub(crate) fn finish_list_update(api: &mut Api, downloaded: Downloaded, now: i64) -> Response {
    let Downloaded {
        download,
        list,
        signature,
    } = downloaded;
    let result = (|| {
        let source = list_source(api, &download.name)?;
        let Some(dir) = &api.lists else {
            return Err(Response::error(500, "dossier des listes indisponible"));
        };
        let replay = Replay {
            url: download.url.clone(),
            etag: download.etag.clone(),
            list: RefCell::new(list),
            signature: RefCell::new(signature),
        };
        let outcome = update(&mut api.store, dir, &replay, &source, download.force, now)?;
        Ok(Response::ok(match outcome {
            UpdateOutcome::Installed {
                rules,
                previous_rules,
                sha256,
            } => {
                json!({ "result": "installed", "rules": rules, "previous_rules": previous_rules, "sha256": sha256 })
            }
            UpdateOutcome::Unchanged => json!({ "result": "unchanged" }),
            UpdateOutcome::Rejected(r) => json!({ "result": "rejected", "reason": r.to_string() }),
            UpdateOutcome::Failed(e) => json!({ "result": "failed", "reason": e }),
        }))
    })();
    // La marque « en cours » tombe une fois la version installée.
    drop(download);
    result.unwrap_or_else(|response| response)
}

/// Les trois étapes d'un coup (traitement sans serveur).
fn update_list(api: &mut Api, name: &str, bytes: &[u8], now: i64) -> Result<Response> {
    let prepared = prepare_list_update(api, name, bytes)?;
    Ok(finish_list_update(api, download(prepared), now))
}

fn rollback_list(api: &mut Api, name: &str, now: i64) -> Result<Response> {
    let source = list_source(api, name)?;
    let Some(dir) = &api.lists else {
        return Err(Response::error(500, "dossier des listes indisponible"));
    };
    match rollback(&mut api.store, dir, &source, now) {
        Ok(Some((rules, sha256))) => Ok(Response::ok(json!({ "rules": rules, "sha256": sha256 }))),
        Ok(None) => Err(Response::error(
            409,
            format!("« {name} » n'a pas de version précédente"),
        )),
        Err(e) => Err(Response::error(500, e.to_string())),
    }
}

// ---- Pause -----------------------------------------------------------------

fn pause_state(api: &Api, now: i64) -> Result<Response> {
    let until = api.store.paused_until(now)?;
    Ok(Response::ok(json!({ "paused": until.is_some(), "until": until })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pause {
    minutes: u32,
}

fn resume(api: &Api, now: i64) -> Result<Response> {
    api.store.resume()?;
    pause_state(api, now)
}

fn pause(api: &Api, bytes: &[u8], now: i64) -> Result<Response> {
    let Pause { minutes } = body(bytes)?;
    if !(1..=MAX_PAUSE_MINUTES).contains(&minutes) {
        return Err(bad_request(format!(
            "la pause dure de 1 à {MAX_PAUSE_MINUTES} minutes"
        )));
    }
    api.store.pause_until(now + i64::from(minutes) * 60)?;
    pause_state(api, now)
}

// ---- Appareils appairés ----------------------------------------------------

fn client_json(c: &ApiClient, caller: Caller) -> Value {
    json!({
        "id": c.id.to_string(),
        "name": c.name,
        "created_at": c.created_at,
        "last_seen": c.last_seen,
        "current": caller == Caller::Client(c.id),
    })
}

fn clients(api: &Api, caller: Caller) -> Result<Response> {
    let clients: Vec<Value> = api
        .store
        .api_clients()?
        .iter()
        .map(|c| client_json(c, caller))
        .collect();
    Ok(Response::ok(json!({ "clients": clients })))
}

fn remove_client(api: &Api, id: &str) -> Result<Response> {
    let id: i64 = id
        .parse()
        .map_err(|_| bad_request(format!("identifiant d'appareil appairé invalide : « {id} »")))?;
    api.store.remove_api_client(id)?;
    Ok(Response::ok(json!({ "removed": id.to_string() })))
}

fn pairing(api: &Api, now: i64) -> Result<Response> {
    let code = new_pairing_code(&api.store, now)?;
    Ok(Response::created(
        json!({ "code": code.code, "expires_at": code.expires_at }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    code: String,
    name: String,
}

/// Échange un code d'appairage contre le jeton d'un nouvel appareil. Sans
/// jeton : c'est la porte d'entrée, gardée par le code (10 minutes, 5 essais).
pub(crate) fn pair(api: &mut Api, bytes: &[u8], now: i64) -> Response {
    let result = (|| {
        let Pair { code, name } = body(bytes)?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
            return Err(bad_request("nom d'appareil : 1 à 64 caractères"));
        }
        if !redeem_pairing_code(&api.store, &code, now)? {
            return Err(Response::error(
                403,
                "code d'appairage invalide ou expiré : en demander un nouveau",
            ));
        }
        let token = random_token();
        let client = api.store.add_api_client(name, &token_hash(&token), now)?;
        Ok(Response::created(json!({
            "token": token,
            "client": client_json(&client, Caller::Client(client.id)),
        })))
    })();
    result.unwrap_or_else(|e| e)
}
