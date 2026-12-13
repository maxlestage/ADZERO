//! Téléchargement des listes.

use std::net::IpAddr;
#[cfg(feature = "http")]
use std::time::Duration;

/// Taille maximale d'une liste téléchargée (32 Mio).
pub const MAX_LIST_BYTES: u64 = 32 * 1024 * 1024;

/// Le résultat d'un téléchargement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// La version en service est à jour (HTTP 304).
    NotModified,
    /// Le contenu, avec son étiquette HTTP s'il y en a une.
    Body {
        /// Le contenu.
        bytes: Vec<u8>,
        /// L'étiquette `ETag`.
        etag: Option<String>,
    },
}

/// Ce qui télécharge une liste ; remplaçable dans les tests.
pub trait Fetcher {
    /// Télécharge `url` ; avec `etag`, demande le contenu seulement s'il a changé.
    fn fetch(&self, url: &str, etag: Option<&str>) -> Result<Fetched, String>;
}

/// Une adresse acceptée : HTTPS, ou HTTP vers la machine elle-même (tests,
/// miroir local).
pub fn check_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") && url.len() > "https://".len() {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://")
        && is_loopback(rest)
    {
        return Ok(());
    }
    Err(format!(
        "« {url} » : une liste se télécharge en HTTPS (HTTP seulement vers la machine elle-même)"
    ))
}

fn is_loopback(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.rsplit_once(':').map_or(authority, |(host, _)| host),
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(feature = "http")]
/// Le téléchargement HTTP(S) : TLS par rustls (aws-lc-rs, échange de clés
/// post-quantique) et les autorités de certification de Mozilla, délai
/// global, taille bornée, gzip.
pub struct HttpFetcher {
    timeout: Duration,
}

#[cfg(feature = "http")]
impl HttpFetcher {
    /// Un téléchargeur avec ce délai global par liste.
    pub fn new(timeout: Duration) -> HttpFetcher {
        HttpFetcher { timeout }
    }
}

#[cfg(feature = "http")]
impl Default for HttpFetcher {
    fn default() -> HttpFetcher {
        HttpFetcher::new(Duration::from_secs(120))
    }
}

#[cfg(feature = "http")]
impl Fetcher for HttpFetcher {
    fn fetch(&self, url: &str, etag: Option<&str>) -> Result<Fetched, String> {
        check_url(url)?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            // Une redirection ne peut pas faire passer de HTTPS à HTTP.
            .https_only(url.starts_with("https://"))
            .user_agent(concat!("adzero/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        let mut request = agent.get(url);
        if let Some(etag) = etag {
            request = request.header("If-None-Match", etag);
        }
        let mut response = request
            .call()
            .map_err(|e| format!("téléchargement impossible : {e}"))?;
        match response.status().as_u16() {
            304 => Ok(Fetched::NotModified),
            200 => {
                let etag = response
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(MAX_LIST_BYTES)
                    .read_to_vec()
                    .map_err(|e| format!("lecture impossible : {e}"))?;
                Ok(Fetched::Body { bytes, etag })
            }
            status => Err(format!("réponse HTTP {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert!(check_url("https://example.org/liste.txt").is_ok());
        assert!(check_url("http://127.0.0.1:8080/liste.txt").is_ok());
        assert!(check_url("http://localhost/l").is_ok());
        assert!(check_url("http://[::1]:80/l").is_ok());
        assert!(check_url("http://example.org/liste.txt").is_err());
        assert!(check_url("http://127.0.0.1.example.org/l").is_err());
        assert!(check_url("ftp://example.org/l").is_err());
        assert!(check_url("https://").is_err());
        assert!(check_url("/etc/hosts").is_err());
    }
}
