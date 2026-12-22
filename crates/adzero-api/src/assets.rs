//! Les fichiers du centre de contrôle, inclus dans le programme.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

/// Un fichier servi.
pub(crate) struct Asset {
    pub(crate) path: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) body: Cow<'static, [u8]>,
}

macro_rules! files {
    ($($path:literal => $file:literal, $type:literal;)*) => {
        &[$(($path, $type, include_bytes!($file) as &[u8])),*]
    };
}

const HTML: &str = "text/html; charset=utf-8";
const PNG: &str = "image/png";

/// Le centre de contrôle et ses images (partagées avec le site public).
const FILES: &[(&str, &str, &[u8])] = files! {
    "/index.html" => "../control/index.html", "text/html; charset=utf-8";
    "/app.css" => "../control/app.css", "text/css; charset=utf-8";
    "/app.js" => "../control/app.js", "text/javascript; charset=utf-8";
    "/sw.js" => "../control/sw.js", "text/javascript; charset=utf-8";
    "/manifest.webmanifest" => "../control/manifest.webmanifest", "application/manifest+json";
    "/icon.svg" => "../../../site/favicon.svg", "image/svg+xml";
    "/icons/apple-touch-icon.png" => "../../../site/icons/apple-touch-icon.png", "image/png";
    "/icons/icon-192.png" => "../../../site/icons/icon-192.png", "image/png";
    "/icons/icon-512.png" => "../../../site/icons/icon-512.png", "image/png";
    "/icons/maskable-512.png" => "../../../site/icons/maskable-512.png", "image/png";
    "/icons/splash-1320x2868.png" => "../../../site/icons/splash-1320x2868.png", "image/png";
    "/icons/splash-1206x2622.png" => "../../../site/icons/splash-1206x2622.png", "image/png";
    "/icons/splash-1290x2796.png" => "../../../site/icons/splash-1290x2796.png", "image/png";
    "/icons/splash-1179x2556.png" => "../../../site/icons/splash-1179x2556.png", "image/png";
    "/icons/splash-1284x2778.png" => "../../../site/icons/splash-1284x2778.png", "image/png";
    "/icons/splash-1170x2532.png" => "../../../site/icons/splash-1170x2532.png", "image/png";
    "/icons/splash-1125x2436.png" => "../../../site/icons/splash-1125x2436.png", "image/png";
    "/icons/splash-1242x2688.png" => "../../../site/icons/splash-1242x2688.png", "image/png";
    "/icons/splash-828x1792.png" => "../../../site/icons/splash-828x1792.png", "image/png";
    "/icons/splash-1242x2208.png" => "../../../site/icons/splash-1242x2208.png", "image/png";
    "/icons/splash-750x1334.png" => "../../../site/icons/splash-750x1334.png", "image/png";
    "/icons/splash-2048x2732.png" => "../../../site/icons/splash-2048x2732.png", "image/png";
    "/icons/splash-1668x2388.png" => "../../../site/icons/splash-1668x2388.png", "image/png";
    "/icons/splash-1640x2360.png" => "../../../site/icons/splash-1640x2360.png", "image/png";
    "/icons/splash-1620x2160.png" => "../../../site/icons/splash-1620x2160.png", "image/png";
    "/icons/splash-1488x2266.png" => "../../../site/icons/splash-1488x2266.png", "image/png";
};

/// La page d'installation (gabarit : `{{NAME}}`, `{{FINGERPRINT}}`, `{{URL}}`).
pub(crate) const SETUP: &str = include_str!("../control/setup.html");

/// Politique de contenu des pages : rien d'extérieur, aucun script en ligne.
pub(crate) const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
    manifest-src 'self'; worker-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";

/// Les fichiers servis.
pub(crate) struct Assets {
    files: Vec<Asset>,
    /// La version des fichiers (`0.13.0-1a2b3c4d5e6f`), aussi nom du cache.
    version: String,
}

/// Les fichiers qu'une page charge sous une adresse propre à la version
/// (`app.js?v=…`) : une page n'est jamais servie avec le script ou le style
/// d'une autre version, même par le service worker d'une version précédente.
const VERSIONED: &[(&str, &str)] = &[("href=\"app.css\"", "app.css"), ("src=\"app.js\"", "app.js")];

impl Assets {
    /// Les fichiers, avec le nom du cache hors ligne tiré de leur contenu :
    /// une nouvelle version d'ADZERO remplace le cache des appareils.
    pub(crate) fn new() -> Assets {
        let mut hasher = Sha256::new();
        for (path, _, body) in FILES {
            hasher.update(path.as_bytes());
            hasher.update(body);
        }
        let digest = hasher.finalize();
        let cache = format!(
            "{}-{}",
            env!("CARGO_PKG_VERSION"),
            digest
                .iter()
                .take(6)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let precache: Vec<String> = FILES
            .iter()
            .filter(|(path, _, _)| !path.contains("splash") && *path != "/sw.js" && *path != "/index.html")
            .map(|(path, _, _)| {
                let name = &path[1..];
                if VERSIONED.iter().any(|(_, file)| *file == name) {
                    format!("\"{name}?v={cache}\"")
                } else {
                    format!("\"{name}\"")
                }
            })
            .collect();
        let files = FILES
            .iter()
            .map(|&(path, content_type, body)| {
                let body = match path {
                    "/sw.js" => Cow::Owned(
                        String::from_utf8_lossy(body)
                            .replace("{{CACHE}}", &cache)
                            .replace("\"{{PRECACHE}}\"", &precache.join(", "))
                            .into_bytes(),
                    ),
                    "/index.html" => Cow::Owned(
                        versioned(&String::from_utf8_lossy(body), &cache)
                            .replace("{{VERSION}}", env!("CARGO_PKG_VERSION"))
                            .into_bytes(),
                    ),
                    _ => Cow::Borrowed(body),
                };
                Asset {
                    path,
                    content_type,
                    body,
                }
            })
            .collect();
        Assets {
            files,
            version: cache,
        }
    }

    /// La page `html` avec les adresses de ses fichiers propres à la version.
    pub(crate) fn versioned(&self, html: &str) -> String {
        versioned(html, &self.version)
    }

    /// Le fichier servi à `path` (`/` est la page principale).
    pub(crate) fn get(&self, path: &str) -> Option<&Asset> {
        let path = if path == "/" { "/index.html" } else { path };
        self.files.iter().find(|a| a.path == path)
    }

    /// Vrai pour une page HTML.
    pub(crate) fn is_html(asset: &Asset) -> bool {
        asset.content_type == HTML
    }

    /// L'icône de l'écran d'accueil (profil iOS).
    pub(crate) fn touch_icon(&self) -> &[u8] {
        self.get("/icons/apple-touch-icon.png")
            .filter(|a| a.content_type == PNG)
            .map_or(&[], |a| &a.body)
    }
}

fn versioned(html: &str, version: &str) -> String {
    VERSIONED.iter().fold(html.to_owned(), |html, (attribute, file)| {
        let (name, _) = attribute.split_once('=').unwrap_or_default();
        html.replace(attribute, &format!("{name}=\"{file}?v={version}\""))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn text(assets: &Assets, path: &str) -> String {
        String::from_utf8(assets.get(path).unwrap().body.to_vec()).unwrap()
    }

    /// Une page est servie avec le script et le style de sa version : le
    /// service worker d'une version précédente ne peut pas les confondre.
    #[test]
    fn page_et_fichiers_de_la_meme_version() {
        let assets = Assets::new();
        let index = text(&assets, "/");
        let script = format!("src=\"app.js?v={}\"", assets.version);
        let style = format!("href=\"app.css?v={}\"", assets.version);
        assert!(index.contains(&script), "{index}");
        assert!(index.contains(&style));
        assert!(!index.contains("src=\"app.js\"") && !index.contains("href=\"app.css\""));
        let setup = assets.versioned(SETUP);
        assert!(setup.contains(&style) && !setup.contains("href=\"app.css\""));

        // Le service worker garde ces mêmes adresses et ne lit que son cache.
        let sw = text(&assets, "/sw.js");
        assert!(sw.contains(&format!("\"app.js?v={}\"", assets.version)), "{sw}");
        assert!(sw.contains(&format!("\"app.css?v={}\"", assets.version)));
        assert!(sw.contains(&format!("adzero-control-{}", assets.version)));
        assert!(
            !sw.contains("caches.match("),
            "le cache d'une autre version ne doit pas être consulté"
        );
    }
}
