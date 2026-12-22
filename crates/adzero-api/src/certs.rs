//! Certificats du centre de contrôle.
//!
//! Chaque passerelle crée sa propre autorité (clé ECDSA P-256, gardée dans
//! son dossier de données, lisible par elle seule). L'autorité est **limitée
//! au réseau local** par une contrainte de noms critique (RFC 5280) : elle ne
//! peut garantir que des adresses privées (`10/8`, `172.16/12`,
//! `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`) et des noms en
//! `.local` ou `.home.arpa`. Même volée, sa clé ne permettrait pas d'usurper
//! un site public auprès d'un appareil qui lui fait confiance.
//!
//! L'autorité ne sert qu'à l'authentification de serveurs TLS : son
//! certificat porte l'usage étendu `serverAuth` seul, et sa contrainte de
//! noms n'admet aucune adresse de courriel réelle (sous-arbre `rfc822Name`
//! « invalid »). Un certificat de courriel (S/MIME) émis avec sa clé est donc
//! refusé (contrainte de noms). L'usage étendu ne restreint la chaîne que
//! chez les vérificateurs qui l'appliquent aux autorités : OpenSSL le fait
//! pour TLS, mais pas pour la signature de logiciel (OpenSSL 3.2 et plus
//! récents l'acceptent). Sur iPhone et iPad, une autorité installée par
//! profil n'est approuvée que pour TLS, jamais pour signer une application.
//! Une autorité créée
//! par une version précédente d'ADZERO n'a pas ces deux protections : elle
//! reste en service (les appareils qui lui font confiance la gardent) ; la
//! recréer (effacer son dossier, puis réinstaller le profil sur chaque
//! appareil) les lui donne.
//!
//! Le certificat du serveur est émis au démarrage pour l'adresse d'écoute
//! (et `<nom de la machine>.local`), pour 90 jours ; il est renouvelé tout
//! seul, en mémoire, après 60 jours. Sa clé n'est jamais écrite sur disque.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Une erreur de certificat.
pub type CertError = Box<dyn std::error::Error + Send + Sync>;

const DAY: i64 = 24 * 3600;
/// Durée de l'autorité : 10 ans.
const CA_LIFETIME: i64 = 3650 * DAY;
/// Durée du certificat du serveur (Apple : 825 jours au plus).
pub(crate) const SERVER_LIFETIME: i64 = 90 * DAY;
/// Âge auquel le certificat du serveur est renouvelé.
pub(crate) const SERVER_RENEW_AFTER: i64 = 60 * DAY;

const KEY_FILE: &str = "ca-key.pem";
const CERT_FILE: &str = "ca.pem";

/// Vrai pour une adresse du réseau local que l'autorité peut garantir :
/// privée IPv4, lien local, ULA IPv6.
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Les sous-réseaux et domaines que l'autorité peut garantir.
fn permitted() -> Vec<GeneralSubtree> {
    vec![
        GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([10, 0, 0, 0], 8)),
        GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([172, 16, 0, 0], 12)),
        GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([192, 168, 0, 0], 16)),
        GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([169, 254, 0, 0], 16)),
        GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(
            [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            7,
        )),
        GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            10,
        )),
        GeneralSubtree::DnsName("local".to_owned()),
        GeneralSubtree::DnsName("home.arpa".to_owned()),
        // Aucune adresse de courriel réelle : le domaine `invalid` est
        // réservé (RFC 2606). Sans ce sous-arbre, les adresses de courriel ne
        // seraient pas contraintes du tout (RFC 5280, 4.2.1.10).
        GeneralSubtree::Rfc822Name("invalid".to_owned()),
    ]
}

fn date(unix: i64) -> Result<OffsetDateTime, CertError> {
    Ok(OffsetDateTime::from_unix_timestamp(unix)?)
}

fn serial() -> Result<SerialNumber, CertError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("source aléatoire : {e}"))?;
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// L'autorité de certification d'une passerelle.
pub struct Authority {
    key: KeyPair,
    name: DistinguishedName,
    cert_der: Vec<u8>,
    cert_pem: String,
    dir: PathBuf,
}

impl Authority {
    /// Charge l'autorité du dossier `dir`, ou la crée (date `now`).
    pub fn load_or_create(dir: &Path, now: i64) -> Result<Authority, CertError> {
        let key_path = dir.join(KEY_FILE);
        let cert_path = dir.join(CERT_FILE);
        if key_path.exists() && cert_path.exists() {
            let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?)?;
            let cert_pem = fs::read_to_string(&cert_path)?;
            let cert_der = pem_der(&cert_pem).ok_or("certificat de l'autorité illisible")?;
            return Ok(Authority {
                name: name_for(&key),
                key,
                cert_der,
                cert_pem,
                dir: dir.to_owned(),
            });
        }
        create_private_dir(dir)?;
        let key = KeyPair::generate()?;
        let name = name_for(&key);
        let mut params = CertificateParams::default();
        params.distinguished_name = name.clone();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        // Authentification de serveurs TLS seulement, pour toute la chaîne.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: permitted(),
            excluded_subtrees: Vec::new(),
        });
        params.not_before = date(now - DAY)?;
        params.not_after = date(now + CA_LIFETIME)?;
        params.serial_number = Some(serial()?);
        let cert = params.self_signed(&key)?;
        write_private(&key_path, key.serialize_pem().as_bytes())?;
        write_private(&cert_path, cert.pem().as_bytes())?;
        Ok(Authority {
            key,
            name,
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            dir: dir.to_owned(),
        })
    }

    /// Le dossier de l'autorité.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Le certificat de l'autorité (DER), à installer sur les appareils.
    pub fn der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Le certificat de l'autorité (PEM).
    pub fn pem(&self) -> &str {
        &self.cert_pem
    }

    /// Le nom affiché de l'autorité (« ADZERO passerelle 1a2b3c4d »).
    pub fn common_name(&self) -> String {
        match self.name.get(&DnType::CommonName) {
            Some(rcgen::DnValue::Utf8String(s)) => s.clone(),
            _ => "ADZERO".to_owned(),
        }
    }

    /// L'empreinte SHA-256 du certificat, comme iOS l'affiche (« AB CD … »).
    pub fn fingerprint(&self) -> String {
        Sha256::digest(&self.cert_der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Émet un certificat de serveur pour `ip` (et `host`, un nom en
    /// `.local`), valable 90 jours à partir de `now`.
    pub fn issue_server(
        &self,
        ip: IpAddr,
        host: Option<&str>,
        now: i64,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), CertError> {
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, ip.to_string());
        params.distinguished_name = name;
        params.subject_alt_names = vec![SanType::IpAddress(ip)];
        if let Some(host) = host {
            params.subject_alt_names.push(SanType::DnsName(host.try_into()?));
        }
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = date(now - 3600)?;
        params.not_after = date(now + SERVER_LIFETIME)?;
        params.serial_number = Some(serial()?);
        let key = KeyPair::generate()?;
        let issuer = Issuer::new(self.issuer_params(), &self.key);
        let cert = params.signed_by(&key, &issuer)?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((vec![cert.der().clone()], key_der))
    }

    fn issuer_params(&self) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = self.name.clone();
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
    }

    /// Un profil de configuration Apple (`.mobileconfig`) qui installe
    /// l'autorité et, si `web_clip` est donné, l'icône du centre de contrôle
    /// sur l'écran d'accueil (adresse, icône PNG).
    pub fn mobileconfig(&self, web_clip: Option<(&str, &[u8])>) -> String {
        let id = &hex(&Sha256::digest(&self.cert_der))[..16];
        let uuid = |label: &str| {
            let h = hex(&Sha256::digest(
                [self.cert_der.as_slice(), label.as_bytes()].concat(),
            ));
            format!(
                "{}-{}-5{}-a{}-{}",
                &h[0..8],
                &h[8..12],
                &h[13..16],
                &h[17..20],
                &h[20..32]
            )
            .to_uppercase()
        };
        let name = xml_escape(&self.common_name());
        let cert = base64_lines(&self.cert_der);
        let mut payloads = format!(
            "\t\t<dict>
\t\t\t<key>PayloadCertificateFileName</key>
\t\t\t<string>adzero-ca.cer</string>
\t\t\t<key>PayloadContent</key>
\t\t\t<data>
{cert}
\t\t\t</data>
\t\t\t<key>PayloadDescription</key>
\t\t\t<string>Autorité de ta passerelle ADZERO, limitée aux adresses de ton réseau local.</string>
\t\t\t<key>PayloadDisplayName</key>
\t\t\t<string>{name}</string>
\t\t\t<key>PayloadIdentifier</key>
\t\t\t<string>adzero.control.{id}.ca</string>
\t\t\t<key>PayloadType</key>
\t\t\t<string>com.apple.security.root</string>
\t\t\t<key>PayloadUUID</key>
\t\t\t<string>{}</string>
\t\t\t<key>PayloadVersion</key>
\t\t\t<integer>1</integer>
\t\t</dict>
",
            uuid("ca")
        );
        if let Some((url, icon)) = web_clip {
            payloads.push_str(&format!(
                "\t\t<dict>
\t\t\t<key>FullScreen</key>
\t\t\t<true/>
\t\t\t<key>Icon</key>
\t\t\t<data>
{}
\t\t\t</data>
\t\t\t<key>IsRemovable</key>
\t\t\t<true/>
\t\t\t<key>Label</key>
\t\t\t<string>ADZERO</string>
\t\t\t<key>PayloadDisplayName</key>
\t\t\t<string>Centre de contrôle ADZERO</string>
\t\t\t<key>PayloadIdentifier</key>
\t\t\t<string>adzero.control.{id}.webclip</string>
\t\t\t<key>PayloadType</key>
\t\t\t<string>com.apple.webClip.managed</string>
\t\t\t<key>PayloadUUID</key>
\t\t\t<string>{}</string>
\t\t\t<key>PayloadVersion</key>
\t\t\t<integer>1</integer>
\t\t\t<key>Precomposed</key>
\t\t\t<true/>
\t\t\t<key>URL</key>
\t\t\t<string>{}</string>
\t\t</dict>
",
                base64_lines(icon),
                uuid("webclip"),
                xml_escape(url)
            ));
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
\t<key>PayloadContent</key>
\t<array>
{payloads}\t</array>
\t<key>PayloadDescription</key>
\t<string>Permet d'ouvrir le centre de contrôle de ta passerelle ADZERO en HTTPS. L'autorité installée ne vaut que pour les adresses de ton réseau local.</string>
\t<key>PayloadDisplayName</key>
\t<string>ADZERO — centre de contrôle</string>
\t<key>PayloadIdentifier</key>
\t<string>adzero.control.{id}</string>
\t<key>PayloadOrganization</key>
\t<string>ADZERO</string>
\t<key>PayloadRemovalDisallowed</key>
\t<false/>
\t<key>PayloadType</key>
\t<string>Configuration</string>
\t<key>PayloadUUID</key>
\t<string>{}</string>
\t<key>PayloadVersion</key>
\t<integer>1</integer>
</dict>
</plist>
",
            uuid("profile")
        )
    }
}

/// Le nom de l'autorité, tiré de sa clé : le même à chaque chargement.
fn name_for(key: &KeyPair) -> DistinguishedName {
    let id = &hex(&Sha256::digest(key.public_key_raw()))[..8];
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, format!("ADZERO passerelle {id}"));
    name.push(DnType::OrganizationName, "ADZERO");
    name
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    base64_decode(body.trim())
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

/// Écrit un fichier lisible par son seul propriétaire, sans état
/// intermédiaire visible (fichier temporaire puis renommage).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 standard.
pub(crate) fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn base64_lines(bytes: &[u8]) -> String {
    base64(bytes)
        .as_bytes()
        .chunks(64)
        .map(|line| format!("\t\t\t{}", String::from_utf8_lossy(line)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes().filter(|&c| c != b'=') {
        let v = B64.iter().position(|&b| b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn base64_aller_retour() {
        for n in 0..10 {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base64_decode(&base64(&bytes)).as_deref(), Some(bytes.as_slice()));
        }
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    /// Les octets DER de `needle` sont-ils dans `der` ?
    fn has(der: &[u8], needle: &[u8]) -> bool {
        der.windows(needle.len()).any(|w| w == needle)
    }

    /// L'autorité porte l'usage étendu `serverAuth` seul et une contrainte de
    /// noms sans adresse de courriel réelle.
    #[test]
    fn autorite_reservee_aux_serveurs_tls() {
        let dir = std::env::temp_dir().join(format!("adzero-certs-{}-eku", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let authority = Authority::load_or_create(&dir, 1_800_000_000).unwrap();
        let der = authority.der();
        // Usage étendu (2.5.29.37) : serverAuth (1.3.6.1.5.5.7.3.1) et rien d'autre.
        assert!(has(der, &[0x06, 0x03, 0x55, 0x1d, 0x25]), "usage étendu absent");
        assert!(has(
            der,
            &[
                0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01
            ]
        ));
        for other in [3u8, 4, 2, 8] {
            // codeSigning, emailProtection, clientAuth, timeStamping
            assert!(!has(
                der,
                &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, other]
            ));
        }
        // Contrainte de noms : sous-arbre rfc822Name ([1] IA5String) « invalid ».
        assert!(
            has(der, b"\x81\x07invalid"),
            "adresses de courriel non contraintes"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// La page d'installation décrit exactement la contrainte signée.
    #[test]
    fn page_d_installation_fidele_a_la_contrainte() {
        let labels = [
            "10.x.x.x",
            "172.16 à 31.x.x",
            "192.168.x.x",
            "169.254.x.x",
            "fc00::/7",
            "fe80::/10",
            ".local",
            ".home.arpa",
        ];
        let addresses = permitted()
            .iter()
            .filter(|s| !matches!(s, GeneralSubtree::Rfc822Name(_)))
            .count();
        assert_eq!(addresses, labels.len(), "page d'installation à mettre à jour");
        for label in labels {
            assert!(crate::assets::SETUP.contains(label), "{label} absent de la page");
        }
        assert!(!crate::assets::SETUP.contains("fd00::/8"));
    }

    #[test]
    fn adresses_locales() {
        for ip in [
            "192.168.1.10",
            "10.0.0.2",
            "172.20.1.1",
            "169.254.3.4",
            "fd12::1",
            "fe80::1",
        ] {
            assert!(is_local_network(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "127.0.0.1",
            "0.0.0.0",
            "172.32.0.1",
            "2001:db8::1",
            "::1",
            "100.64.0.1",
        ] {
            assert!(!is_local_network(ip.parse().unwrap()), "{ip}");
        }
    }
}
