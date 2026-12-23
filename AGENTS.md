# AGENTS.md : travailler sur ADZERO avec un agent de code

## Construire et tester

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Tout ce que la CI exécute doit passer avant de terminer.

## Où sont les choses

| Chemin | Quoi |
|---|---|
| `crates/adzero-core` | types, `decide` (politique de décision), statistiques ; aucune entrée/sortie |
| `crates/adzero-rules` | `Domain`, `parse_list`, `RuleSet` |
| `crates/adzero-compatibility` | `Matrix` ; référentiel dans `data/compatibility.toml` |
| `crates/adzero-storage` | `Store` (SQLite) ; schéma dans `migrations/` |
| `crates/adzero-dns` | lecture des requêtes DNS, réponses de blocage, paquets IP/UDP du tunnel (`tunnel`), requêtes et réponses PTR (`reverse`) ; aucune entrée/sortie |
| `crates/adzero-network` | `Filter` (décision par requête), `Server` (UDP/TCP), `Maintenance` (lots, rechargement), `discovery` (appareils du réseau : journal des clients, table ARP, noms par DNS inverse), `doctor` (diagnostic) ; tests avec vraies sockets |
| `crates/adzero-update` | `update`, `rollback`, `validate`, `ListDir`, listes signées ; catalogue des listes recommandées (`catalog.toml`, `add_catalog`) ; `release` (mise à jour signée du logiciel) ; tests contre un serveur HTTP local |
| `crates/adzero-security` | signatures minisign (Ed25519) : `PublicKey`, `SecretKey`, `verify` ; tests d'interopérabilité avec l'outil `minisign` ; guide dans `documentation/signatures.md` |
| `crates/adzero-api` | `Api::handle` (sans réseau, testable) ; `http` (serveur HTTP/1.1 minimal, TLS rustls) ; `serve` (local) et `serve_control` (HTTPS, réseau local) ; `certs` (autorité limitée au réseau local, profil iOS) ; centre de contrôle dans `control/` (inclus dans le binaire) ; tests Rust et `tests/control-ui.js` (Playwright, vraie passerelle) ; référence dans `documentation/api.md` |
| `crates/adzero-ffi` | `Engine` exporté par UniFFI (refus RST du DNS sur TCP dans `tcp`) ; tests Rust, Kotlin (`tests/run-kotlin.sh`) et Swift (`tests/run-swift.sh`) ; guide dans `documentation/ffi.md` |
| `crates/adzero-cli` | la commande `adzero` ; tests dans `tests/cli.rs` (vrai binaire) |
| `apps/gateway` | service systemd, mise à jour automatique (`adzero-upgrade.timer`), configuration, paquet Debian (`debian/build.sh`), testés sous systemd par la CI (mise à jour comprise) |
| `apps/android` | application Android et Android TV (`VpnService` DNS seul, Gradle, sans AndroidX) ; aucune décision en Kotlin |
| `apps/ios` | application iOS et iPadOS (Network Extension DNS seul) : projet XcodeGen (`generate.sh`), `AdzeroKit` (paquet Swift testé par `swift test`) ; aucune décision en Swift |
| `site/` | site public en PWA (HTML, CSS, un script et un service worker, aucune ressource extérieure ; pied de page commun dans `pied.html`), publié sur GitHub Pages par `.github/workflows/pages.yml` ; `site/build.sh` le construit et le vérifie, `site/test.js` l'essaie dans Chromium |
| `design/` | `render.js` : génère les icônes, écrans de démarrage, carte de partage et captures (Playwright) |
| `fuzz/` | fuzzing (cargo-fuzz) des entrées venues du réseau : DNS, tunnel, listes, HTTP, moteur mobile ; graines dans `seeds/` ; voir `fuzz/README.md` |
| `keys/` | clés **publiques** seulement (`adzero.pub`) |
| `deny.toml` | audit des dépendances (cargo-deny) : failles connues, licences, sources ; `.github/workflows/audit.yml` |
| `licenses/` | mentions des composants tiers, générées par `licenses/generate.sh` (cargo-about) ; la CI vérifie qu'elles sont à jour |
| `documentation/` | décisions verrouillées, feuille de route, guide de l'utilisateur (`guide.md`) |

## Règles

- **Sûreté d'abord.** Lire `documentation/decisions.md` (D5) avant de toucher
  à `decide`, `RuleSet`, `Matrix` ou `Store::record`. Chaque règle de sûreté a
  un test de non-régression : ne jamais l'affaiblir pour faire passer un test.
- **Rien n'est promis sans test.** Une fiche de compatibilité ne passe à
  `compatible`/`partial`, ou une capacité à `available`, qu'avec un rapport
  de test (`verified`).
- **Aucune donnée de visionnage.** Ne jamais ajouter de titre, d'URL de
  contenu ou de capture à une détection ou à la base.
- **Schéma.** Une modification de la base = une nouvelle migration
  `migrations/000N_*.sql` ajoutée à `MIGRATIONS` ; ne jamais modifier une
  migration publiée.
- **Slugs stables.** Les slugs de `slug_enum!` sont stockés et échangés : en
  ajouter, ne jamais en renommer.
- **Textes en français** pour l'utilisateur ; identifiants de code en anglais.
- **Fail-open dans le réseau.** Ce qui n'est pas compris est transmis ; le
  chemin d'une réponse DNS n'attend jamais la base ni un verrou contesté.
  `tests/budget.rs` garde le budget de latence.
- **API.** En clair seulement en local (`serve`) ; sur le réseau, HTTPS
  seulement (`serve_control`), adresses privées seulement, autorité limitée
  au réseau local par sa contrainte de noms. Jeton obligatoire (principal ou
  par appareil appairé), pas de CORS, pas de script en ligne dans le centre
  de contrôle (CSP). Ne pas assouplir. Un nouveau point d'accès est
  documenté dans `documentation/api.md`.
- **FFI.** Les noms exportés (types, méthodes, champs) sont l'interface des
  applications : en ajouter, ne pas les renommer. Pas de champ `message` dans
  une erreur exportée (conflit avec `Throwable.message` en Kotlin).
- Pas de `unsafe` (interdit par les lints du workspace).
- **Signatures.** Format minisign préhaché seulement ; une version signée
  plus tôt que celle en service est refusée. Aucune clé secrète dans le
  dépôt (secret `ADZERO_SIGNING_KEY`, lu par le seul workflow Publication,
  qui ne signe que les paquets essayés par la CI ; la CI signe avec une clé
  jetable) ; la clé de `crates/adzero-security/tests/fixtures` ne sert
  qu'aux essais.
- **Appareils du réseau.** On ne garde d'un client que son adresse (réseau
  local seulement), son nombre de requêtes, son adresse matérielle et le nom
  donné par le routeur : jamais ce qu'il demande. Journal borné en mémoire
  comme en base.
- **Catalogue.** Une liste n'entre dans `catalog.toml` qu'après avoir été
  téléchargée et lue (`adzero rules lint`) : il lui faut des règles de
  domaine entier. Profil `mobile` : rester vers 100 000 domaines au total.
  Une liste retirée par l'utilisateur n'est jamais remise.
- **Mises à jour du logiciel.** Manifeste et paquet signés, version
  strictement plus récente, sinon rien n'est installé. Pas de clé publique
  dans le paquet : mise à jour inactive, jamais « sans vérification ».
- **Entrées du réseau.** Tout analyseur d'octets venus de l'extérieur a sa
  cible de fuzzing (`fuzz/`) ; une nouvelle dépendance passe `cargo deny check`.
