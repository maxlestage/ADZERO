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
| `crates/adzero-dns` | lecture des requêtes DNS, réponses de blocage, paquets IP/UDP du tunnel (`tunnel`) ; aucune entrée/sortie |
| `crates/adzero-network` | `Filter` (décision par requête), `Server` (UDP/TCP), `Maintenance` (lots, rechargement) ; tests avec vraies sockets |
| `crates/adzero-update` | `update`, `rollback`, `validate`, `ListDir` ; tests contre un serveur HTTP local |
| `crates/adzero-api` | `Api::handle` (sans réseau, testable), `serve` (tiny_http, local seulement) ; référence dans `documentation/api.md` |
| `crates/adzero-ffi` | `Engine` exporté par UniFFI ; tests Rust, Kotlin (`tests/run-kotlin.sh`) et Swift (`tests/run-swift.sh`) ; guide dans `documentation/ffi.md` |
| `crates/adzero-cli` | la commande `adzero` ; tests dans `tests/cli.rs` (vrai binaire) |
| `apps/gateway` | service systemd, configuration, paquet Debian (`debian/build.sh`), testés sous systemd par la CI |
| `apps/android` | application Android et Android TV (`VpnService` DNS seul, Gradle, sans AndroidX) ; aucune décision en Kotlin |
| `site/` | site public (HTML et CSS statiques, sans script ni ressource extérieure), publié sur GitHub Pages par `.github/workflows/pages.yml` ; `site/build.sh` le construit et le vérifie |
| `licenses/` | mentions des composants tiers, générées par `licenses/generate.sh` (cargo-about) ; la CI vérifie qu'elles sont à jour |
| `documentation/` | décisions verrouillées, feuille de route |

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
- **API locale.** Écoute locale seulement, jeton obligatoire, pas de CORS :
  ne pas assouplir avant le TLS du Control Center. Un nouveau point d'accès
  est documenté dans `documentation/api.md`.
- **FFI.** Les noms exportés (types, méthodes, champs) sont l'interface des
  applications : en ajouter, ne pas les renommer. Pas de champ `message` dans
  une erreur exportée (conflit avec `Throwable.message` en Kotlin).
- Pas de `unsafe` (interdit par les lints du workspace).
