# ADZERO

Le moteur universel de détection et de réduction des publicités
audiovisuelles : un moteur Rust commun, des adaptateurs minimaux pour iOS,
iPadOS, tvOS, Android et Android TV, et une passerelle Linux facultative pour
les téléviseurs.

> **État : phase 1, version 0.1.0.** Le cœur du moteur, les règles de
> filtrage, le centre de compatibilité, le stockage local et la commande
> `adzero` sont en place. Le filtrage DNS en service, les applications et la
> détection audiovisuelle viendront dans les phases suivantes
> ([feuille de route](documentation/roadmap.md)).

## Ce qu'ADZERO promet, et ce qu'il ne promet pas

ADZERO neutralise une publicité seulement quand une méthode autorisée le
permet : bloquer une requête publicitaire externe identifiable, ou utiliser
la fonction de saut **officielle** d'un lecteur compatible. Il ne contourne
pas les DRM, ne déchiffre aucun flux, ne collecte aucun identifiant de
plateforme et n'enregistre pas les programmes regardés.

Chaque combinaison plateforme/appareil a sa fiche dans le
[centre de compatibilité](crates/adzero-compatibility/data/compatibility.toml).
Une compatibilité n'y est annoncée qu'après un test documenté : aujourd'hui,
aucune ne l'est encore.

Les règles de sûreté inscrites dans le code sont décrites dans
[les décisions de conception](documentation/decisions.md#d5-règles-de-sûreté-inscrites-dans-le-code).

## Architecture

```
ADZERO CONTROL CENTER        configuration · profils · statistiques · compatibilité
        │
ADZERO CORE (Rust)           détection · classification · décision
        │
NETWORK · VISION · RULES · SYNC
        │
Apple TV · Android TV · iPhone · iPad · Smart TV (via la passerelle)
```

| Crate | Rôle |
|---|---|
| [`adzero-core`](crates/adzero-core) | Types communs, politique de décision, statistiques |
| [`adzero-rules`](crates/adzero-rules) | Listes de filtrage, listes blanches, recherche de domaines |
| [`adzero-compatibility`](crates/adzero-compatibility) | Centre de compatibilité |
| [`adzero-storage`](crates/adzero-storage) | Base locale SQLite |
| [`adzero-cli`](crates/adzero-cli) | Commande `adzero` |

Décisions verrouillées : [documentation/decisions.md](documentation/decisions.md).

## Construire et tester

Rust 1.89 ou plus récent (minimum imposé par rusqlite).

```sh
cargo build --release          # target/release/adzero
cargo test                     # tous les tests
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

## La commande `adzero`

```sh
adzero init                                     # base locale + catalogue des plateformes
adzero status                                   # tableau de bord
adzero device add "Salon" --kind apple-tv       # enregistrer un appareil
adzero device exclude Salon                     # l'exclure de la protection
adzero platform allow youtube                   # liste blanche par plateforme
adzero allow add cdn.example.com                # liste blanche par domaine
adzero rules lint liste.txt                     # lire une liste de filtrage
adzero rules check ads.example.com --list liste.txt
adzero compat --platform netflix --device android-tv
adzero pause 30                                 # désactivation temporaire
adzero history                                  # détections
adzero false-positive 42                        # corriger un blocage injustifié
```

La base est dans `~/.local/share/adzero/adzero.db` (ou `$ADZERO_DB`, ou
`--db FICHIER`).
