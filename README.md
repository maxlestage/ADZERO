# ADZERO

Le moteur universel de détection et de réduction des publicités
audiovisuelles : un moteur Rust commun, des adaptateurs minimaux pour iOS,
iPadOS, tvOS, Android et Android TV, et une passerelle Linux facultative pour
les téléviseurs.

> **État : phases 3, 4, 5, 8 et 9 en cours, version 0.14.0.** Le moteur, les règles,
> le centre de compatibilité, le stockage local, la passerelle DNS
> (`adzero serve`, service systemd), son API et son centre de contrôle HTTPS
> fonctionnent ; les applications iOS/iPadOS et Android/Android TV sont
> construites et testées hors appareil. La détection audiovisuelle viendra
> dans les phases suivantes ([feuille de route](documentation/roadmap.md)).

Site : [maxlestage.github.io/ADZERO](https://maxlestage.github.io/ADZERO/).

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
Apple TV · Android TV · iPhone · iPad · Smart TV (via la passerelle, pas encore essayée)
```

| Crate | Rôle |
|---|---|
| [`adzero-core`](crates/adzero-core) | Types communs, politique de décision, statistiques |
| [`adzero-rules`](crates/adzero-rules) | Listes de filtrage, listes blanches, recherche de domaines |
| [`adzero-compatibility`](crates/adzero-compatibility) | Centre de compatibilité |
| [`adzero-storage`](crates/adzero-storage) | Base locale SQLite |
| [`adzero-dns`](crates/adzero-dns) | Requêtes DNS et réponses de blocage |
| [`adzero-network`](crates/adzero-network) | Serveur DNS filtrant de la passerelle |
| [`adzero-update`](crates/adzero-update) | Mise à jour des listes, validation, retour arrière |
| [`adzero-api`](crates/adzero-api) | API locale HTTP/JSON ([référence](documentation/api.md)) |
| [`adzero-ffi`](crates/adzero-ffi) | Le moteur pour Kotlin et Swift ([guide](documentation/ffi.md)) |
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

## La passerelle DNS

```sh
adzero lists add pubs https://exemple.org/liste-pubs.txt
adzero lists add traqueurs https://exemple.org/liste-traqueurs.txt --category trackers
adzero serve --upstream 192.168.1.1
```

- Les listes téléchargées sont mises à jour au démarrage puis toutes les
  24 heures (`--update-hours`) ; après un échec, nouvel essai 5 minutes
  plus tard, puis à intervalle doublé. Une nouvelle version n'est installée
  que si elle est saine ; sinon la version en service reste. `adzero lists
  rollback NOM` remet la version précédente, et durablement : la version
  annulée n'est pas réinstallée tant que la source la sert. Des fichiers
  locaux peuvent aussi être donnés avec `--ads` et `--trackers`.
- Au démarrage, les listes publiques recommandées
  ([catalogue](documentation/listes.md) : publicités du monde entier et de
  chaque région) sont ajoutées d'office si elles n'ont jamais été proposées ;
  une liste retirée n'est jamais remise. `--catalog 0` (`ADZERO_CATALOG=0`)
  pour s'en passer. Chacun peut ajouter les siennes (hosts, domaines ou
  Adblock), en vérifiant leurs conditions d'utilisation. D'une liste Adblock,
  seules les règles de domaine entier servent.

- Écoute sur le port 53 (UDP et TCP) de toutes les interfaces ; `--listen`
  pour changer. Le port 53 demande les droits d'administration, ou
  `sudo setcap cap_net_bind_service=+ep $(which adzero)`.
- `--upstream` est le résolveur qui répond à tout ce qui n'est pas bloqué :
  le routeur, ou un résolveur de votre choix. ADZERO n'en impose aucun.
- Dans le routeur, indiquer l'adresse de la passerelle comme **DNS
  principal** et garder le routeur comme **DNS secondaire** : si la
  passerelle s'arrête, Internet continue de fonctionner, sans filtrage.
- Pour reconnaître un appareil (exclusion, historique) : réserver son
  adresse dans le routeur, puis `adzero device address Salon 192.168.1.20`.
- Les fichiers de liste modifiés (mise à jour, retour arrière), la liste
  blanche, les appareils et la pause sont relus toutes les 5 secondes : pas
  besoin de redémarrer. Une liste ajoutée, activée ou désactivée n'est
  prise en compte qu'au redémarrage ; une liste supprimée quitte le filtre
  au rechargement suivant des listes, ou au redémarrage.

Installation comme service, par paquet Debian (`amd64`, `arm64`) ou depuis les
sources : [apps/gateway](apps/gateway/README.md).

## Android et Android TV

Une application protège l'appareil seul, sans passerelle, par un VPN local
qui ne voit que les requêtes DNS : [apps/android](apps/android/README.md).

## iPhone et iPad

Une application protège l'appareil seul, par une Network Extension qui ne
voit que les requêtes DNS : [apps/ios](apps/ios/README.md).

## Le centre de contrôle

Une application web installable, servie par la passerelle en HTTPS sur le
réseau local, pensée d'abord pour l'iPhone : état, pause, statistiques,
historique et déblocage, appareils, liste blanche, plateformes, listes.

```sh
adzero serve --upstream 192.168.1.1 --control 192.168.1.10   # adresse de la passerelle
# Sur l'iPhone, une fois : ouvrir http://192.168.1.10:8443/ dans Safari et suivre la page.
adzero api pair                                              # code d'appairage (10 min)
```

La passerelle crée sa propre autorité de certification, limitée aux
adresses du réseau local ; chaque appareil appairé a son jeton, révocable.
L'API seule, en local : `adzero api token` puis
`adzero serve ... --api 127.0.0.1:8053`. Sécurité et points d'accès :
[documentation/api.md](documentation/api.md).

La base est dans `~/.local/share/adzero/adzero.db` (ou `$ADZERO_DB`, ou
`--db FICHIER`).
