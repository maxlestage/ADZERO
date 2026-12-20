# Feuille de route

ADZERO a deux chantiers distincts :

- **ADZERO réseau** — le filtrage DNS des publicités et des traqueurs, sur
  la passerelle et dans les applications : bien avancé (phases 1 à 5, 8, 9).
- **ADZERO audiovisuel** — reconnaître les publicités pendant la lecture
  et les neutraliser quand c'est permis : le grand chantier qui reste
  (phases 6 et 7).

Les crates sont ajoutées au moment de leur phase, pas avant : une crate vide
n'apporte rien et chaque crate doit être indépendante, testée et documentée.

## Ce qu'ADZERO peut faire, selon la publicité

ADZERO ne promet pas une suppression universelle : il identifie, plateforme
par plateforme, ce qui peut réellement être neutralisé, et ne fait rien
d'autre (D5).

| Type de publicité | Ce qu'ADZERO fait | Où |
|---|---|---|
| Servie par un domaine publicitaire (bannières, publicités d'applications, régies, traqueurs) | **bloquée** par le DNS | livré : passerelle, VPN local Android, Network Extension iOS |
| Intégrée au flux vidéo, insérée côté serveur (SSAI) | **jamais bloquée** par le réseau (ses segments arrivent avec ceux du programme : la bloquer couperait le film) ; reconnue et comptée pour information | phase 6 |
| Avec une fonction de saut officielle du lecteur | **sautée** par cette fonction, seulement si le lecteur l'autorise et après un test documenté | phases 6 et 8 (adaptateurs) |
| Intégrée à une application de téléviseur | dépend de l'application : fiche par plateforme dans le centre de compatibilité, rien d'annoncé sans test | phase 6, centre de compatibilité |

## Phases

| Phase | Contenu | État |
|---|---|---|
| 1. ADZERO CORE | Architecture Rust, types, décision, configuration, stockage | **Livrée (0.1.0)** |
| 2. ADZERO NETWORK | Résolveur DNS filtrant, listes, anti-traqueurs, exceptions par appareil | **Livrée** (0.2.0 ; mises à jour des listes 0.3.0 ; catalogue de tous les pays 0.11.0) |
| 3. ADZERO GATEWAY | Passerelle Linux, appareils du réseau, interface d'administration | Service systemd et API locale (0.4.0), paquets Debian (0.5.0), appareils du réseau découverts et déclarés d'un geste (0.12.0), diagnostic `adzero doctor` (0.13.0) ; mesures sur le matériel de référence à faire |
| 4. ADZERO ANDROID | Android et Android TV, `VpnService`, mode VPN permanent | Moteur lié à Kotlin (0.6.0), application `VpnService` (0.7.0), catalogue ajouté d'office (0.11.0) ; **essais sur appareils réels à faire** |
| 5. ADZERO APPLE | iPhone, iPad, Apple TV, Network Extension autorisées | Moteur lié à Swift, XCFramework iOS (0.6.0), application iOS et iPadOS avec Network Extension (0.8.0) ; **essais sur appareils réels et tvOS à faire** |
| 6. ADZERO DETECTOR | Détection et classification des événements publicitaires accessibles ; adaptateurs par plateforme | À faire |
| 7. ADZERO AI | Modèles locaux : classification, réduction des faux positifs | À faire |
| 8. ADZERO CONTROL CENTER | Tableau de bord, gestion centralisée, synchronisation | Centre de contrôle web installable, HTTPS sur le réseau local, appareils appairés (0.8.0) ; appareils vus sur le réseau (0.12.0) ; tableau de bord multi-appareils et synchronisation avec les applications à faire |
| 9. ADZERO SECURITY | Audit, mises à jour signées, charge, stabilité 72 h | Audit des dépendances et fuzzing (0.9.0), listes et paquets signés (0.10.0), mise à jour automatique et signée de la passerelle (0.11.0) ; création de la clé d'ADZERO et 72 h sur la passerelle de référence à faire |
| 10. ADZERO RELEASE | Documentation, publication, abonnements, assistance | Commencée : diagnostic et guide de l'utilisateur (0.13.0) ; première publication signée, magasins d'applications, abonnements à faire |

## Priorités

Ordre de travail retenu, du plus urgent au moins urgent. Chaque point dit
ce qui existe déjà.

### Critique

1. **Essais sur appareils physiques** (phases 3 à 5). Tout est aujourd'hui
   testé hors appareil (JVM, simulateur, émulation `arm64`, Chromium au
   format iPhone). À faire : Android 7 à 16 et Android TV (VPN permanent,
   bascule Wi-Fi/données, IPv6, mémoire, batterie) ; iPhone et iPad
   (mémoire de la Network Extension) ; Apple TV ; téléviseurs Tizen et webOS
   derrière la passerelle ; Raspberry Pi pour les mesures du §11 et les
   72 h. Puis un banc d'essai automatisé (appareils réels pilotés par la CI).
2. **Détection audiovisuelle** (phase 6, `adzero-detector`). Reconnaître
   pendant la lecture les événements publicitaires **accessibles** : balises
   publicitaires interrogées pendant un programme (signal réseau déjà vu par
   la passerelle), métadonnées des sessions média exposées par le système
   (Android `MediaSession`, avec l'accord de l'utilisateur), API officielles
   des lecteurs. Jamais d'interception TLS, jamais de lecture d'un flux
   déchiffré.
3. **Classification des publicités** (phases 6-7, `adzero-classifier`) :
   régie réseau, pré-roll, insertion dans le flux, parrainage ; chaque
   détection porte sa confiance, et rien n'est fait sous 95 % (D5 n° 1).

### Haute

4. **Adaptateurs par plateforme** (phase 6) : utiliser le saut officiel d'un
   lecteur quand il existe, plateforme par plateforme, seulement après une
   fiche de compatibilité testée (D5 n° 6). Existe : le référentiel de
   compatibilité et l'action `OfficialSkip` ; aucune fiche n'est encore
   vérifiée.
5. **Faux positifs repérés automatiquement** (phase 7, IA locale) : relier un
   blocage à une panne qui suit (site ou application qui ne charge plus) et
   proposer le déblocage. Existe : signalement manuel d'un faux positif
   (historique, centre de contrôle, applications).
6. **Diagnostic automatique des incompatibilités** (phases 3 et 10).
   Livré en 0.13.0 : `adzero doctor` (horloge, résolveur amont, passerelle
   qui répond, listes, routeur réglé, mises à jour) et sa carte dans le
   centre de contrôle. Ensuite : diagnostic par plateforme et par appareil.
7. **Tableau de bord multi-appareils** (phase 8, `adzero-sync`) : la
   passerelle et les applications d'un même foyer dans un seul tableau de
   bord ; synchronisation facultative et chiffrée, sans cloud obligatoire
   (D1). Existe : appareils déclarés et vus sur le réseau, centre de
   contrôle appairé.
8. **Historique des neutralisations vérifiées** (phases 6 et 8) : chaque
   neutralisation avec son action, sa confiance et le temps économisé
   **mesuré** (D5 n° 7). Existe : historique des blocages, faux positifs,
   statistiques agrégées.

### Moyenne

9. **Protection familiale** : listes facultatives (contenus pour adultes,
   jeux d'argent) dans le catalogue, désactivées par défaut, par appareil.
10. **Profils personnalisés** : un profil de filtrage par appareil (le champ
    `profile` existe déjà dans la base).
11. **Économie de batterie** (téléphones) : listes mises à jour seulement en
    Wi-Fi ou en charge, maintenance plus espacée écran éteint.

### Publication (phase 10)

12. Créer la clé de signature d'ADZERO et publier la première version signée
    (voir [signatures](signatures.md) et [mises à jour](mises-a-jour.md)).
13. Guide de l'utilisateur ([guide](guide.md), 0.13.0), puis App Store et
    Google Play.
14. Abonnements : modèle à décider (le cahier des charges n'impose aucun
    compte ni aucun cloud pour la protection de base).

## Ce qui ne sera pas fait

Inscrit dans le code (D5) et rappelé ici : pas de contournement de DRM, pas
de déchiffrement de flux, pas de collecte d'identifiants de plateformes, pas
de modification cachée d'applications tierces, pas de coupure d'une vidéo
légitime, pas d'enregistrement de ce qui est regardé, pas de compatibilité
annoncée sans test.

## Architecture cible

| Couche | Composants | État |
|---|---|---|
| Centre de contrôle | gestion, statistiques, compatibilité, profils | livré en partie (`adzero-api`, `control/`) |
| Cœur (Rust) | décision, règles, confiance | livré (`adzero-core`, `adzero-rules`, `adzero-compatibility`, `adzero-storage`) |
| Réseau | DNS et filtrage, mises à jour, appareils du réseau | livré (`adzero-dns`, `adzero-network`, `adzero-update`) |
| Détection | événements publicitaires accessibles | à faire (`adzero-detector`) |
| Intelligence locale | classification, faux positifs, analyse visuelle et sonore locales | à faire (`adzero-classifier`, `adzero-vision`, `adzero-audio`) |
| Sécurité | signatures, audit, mises à jour signées | livré (`adzero-security`) |
| Synchronisation | tableau de bord multi-appareils, chiffrée, facultative | à faire (`adzero-sync`) |
| Adaptateurs | iOS, iPadOS, Android, Android TV, passerelle Linux ; tvOS à faire | livrés hors tvOS (`adzero-ffi`, `apps/`) |

Toute analyse visuelle ou sonore reste sur l'appareil : aucune image, aucun
son, aucune vidéo n'est envoyé à un serveur.

## Livré

| Crate | Depuis | Rôle |
|---|---|---|
| `adzero-core` | 0.1.0 | Types communs (appareils, détections, confiance), politique de décision, statistiques |
| `adzero-rules` | 0.1.0 | Listes de filtrage (hosts, domaines, Adblock sûr), catégories, listes blanches |
| `adzero-compatibility` | 0.1.0 | Centre de compatibilité : catalogue, fiches, capacités vérifiées |
| `adzero-storage` | 0.1.0 | SQLite : les tables du §15, migrations, statistiques agrégées |
| `adzero-cli` | 0.1.0 | Commande `adzero` |
| `adzero-dns` | 0.2.0 | Lecture des requêtes DNS, réponses de blocage, SERVFAIL, paquets du tunnel, DNS inverse |
| `adzero-network` | 0.2.0 | Serveur DNS UDP/TCP, filtre, maintenance ; appareils du réseau (0.12.0) ; diagnostic (0.13.0) |
| `adzero-update` | 0.3.0 | Mise à jour des listes : téléchargement, validation, installation atomique, retour arrière ; catalogue (0.11.0) ; mise à jour signée du logiciel (0.11.0) |
| `adzero-api` | 0.4.0 | API HTTP/JSON locale, authentifiée par jeton ([référence](api.md)) ; centre de contrôle HTTPS et appairage depuis 0.8.0 |
| `adzero-ffi` | 0.6.0 | Le moteur pour Kotlin et Swift (UniFFI), bibliothèques Android et XCFramework ([guide](ffi.md)) |
| `apps/android` | 0.7.0 | Application Android et Android TV : VPN local DNS seul, VPN permanent ([guide](../apps/android/README.md)) |
| `apps/ios` | 0.8.0 | Application iOS et iPadOS : Network Extension DNS seul, toujours active ([guide](../apps/ios/README.md)) |
| `adzero-security` | 0.10.0 | Signatures minisign (Ed25519) des listes et des paquets ([guide](signatures.md)) |

## Mesures (objectifs du §11)

Sur la machine de développement (Linux x86-64), pas encore sur les appareils
réels ni sur la passerelle de référence :

| Objectif | Cible | Mesuré | Comment |
|---|---|---|---|
| Latence d'une décision réseau (200 000 domaines) | 10 ms | 0,5 µs en moyenne, 36 µs au pire | `cargo test --release -p adzero-network --test budget -- --nocapture` |
| Mémoire du moteur réseau au repos (200 000 domaines) | 50 Mo | 33 Mo (pic de 45 Mo au chargement) | `VmRSS` de `adzero serve` |
| CPU au repos | 1 % | 0,4 % | `/proc/<pid>/stat` sur 5 s |
| Mémoire avec tout le catalogue (386 000 domaines) | — | 50 Mo (53 Mo au plus fort) | `VmRSS` / `VmHWM` de `adzero serve` (binaire de production) |
| Charge (16 clients, UDP et TCP, moitié bloqués) | — | 27 000 requêtes/s, latence médiane 0,2 ms, 99e centile 4 ms, mémoire stable (+3 Mio sur 72 000 requêtes) | `cargo test --release -p adzero-network --test load -- --nocapture` |

À refaire sur la passerelle de référence (mini-PC ou Raspberry Pi) et sur
les téléphones.
