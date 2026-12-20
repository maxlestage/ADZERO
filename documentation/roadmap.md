# Feuille de route

Les crates sont ajoutées au moment de leur phase, pas avant : une crate vide
n'apporte rien et chaque crate doit être indépendante, testée et documentée.

| Phase | Contenu | État |
|---|---|---|
| 1. ADZERO CORE | Architecture Rust, types, décision, configuration, stockage | **Livrée (0.1.0)** |
| 2. ADZERO NETWORK | Résolveur DNS filtrant, listes, anti-traqueurs, exceptions par appareil | **Livrée (0.2.0, mises à jour des listes en 0.3.0)** |
| 3. ADZERO GATEWAY | Passerelle Linux, appareils du réseau, interface d'administration | Service systemd et API locale (0.4.0), paquets Debian (0.5.0), appareils du réseau découverts et déclarés d'un geste (0.12.0) ; mesures sur le matériel de référence à faire |
| 4. ADZERO ANDROID | Android et Android TV, `VpnService`, mode VPN permanent | Moteur lié à Kotlin (0.6.0), application `VpnService` (0.7.0) ; essais sur appareils réels à faire |
| 5. ADZERO APPLE | iPhone, iPad, Apple TV, Network Extension autorisées | Moteur lié à Swift, XCFramework iOS (0.6.0), application iOS et iPadOS avec Network Extension (0.8.0) ; essais sur appareils réels et tvOS à faire |
| 6. ADZERO DETECTOR | Détection et classification des événements accessibles | À faire |
| 7. ADZERO AI | Modèles locaux, réduction des faux positifs | À faire |
| 8. ADZERO CONTROL CENTER | Tableau de bord, gestion centralisée, synchronisation | Centre de contrôle web installable, HTTPS sur le réseau local, appareils appairés (0.8.0) ; synchronisation avec les applications à faire |
| 9. ADZERO SECURITY | Audit, mises à jour signées, charge, stabilité 72 h | Audit des dépendances (cargo-deny), fuzzing des entrées réseau, essai de charge (0.9.0) ; listes et paquets signés (minisign), protection contre le rejeu (0.10.0) ; mise à jour automatique et signée de la passerelle, catalogue de listes de tous les pays (0.11.0) ; création de la clé d'ADZERO et 72 h sur la passerelle de référence à faire |
| 10. ADZERO RELEASE | Documentation, publication, abonnements, assistance | À faire |

## Livré

| Crate | Depuis | Rôle |
|---|---|---|
| `adzero-core` | 0.1.0 | Types communs (appareils, détections, confiance), politique de décision, statistiques |
| `adzero-rules` | 0.1.0 | Listes de filtrage (hosts, domaines, Adblock sûr), catégories, listes blanches |
| `adzero-compatibility` | 0.1.0 | Centre de compatibilité : catalogue, fiches, capacités vérifiées |
| `adzero-storage` | 0.1.0 | SQLite : les 10 tables du §15, migrations, statistiques agrégées |
| `adzero-cli` | 0.1.0 | Commande `adzero` |
| `adzero-dns` | 0.2.0 | Lecture des requêtes DNS, réponses de blocage, SERVFAIL |
| `adzero-network` | 0.2.0 | Serveur DNS UDP/TCP, filtre, maintenance (lots, rechargement, purge) |
| `adzero-update` | 0.3.0 | Mise à jour des listes : téléchargement, validation, installation atomique, retour arrière |
| `adzero-ffi` | 0.6.0 | Le moteur pour Kotlin et Swift (UniFFI), bibliothèques Android et XCFramework ([guide](ffi.md)) |
| `apps/android` | 0.7.0 | Application Android et Android TV : VPN local DNS seul, VPN permanent ([guide](../apps/android/README.md)) |
| `adzero-api` | 0.4.0 | API HTTP/JSON locale, authentifiée par jeton ([référence](api.md)) ; centre de contrôle HTTPS et appairage depuis 0.8.0 |
| `adzero-security` | 0.10.0 | Signatures minisign (Ed25519) des listes et des paquets ([guide](signatures.md)) |
| `apps/ios` | 0.8.0 | Application iOS et iPadOS : Network Extension DNS seul, toujours active ([guide](../apps/ios/README.md)) |

## Mesures (objectifs du §11)

Avec 200 000 domaines bloqués, sur la machine de développement (Linux x86-64) :

| Objectif | Cible | Mesuré | Comment |
|---|---|---|---|
| Latence d'une décision réseau | 10 ms | 0,5 µs en moyenne, 36 µs au pire | `cargo test --release -p adzero-network --test budget -- --nocapture` |
| Mémoire du moteur réseau au repos | 50 Mo | 33 Mo (pic de 45 Mo au chargement) | `VmRSS` de `adzero serve` |
| CPU au repos | 1 % | 0,4 % | `/proc/<pid>/stat` sur 5 s |
| Mémoire avec tout le catalogue (386 000 domaines) | — | 50 Mo (53 Mo au plus fort) | `VmRSS` / `VmHWM` de `adzero serve` (binaire de production) |
| Charge (16 clients, UDP et TCP, moitié bloqués) | — | 27 000 requêtes/s, latence médiane 0,2 ms, 99e centile 4 ms, mémoire stable (+3 Mio sur 72 000 requêtes) | `cargo test --release -p adzero-network --test load -- --nocapture` |

À refaire sur la passerelle de référence (mini-PC ou Raspberry Pi) quand elle
sera choisie.

## Prochaines étapes (phase 3 : ADZERO GATEWAY)

Livré en 0.4.0 : service systemd durci, arrêt propre sur signal, API
locale authentifiée ([référence](api.md)).

Livré en 0.5.0 : paquets Debian `amd64` et `arm64`, testés sous systemd dans
la CI.

1. **Passerelle de référence** : choisir le matériel (Raspberry Pi 4 ou 5,
   mini-PC), y installer le paquet et refaire les mesures du §11. Le binaire
   `arm64` n'a tourné qu'en émulation.
2. **Android sur appareils réels** (phase 4) : l'application est construite
   et testée hors appareil (JVM, moteur réel, paquets du noyau Linux) ; il
   reste à l'essayer sur un téléphone et un téléviseur (Android 7 à 16,
   32 et 64 bits), dont le VPN permanent, la bascule Wi-Fi/données et l'IPv6,
   puis à mesurer mémoire et batterie.
3. **Network Extension** (phase 5, iOS, iPadOS) : même découpage, les paquets
   IP étant déjà traités par le moteur (`handlePacket`) ; tvOS demande une
   chaîne Rust nightly. Mesurer la mémoire sur l'appareil (limite des
   Network Extension).

## Crates prévues ensuite

`adzero-detector`, `adzero-classifier`, `adzero-vision`, `adzero-audio`
(phases 6-7) ; `adzero-sync`, `adzero-telemetry` (phase 8).
