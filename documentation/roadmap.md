# Feuille de route

Les crates sont ajoutées au moment de leur phase, pas avant : une crate vide
n'apporte rien et chaque crate doit être indépendante, testée et documentée.

| Phase | Contenu | État |
|---|---|---|
| 1. ADZERO CORE | Architecture Rust, types, décision, configuration, stockage | **Livrée (0.1.0)** |
| 2. ADZERO NETWORK | Résolveur DNS filtrant, listes, anti-traqueurs, exceptions par appareil | **Livrée (0.2.0)**, sauf la mise à jour automatique des listes |
| 3. ADZERO GATEWAY | Passerelle Linux, appareils du réseau, interface d'administration | `adzero serve` et CLI livrés ; service système à faire |
| 4. ADZERO ANDROID | Android et Android TV, `VpnService`, mode VPN permanent | À faire |
| 5. ADZERO APPLE | iPhone, iPad, Apple TV, Network Extension autorisées | À faire |
| 6. ADZERO DETECTOR | Détection et classification des événements accessibles | À faire |
| 7. ADZERO AI | Modèles locaux, réduction des faux positifs | À faire |
| 8. ADZERO CONTROL CENTER | Tableau de bord, gestion centralisée, synchronisation | À faire |
| 9. ADZERO SECURITY | Audit, mises à jour signées, charge, stabilité 72 h | À faire |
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

## Mesures (objectifs du §11)

Avec 200 000 domaines bloqués, sur la machine de développement (Linux x86-64) :

| Objectif | Cible | Mesuré | Comment |
|---|---|---|---|
| Latence d'une décision réseau | 10 ms | 0,5 µs en moyenne, 36 µs au pire | `cargo test --release -p adzero-network --test budget -- --nocapture` |
| Mémoire du moteur réseau au repos | 50 Mo | 33 Mo (pic de 45 Mo au chargement) | `VmRSS` de `adzero serve` |
| CPU au repos | 1 % | 0,4 % | `/proc/<pid>/stat` sur 5 s |

À refaire sur la passerelle de référence (mini-PC ou Raspberry Pi) quand elle
sera choisie.

## Prochaines étapes

1. **Mise à jour des listes** (fin de phase 2) : téléchargement depuis des
   sources choisies, empreinte vérifiée, conservation de la version
   précédente et retour arrière automatique si la nouvelle est rejetée.
2. **Service système** (phase 3) : unité systemd, droits minimaux
   (`CAP_NET_BIND_SERVICE` sans root), arrêt propre sur signal.
3. **API locale** (phase 3) : HTTP/REST pour le Control Center et les
   applications.
4. **`adzero-ffi`** (phases 4-5) : liaison du moteur pour Kotlin et Swift
   (UniFFI), puis `VpnService` et Network Extension.

## Crates prévues ensuite

`adzero-update` (fin de phase 2) ; `adzero-api`, `adzero-devices` (phase 3) ;
`adzero-ffi` (phases 4-5) ; `adzero-detector`, `adzero-classifier`,
`adzero-vision`, `adzero-audio` (phases 6-7) ; `adzero-sync`,
`adzero-telemetry` (phase 8) ; `adzero-security` (phase 9).
