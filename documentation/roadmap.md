# Feuille de route

Les crates sont ajoutées au moment de leur phase, pas avant : une crate vide
n'apporte rien et chaque crate doit être indépendante, testée et documentée.

| Phase | Contenu | État |
|---|---|---|
| 1. ADZERO CORE | Architecture Rust, types, décision, configuration, stockage | **Fondation livrée (0.1.0)** |
| 2. ADZERO NETWORK | Résolveur DNS filtrant, listes, anti-traqueurs, exceptions par appareil | Règles livrées ; DNS à faire |
| 3. ADZERO GATEWAY | Passerelle Linux, appareils du réseau, interface d'administration | CLI d'administration livrée |
| 4. ADZERO ANDROID | Android et Android TV, `VpnService`, mode VPN permanent | À faire |
| 5. ADZERO APPLE | iPhone, iPad, Apple TV, Network Extension autorisées | À faire |
| 6. ADZERO DETECTOR | Détection et classification des événements accessibles | À faire |
| 7. ADZERO AI | Modèles locaux, réduction des faux positifs | À faire |
| 8. ADZERO CONTROL CENTER | Tableau de bord, gestion centralisée, synchronisation | À faire |
| 9. ADZERO SECURITY | Audit, mises à jour signées, charge, stabilité 72 h | À faire |
| 10. ADZERO RELEASE | Documentation, publication, abonnements, assistance | À faire |

## Livré en 0.1.0

| Crate | Rôle |
|---|---|
| `adzero-core` | Types communs (appareils, détections, confiance), politique de décision, statistiques |
| `adzero-rules` | Listes de filtrage (hosts, domaines, Adblock sûr), listes blanches, recherche par suffixe |
| `adzero-compatibility` | Centre de compatibilité : catalogue, fiches, capacités vérifiées |
| `adzero-storage` | SQLite : les 10 tables du §15, migrations, statistiques agrégées |
| `adzero-cli` | Commande `adzero` : appareils, listes blanches, compatibilité, pause, historique |

## Prochaines étapes (phase 2)

1. **`adzero-dns`** : lecture et écriture des messages DNS, réponse `0.0.0.0` /
   `::` pour un domaine bloqué, transmission en amont sinon.
   **Fail-open** : si le moteur échoue, la requête est transmise telle quelle
   (« une panne d'ADZERO ne coupe pas Internet »).
2. **`adzero-network`** : serveur DNS local (UDP/TCP) sur la passerelle,
   règles par appareil (adresse IP → appareil enregistré), journal des
   blocages dans `detections`.
3. **Mise à jour des listes** : téléchargement, vérification d'empreinte,
   retour à la liste précédente si la nouvelle est rejetée.
4. **Mesures** : bancs d'essai `criterion` pour vérifier le budget de 10 ms par
   décision et l'objectif mémoire de 50 Mo au repos.

## Crates prévues ensuite

`adzero-dns`, `adzero-network` (phase 2) ; `adzero-devices`, `adzero-api`
(phase 3) ; `adzero-ffi` pour Swift/Kotlin via UniFFI (phases 4-5) ;
`adzero-detector`, `adzero-classifier`, `adzero-vision`, `adzero-audio`
(phases 6-7) ; `adzero-sync`, `adzero-telemetry` (phase 8) ;
`adzero-security`, `adzero-update` (phase 9).
