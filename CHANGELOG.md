# Journal des modifications

## 0.7.0 — phase 4 : application Android

- `apps/android` : application Android et Android TV (API 24+, ABI
  `arm64-v8a`, `armeabi-v7a`, `x86_64`). VPN local qui ne route que
  l'adresse DNS virtuelle : le reste du trafic n'est pas touché. Résolveurs
  du réseau suivis (`LinkProperties`), transmission par socket protégée,
  SERVFAIL si le résolveur se tait, VPN permanent, maintenance toutes les
  5 s, listes revérifiées chaque jour. Écran : état, pause, listes,
  détections, faux positifs, domaines autorisés, licences ; avertissement
  quand le DNS privé strict empêche le filtrage. Avant la demande d'Android,
  une explication : le VPN est celui d'ADZERO, local, sans abonnement ni
  serveur. Aucune donnée sauvegardée
  dans le nuage.
- `adzero-dns::tunnel` : lecture et écriture des paquets IPv4/IPv6 + UDP
  (sommes de contrôle RFC 1071), fragments refusés ; `truncated` : réponse
  tronquée (bit TC). Paquets vérifiés contre le noyau Linux (interface TUN).
- `adzero-ffi` : `Engine.handlePacket` (`Respond`, `Forward`, `Ignore`) et
  `PendingQuery` — une réponse du résolveur n'est réinjectée que si elle
  répond à la requête (identifiant, question) ; trop grande pour le tunnel,
  elle est tronquée. Liaisons Kotlin sans `Cleaner` ni
  `reachabilityFence` (absents avant Android 13 et 9).
- Bibliothèque Android `armeabi-v7a` ajoutée (téléviseurs 32 bits).
- Mentions des composants tiers (`licenses/`, cargo-about) livrées avec le
  paquet Debian, les bibliothèques mobiles et l'application ; la CI vérifie
  qu'elles sont à jour.
- Site public (`site/`), publié sur GitHub Pages : fonctionnement,
  promesses et limites, état par appareil, vie privée, questions. Aucun
  script, aucune ressource extérieure, aucun traceur.
- CI : construction de l'APK, tests unitaires et lint Android ; le test
  Kotlin fait passer de vrais paquets IP par le moteur et le code de
  transmission de l'application.

## 0.6.0 — moteur pour Android et Apple, licence

- `adzero-ffi` : le moteur lié à Kotlin et Swift (UniFFI 0.33) — requêtes
  DNS (`handleDns`), maintenance, état, pause, liste blanche, faux positifs,
  historique, listes téléchargées, centre de compatibilité. Partageable
  entre fils, jamais d'attente sur le chemin d'une réponse DNS.
- Les listes sont téléchargées par l'application (`ListFetcher` : OkHttp,
  `URLSession`) et validées par le moteur ; `adzero-update` n'embarque son
  client HTTPS (`http`) que sur la passerelle. Taille bornée pour tout
  téléchargeur.
- Bibliothèques Android `arm64-v8a` et `x86_64` (pages de 16 Kio),
  XCFramework iOS, simulateur et macOS. La CI fait tourner un programme
  Kotlin et un programme Swift contre le moteur. tvOS : à venir.
- `Maintenance::set_lists` : changer l'ensemble des listes sans redémarrer.
- Correction : une liste remplacée deux fois dans le même intervalle de
  date du système de fichiers (quelques millisecondes) n'était pas relue ;
  une version de fichier se reconnaît maintenant aussi à son inode et à sa
  taille.
- Licence propriétaire (`LICENSE`), reprise dans les crates et le paquet
  Debian (section `non-free/net`).

## 0.5.0 — phase 3 : paquets Debian

- Paquets `.deb` `amd64` et `arm64` (`apps/gateway/debian/build.sh`) pour
  Debian 11+, Ubuntu 20.04+ et Raspberry Pi OS : binaire compilé pour glibc
  2.31 (cargo-zigbuild), utilisateur `adzero` créé par systemd-sysusers,
  configuration `/etc/adzero/adzero.env` conservée lors des mises à jour,
  service installé sans être démarré, redémarré lors d'une mise à jour ;
  `apt purge` efface la base.
- CI : construction des deux paquets, contrôle de glibc et lintian, puis
  installation et exécution du service sous un vrai systemd (blocage,
  transmission, API, arrêt propre, purge). Paquets publiés en artefact.
- Correction : juste après l'installation, avant que la base existe,
  `adzero` utilisait une base dans le dossier personnel au lieu de
  `/var/lib/adzero/adzero.db`.
- `adzero serve` sans résolveur amont explique où l'indiquer ; l'exemple de
  configuration ne propose plus d'adresse par défaut.

## 0.4.0 — phase 3 : service système et API locale

- Service systemd durci (`apps/gateway`) : utilisateur dédié `adzero`, seule
  capacité `CAP_NET_BIND_SERVICE`, écriture limitée à `/var/lib/adzero`,
  256 Mo au plus. Unité vérifiée par `systemd-analyze verify` dans la CI.
- `adzero serve` s'arrête proprement sur `SIGTERM` et `SIGINT` (dernières
  détections écrites) et se configure par l'environnement (`ADZERO_UPSTREAM`,
  `ADZERO_LISTEN`, `ADZERO_ADS`...).
- `adzero-api` : API HTTP/JSON locale (`/api/v1`) — état, appareils, liste
  blanche, plateformes, compatibilité, historique, faux positifs, listes
  téléchargées, pause, journal de sécurité. Voir `documentation/api.md`.
- Sécurité de l'API : écoute locale seulement, jeton obligatoire
  (`adzero api token`, empreinte SHA-256 seule gardée, comparaison en temps
  constant), pas de CORS, corps limités à 64 Kio. Éteinte par défaut ;
  `adzero serve --api 127.0.0.1:8053` ou `ADZERO_API`.
- La liste blanche refuse un domaine d'un seul niveau (`com`), qui
  désactiverait la protection pour tout un domaine de premier niveau.
- Correction : avec `--listen ...:0`, le port choisi pour l'UDP pouvait être
  déjà pris en TCP ; un autre est essayé.

## 0.3.0 — fin de phase 2 : mise à jour des listes

- `adzero lists` : sources de listes téléchargées (`add`, `list`, `update`,
  `rollback`, `history`, `enable`, `disable`, `remove`).
- `adzero-update` : téléchargement HTTPS (HTTP seulement vers la machine
  elle-même), conditionnel (`ETag`, empreinte SHA-256), taille bornée.
- Une version n'entre en service que si elle est saine : texte UTF-8, au
  moins une règle, pas plus de lignes illisibles que de règles (une page
  d'erreur est refusée), pas de chute de plus de moitié des règles (sauf
  `--force`). Un refus est noté dans le journal de sécurité.
- Installation atomique, version précédente gardée, retour arrière en une
  commande ; historique des versions dans la table `updates`.
- `adzero serve` met à jour les listes au démarrage puis toutes les 24 h
  (`--update-hours`), et applique les nouvelles versions sans redémarrage.
- Domaines essentiels jamais bloqués, quelle que soit la liste : détection
  de portail captif, test de connectivité, heure réseau.
- Schéma de base 3 (table `list_sources`).

## 0.2.0 — phase 2 : ADZERO NETWORK

- `adzero serve` : serveur DNS filtrant de la passerelle, UDP et TCP sur le
  même port, transmission au résolveur amont choisi par l'utilisateur.
- Fail-open : une requête incomprise est transmise telle quelle ; un
  résolveur amont muet donne SERVFAIL (le client réessaie) ; une liste
  devenue illisible laisse les règles précédentes en service.
- `adzero-dns` : lecture des requêtes et réponses de blocage (`0.0.0.0`,
  `::`, réponse vide pour les autres types), sans entrée/sortie.
- Listes par catégorie (publicités, traqueurs) ; les traqueurs bloqués sont
  comptés à part.
- Appareils reconnus par leur adresse IP (`adzero device address`) :
  exclusion et historique par appareil. Schéma de base 2.
- Rechargement à chaud toutes les 5 s : listes modifiées, liste blanche,
  appareils, pause.
- Détections écrites par lots, sans jamais ralentir une réponse ; historique
  détaillé purgé après 30 jours, statistiques conservées.
- Mesures sur 200 000 domaines : décision en 0,5 µs en moyenne (budget
  10 ms), 33 Mo en mémoire (objectif 50 Mo), 0,4 % de CPU au repos.

## 0.1.0 — phase 1 : ADZERO CORE

- Décisions de conception verrouillées : hybride avec cloud facultatif,
  moteur Rust et adaptateurs Swift/Kotlin, passerelle facultative.
- `adzero-core` : appareils (identifiant aléatoire, modes local et
  passerelle), détections avec niveau de confiance, politique de décision
  sûre (dans le doute, rien), statistiques au temps économisé mesuré.
- `adzero-rules` : listes hosts, domaines et Adblock (sous-ensemble sûr),
  listes blanches prioritaires, recherche par suffixe.
- `adzero-compatibility` : catalogue de 10 plateformes, fiches par
  combinaison, refus de toute compatibilité annoncée sans test.
- `adzero-storage` : base SQLite (10 tables), migrations, statistiques
  agrégées par jour, correction des faux positifs.
- `adzero` : commande d'administration locale.
