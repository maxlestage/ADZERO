# Journal des modifications

## 0.14.0 — revue complète du dépôt : 64 défauts corrigés

Revue de tout le dépôt par zones (DNS, règles, réseau, stockage, mises à
jour, API et centre de contrôle, commande, paquets et CI, Android, iOS,
site), chaque constat vérifié par un second relecteur avant correction,
puis chaque correctif relu ; deux tours de suites.

- **Critique — listes** : les règles de navigateur `#$#`, `#%#`, `#@$#`,
  `$$`... (fréquentes dans les listes AdGuard du catalogue) étaient lues
  comme un nom de domaine et bloquaient le site entier. Elles sont
  désormais écartées, comme toute ligne dont un « # » est collé au nom ou
  dont le « commentaire » commence par une marque cosmétique.
- **Passerelle** :
  - mise à jour automatique : `dpkg` ne s'arrête plus sur la question du
    fichier de configuration modifié (paquet laissé à moitié installé) ;
    messages exacts selon l'état réel du paquet ;
  - la publication n'a lieu qu'après la CI complète sur le commit étiqueté,
    et la clé de production ne signe plus les paquets des branches ;
  - réglages oui/non : « oui »/« non » acceptés, valeur vide = par défaut
    (le service ne s'arrêtait plus de démarrer) ; `doctor` lit
    `adzero.env` comme systemd ;
  - listes jamais installées retentées vite (5 min, doublé) au lieu
    d'attendre 24 h ; un fichier de liste supprimé ou illisible ne fige
    plus les autres listes ; rechargement sans bloquer les réponses DNS ;
  - DNS : nom lu exactement (espacements refusés), réponses
    SERVFAIL/tronquées avec leur question, une réponse tardive à une autre
    question n'est plus relayée à un autre client ; réponses d'erreur sans
    question et réponses de mise à jour dynamique (RFC 2136) acceptées ;
  - domaines essentiels complétés (sondes de connectivité Windows et
    Ubuntu, serveurs d'heure Apple et Android) ;
  - retour arrière d'une liste : il dure tant que la source sert la
    version annulée, se voit (« retour arrière en vigueur », champ
    `rolled_back`) sans compter comme un échec, et marche aussi depuis le
    centre de contrôle ;
  - adresse `http://utilisateur@hôte` refusée (passait en clair) ; deux
    installations simultanées d'une liste ne s'écrasent plus ;
  - appareils du réseau : un nom est recherché de nouveau quand l'adresse
    change de machine ; compteur TCP qui fuyait corrigé ; diagnostic plus
    juste (amont qui répond SERVFAIL, listes locales, découverte coupée).
- **Centre de contrôle et API** :
  - le téléchargement d'une liste ne fige plus l'API (verrou relâché ;
    409 si une mise à jour de la même liste est en cours) ;
  - échéance de 30 s par requête, y compris en TLS ; 16 connexions au plus
    par adresse sur le réseau ;
  - autorité réservée aux serveurs TLS (usage étendu `serverAuth`, aucun
    certificat de courriel possible) pour une autorité créée à partir de
    cette version ; port en clair limité à la
    page d'installation (308 vers HTTPS sinon) ;
  - nouvelle version de la page avec ses propres fichiers (cache), textes
    et interrupteurs justes.
- **Android** : plus de plantage quand l'écran se ferme ; transmission DNS
  en parallèle avec délai (un résolveur muet ne coupe plus tout) ; DNS sur
  TCP refusé tout de suite (RST) au lieu d'attendre ; avertissement quand
  « Bloquer les connexions sans VPN » est coché (incompatible avec un VPN
  DNS seul) ; listes resynchronisées entre l'application et le service ;
  base exclue des sauvegardes.
- **iOS** : changement de réseau Wi-Fi suivi (résolveurs mis à jour) ;
  DNS sur TCP refusé tout de suite ; listes changées dans l'application
  vues par l'extension ; plafond de taille respecté ; base exclue de la
  sauvegarde iCloud ; vérification quotidienne sur l'horloge murale.
- **Mobile, commun** : « protection active » seulement avec des règles
  chargées ; mises à jour des listes sur une connexion à part, sans bloquer
  le filtrage.
- **Site** : nouvelle version servie avec ses propres fichiers ; page hors
  ligne ; plusieurs onglets ; bandeaux qui ne recouvrent plus la
  navigation ; promesses ramenées à ce qui est essayé (téléviseurs,
  applications, sauvegarde) ; captures régénérées.
- **Fuzzing** : la cible `engine` accepte le RST TCP et ses graines
  atteignent enfin le chemin DNS ; nouvelles propriétés pour `dns` et
  `lists`.
- **Documentation** mise en accord avec le code (D5, D6, D8, API, FFI,
  signatures, mises à jour, guide).

Limites connues, documentées : le DNS sur TCP n'est pas relayé par les
applications (refusé tout de suite) ; « Bloquer les connexions sans VPN »
d'Android est incompatible avec un VPN qui ne transporte que le DNS.

## 0.13.0 — diagnostic et guide de l'utilisateur

- **`adzero doctor`** : vérifie l'horloge, la protection, les listes
  (absentes, jamais téléchargées, en échec, trop vieilles ; listes locales
  comprises), le résolveur amont et la passerelle elle-même (requête DNS
  réelle), les appareils qui l'utilisent (le routeur est-il réglé ?) et la
  mise à jour automatique ; pour chaque problème, quoi faire. `--json` pour
  l'assistance ; code de sortie non nul s'il y a un problème à corriger.
  Lit `/etc/adzero/adzero.env` pour ce qui n'est pas donné.
- API : `GET /diagnostics` ; centre de contrôle : Réglages → Diagnostic.
- CI : le diagnostic confirme sur le service installé que la passerelle et
  le résolveur amont répondent.
- **Guide de l'utilisateur** ([documentation/guide.md](documentation/guide.md)),
  installé avec le paquet : passerelle ou application, installation,
  réglage du routeur, vérification, faux positifs, vie privée,
  désinstallation, assistance.
- **Feuille de route** réécrite : chantiers réseau et audiovisuel, ce
  qu'ADZERO peut faire selon le type de publicité, priorités.

## 0.12.0 — appareils du réseau

- **Découverte des appareils** (passerelle) : chaque appareil du réseau
  local qui interroge la passerelle est noté — adresse, nombre de
  requêtes, adresse matérielle (table ARP), nom donné par le routeur (DNS
  inverse) ; jamais ce qu'il demande. Journal borné (1 024 appareils),
  oublié au bout de la durée de conservation ; `ADZERO_DISCOVERY=0` s'en
  passe.
- **Déclarés d'un geste** : `adzero device discovered` donne la commande
  toute prête ; dans le centre de contrôle, onglet Appareils, « Vus sur le
  réseau » → « Déclarer », avec un type deviné d'après le nom (LG webOS,
  Samsung Tizen, Apple TV, iPhone, Chromecast, Android TV...).
- API : `GET /network/clients`. Base au schéma 6 (`network_clients`).
- `adzero-dns` : requêtes et réponses PTR (noms compressés compris),
  ajoutées à la cible de fuzzing `dns`.
- Essai de bout en bout : une requête venue d'une adresse privée de la
  machine fait apparaître l'appareil dans le centre de contrôle, qui le
  déclare sur la passerelle.

## 0.11.0 — publicités de tous les pays, mises à jour silencieuses

- **Catalogue de listes** (`crates/adzero-update/catalog.toml`) : 4 listes
  mondiales faites pour le DNS (AdGuard DNS, HaGeZi Multi, StevenBlack,
  AdGuard Mobile Ads) et 32 listes régionales (Europe, monde arabe, Asie,
  Amériques). Ajoutées **sans rien demander** : au démarrage de la
  passerelle, au lancement des applications ; une liste retirée n'est pas
  remise. Passerelle : environ 386 000 domaines, 50 Mo de mémoire ;
  téléphones : version allégée (HaGeZi Multi LIGHT), environ 100 000
  domaines. `adzero lists catalog`, `ADZERO_CATALOG=0`,
  `Engine.addCatalogLists`, `Engine.catalogLists`.
- **Listes Adblock régionales acceptées** : leurs règles de navigateur
  (cosmétiques, chemins) ne les font plus prendre pour une page d'erreur ;
  leurs règles de domaine servent.
- **Mise à jour automatique de la passerelle**, sans rien demander :
  `adzero-upgrade.timer` (chaque jour) et `adzero upgrade` ; manifeste
  `latest.json` et paquet signés, version strictement plus récente, sinon
  rien n'est installé ; changement de version noté dans le journal de
  sécurité. `ADZERO_AUTO_UPGRADE=0` pour la couper. Essai de bout en bout en
  CI (paquet falsifié refusé, puis version installée).
- **Workflow Publication** (étiquette `v*`) : paquets, signatures et
  manifeste sur GitHub Releases ; exige la clé d'ADZERO.
- Applications iPhone et Android : mises à jour par l'App Store et Google
  Play (automatiques par défaut) ; voir
  [documentation/mises-a-jour.md](documentation/mises-a-jour.md).
- Fuzzing : nouvelle cible `release` (manifeste).
- Guides : [listes](documentation/listes.md),
  [mises à jour](documentation/mises-a-jour.md) ; décision D8.

## 0.10.0 — phase 9 : listes et paquets signés

- **`adzero-security`** : signatures Ed25519 au format minisign (Rust pur,
  aussi sous Android et iOS). Signatures identiques octet pour octet à
  celles de l'outil `minisign`, qui vérifie celles d'ADZERO et dont ADZERO
  vérifie les siennes (testé en CI).
- **Listes signées** : une source peut exiger une clé publique
  (`adzero lists add --public-key`, `adzero lists key`,
  `Engine.setListPublicKey`). Chaque nouvelle version doit être accompagnée
  de `<adresse>.minisig` ; sans signature valide, ou signée plus tôt que la
  version en service (rejeu), elle est refusée et la version en service
  reste. Le journal des versions note celles qui ont été vérifiées.
- **`adzero signature keygen | sign | verify`** : créer la clé, signer une
  liste ou un paquet, vérifier.
- **Paquets Debian signés en CI** avec le secret `ADZERO_SIGNING_KEY` et
  vérifiés avec `keys/adzero.pub` (par `adzero` et par `minisign`) ; sans
  secret, la chaîne est essayée avec une clé jetable.
- API : `signing_key_id` et `signed_at` dans `GET /lists` ; centre de
  contrôle et applications : mention « signée (clé …) ».
- Fuzzing : nouvelle cible `signature` (fichiers `.minisig` et clés).
- Base au schéma 5 (`list_sources.public_key`, `signed_at`).
- Guide : [documentation/signatures.md](documentation/signatures.md).

## 0.9.0 — phase 9 : sécurité, robustesse, charge

- **Audit des dépendances** (`deny.toml`, cargo-deny) : failles connues
  (RustSec), crates retirées, licences, sources ; à chaque changement de
  dépendance et chaque semaine (`.github/workflows/audit.yml`). Aucune
  alerte.
- **Fuzzing** (`fuzz/`, cargo-fuzz) de toutes les entrées venues du réseau :
  requêtes et réponses DNS, paquets IPv4/IPv6 du tunnel, listes de
  filtrage, serveur HTTP de la passerelle, moteur mobile de bout en bout.
  Les propriétés de sûreté sont vérifiées à chaque entrée (réponse qui
  répond à la requête, aucune règle d'un seul label, domaines essentiels
  jamais bloqués, jamais de réponse étrangère réinjectée). Plus de
  100 millions d'entrées sans plantage ; 2 minutes par cible à chaque
  envoi, 20 minutes chaque semaine (`.github/workflows/fuzz.yml`).
- **Charge et endurance** (`adzero-network/tests/load.rs`) : 16 clients en
  parallèle, UDP et TCP, moitié bloqués, moitié transmis, maintenance en
  marche ; chaque réponse vérifiée, mémoire stable. 27 000 requêtes/s,
  latence médiane 0,2 ms (machine de développement). `ADZERO_LOAD_WAVES`
  pour un essai long.
- **Centre de contrôle** : chaque requête à la passerelle a un délai
  maximal (10 s). Hors de la maison, l'adresse privée peut ne jamais
  répondre ; le bandeau « passerelle injoignable » et les dernières
  données s'affichent alors au lieu d'un écran figé. La déconnexion
  n'envoie plus de lecture avec un accès en cours de révocation.

## 0.8.0 — centre de contrôle HTTPS, application iOS, site en PWA

- **Centre de contrôle** (`adzero serve --control 192.168.1.10`,
  `ADZERO_CONTROL`) : application web installable servie par la passerelle,
  pensée d'abord pour l'iPhone — état, pause, statistiques, derniers
  blocages, historique et déblocage d'un domaine, appareils du réseau
  (ajout, exclusion), accès au centre de contrôle, liste blanche,
  plateformes, listes (mise à jour, retour arrière), journal de sécurité.
  Service worker (lisible hors ligne avec les dernières données), manifeste,
  écrans de démarrage iPhone et iPad, zones sûres, mode sombre, aucune
  ressource extérieure, politique de contenu stricte.
- **HTTPS sur le réseau local** : chaque passerelle crée son autorité de
  certification, limitée par une contrainte de noms critique aux adresses
  privées et aux noms `.local` et `.home.arpa`. Page d'installation en
  clair sur le même port, avec l'empreinte à comparer ; profil iOS
  (`adzero.mobileconfig`) qui installe l'autorité et l'icône de l'écran
  d'accueil. Certificat du serveur de 90 jours, renouvelé en mémoire.
  Seuls les appareils du réseau local sont servis.
- **Appareils appairés** : `adzero api pair` crée un code de 8 caractères
  (10 minutes, usage unique, 5 essais) échangé contre un jeton propre à
  l'appareil ; `adzero api clients`, `adzero api revoke`,
  `adzero api certificate`. API : `POST /pair`, `POST /pairing`,
  `GET /clients`, `DELETE /clients/{id}`. Schéma de la base en version 4
  (`api_clients`).
- `adzero-api` : serveur HTTP/1.1 minimal (httparse, rustls) à la place de
  tiny_http — corps de taille connue seulement, connexions persistantes
  bornées, délais. Le centre de contrôle est aussi servi par l'API locale.
- **Application iOS et iPadOS** (`apps/ios`, iOS 15+) : Network Extension
  qui ne route que l'adresse DNS virtuelle, résolveurs du réseau suivis,
  SERVFAIL si le résolveur se tait, « toujours active », listes revérifiées
  chaque jour ; écran : état, pause, listes, détections, faux positifs,
  domaines autorisés, licences, explication du VPN local.
- **Site public en PWA** : installable, lisible hors ligne, mise à jour
  proposée, explication de l'installation sur iPhone, bouton Partager,
  carte de partage (Open Graph), écrans de démarrage iPhone et iPad.
- CI : application iOS construite (simulateur et iPhone), `AdzeroKit`
  testé ; site et centre de contrôle essayés dans Chromium (le second
  contre une vraie passerelle) ; paquet Debian : centre de contrôle HTTPS
  vérifié par curl avec l'autorité téléchargée, appairage.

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
