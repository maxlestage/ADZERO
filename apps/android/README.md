# ADZERO pour Android et Android TV

L'application protège l'appareil seul, sans passerelle : un VPN **local**
(`VpnService`) reçoit les requêtes DNS du système, le moteur ADZERO (Rust)
décide, et ce qui n'est pas bloqué part vers le résolveur du réseau (box,
opérateur). Rien ne quitte l'appareil vers un serveur d'ADZERO.

Téléphones, tablettes et téléviseurs (Android TV, Google TV) à partir
d'Android 7 (API 24) ; ABI `arm64-v8a`, `armeabi-v7a` et `x86_64`.

## Ce que fait l'application, et ce qu'elle ne fait pas

- Seule l'adresse DNS virtuelle (`10.111.222.1`, `fdad:2e00::1`) est routée
  dans le tunnel : le reste du trafic n'est ni lu ni détourné.
- Les paquets IP sont lus et écrits par le moteur (`Engine.handlePacket`) ;
  une réponse du résolveur n'est réinjectée que si elle répond bien à la
  requête (identifiant, question), et tronquée (bit TC) si elle dépasse le
  MTU du tunnel.
- Le DNS sur TCP n'est pas relayé : une connexion TCP au port 53 de
  l'adresse virtuelle est refusée aussitôt (RST). Après une réponse
  tronquée, le système, qui redemande en TCP, échoue donc tout de suite au
  lieu d'attendre ; ce nom-là ne se résout pas tant que le relais TCP
  n'existe pas (cas rare : réponse trop grande pour le tunnel, environ
  1 400 octets, ou déjà tronquée par le résolveur du réseau).
- Résolveur muet ou réseau absent : réponse SERVFAIL, le système réessaie.
  Le dernier résolveur qui a répondu est essayé en premier : un résolveur
  muet ne coûte son délai qu'une fois. La file des requêtes à transmettre
  est bornée (SERVFAIL aussitôt quand elle est pleine) et une requête qui y
  a trop attendu n'est plus transmise.
  Moteur inutilisable : le tunnel ne démarre pas (on reste sans filtrage,
  jamais sans réseau, sauf avec « Bloquer les connexions sans VPN », voir
  plus bas).
- Le trafic d'ADZERO lui-même (téléchargement des listes, transmission)
  passe hors tunnel.
- Les publicités insérées dans les flux vidéo ne sont **pas** supprimées, et
  aucun programme regardé n'est enregistré.
- DNS privé en mode strict (fournisseur nommé) : Android contourne le VPN
  pour le DNS ; l'écran l'indique et ADZERO ne filtre rien dans ce cas.
- Aucun VPN à fournir : l'application crée le sien. Avant la demande
  d'autorisation d'Android, l'écran explique qu'il est local, sans
  abonnement ni serveur, et qu'Android n'accepte qu'un VPN à la fois.
- Mode VPN permanent pris en charge (`SUPPORTS_ALWAYS_ON`) : Paramètres →
  Réseau → VPN → ADZERO → VPN permanent. **Ne pas activer « Bloquer les
  connexions sans VPN »** : le VPN d'ADZERO ne fait passer que le DNS, et avec
  cette option Android coupe tout le reste du trafic des applications (plus
  d'Internet), ou tout le trafic si le tunnel ne peut pas démarrer. L'écran
  le signale quand l'option est active (Android 10 et plus récent), y compris
  si elle est cochée pendant que la protection tourne : l'état est relu à
  chaque affichage de l'écran, et toucher l'avertissement ouvre les réglages
  VPN. Faire passer tout le trafic par le tunnel n'arrangerait rien : ADZERO
  ne sait relayer que le DNS, le reste serait perdu de la même façon.

Les listes recommandées du catalogue (publicités du monde entier et de
chaque région, environ 100 000 domaines au total) sont ajoutées d'office à
l'ouverture du moteur (celles qui n'ont jamais été proposées, y compris une
liste ajoutée au catalogue par une nouvelle version) et téléchargées depuis
les serveurs de leurs éditeurs une minute après l'activation de la
protection. Chacune peut être désactivée ou
retirée depuis l'écran ; une liste retirée n'est jamais remise. On peut
aussi ajouter ses propres listes (format hosts ou un domaine par ligne, en
HTTPS). Toutes sont revérifiées chaque jour (téléchargement plafonné en
taille et en durée), et une nouvelle version n'est installée que si elle est
saine. Une mise à jour demandée pendant une autre est refusée (« déjà en
cours »). Chaque liste peut revenir à sa version précédente ; la version
écartée n'est alors pas réinstallée tant que son éditeur la publie, la
suivante l'est normalement. Tant qu'aucune règle n'est chargée, l'écran l'indique : rien n'est
bloqué.

## Construire

```sh
export ANDROID_HOME=~/Android/Sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/29.0.14206865
crates/adzero-ffi/build-android.sh        # moteur et liaisons → target/android/
cd apps/android
./gradlew assembleDebug testDebugUnitTest lintDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

La CI produit l'APK de débogage (artefact `adzero-apk`). Une version
publiée doit être signée avec la clé de l'éditeur (non fournie ici).

## Structure

| Fichier | Rôle |
|---|---|
| `AdzeroVpnService.kt` | Le tunnel : lecture des paquets, transmission, maintenance (5 s), listes (24 h), détection de « Bloquer les connexions sans VPN » |
| `DnsForwarder.kt` | Envoi au résolveur du réseau par une socket protégée hors tunnel |
| `UpstreamServers.kt` | Résolveurs du réseau par défaut (`LinkProperties`) |
| `HttpsListFetcher.kt` | Téléchargement des listes (HTTPS, redirections vers HTTPS seulement, taille et durée plafonnées) |
| `ForwardQueue.kt` | File bornée des requêtes à transmettre (SERVFAIL quand elle est pleine, requêtes périmées écartées) |
| `MainActivity.kt` | L'écran : état, pause, listes, détections, domaines autorisés, licences |
| `SerialWorker.kt` | Fil de travail de l'écran, sans effet une fois l'écran détruit |
| `AdzeroApplication.kt` | Le moteur unique du processus (base `adzero.db` privée de l'application) |

`DnsForwarder`, `UpstreamServers` et `Tunnel` ne dépendent pas d'Android :
le test Kotlin du moteur (`crates/adzero-ffi/tests/run-kotlin.sh`) les fait
tourner sur la JVM avec le vrai moteur et un résolveur factice.

## Licences

ADZERO est un logiciel propriétaire (voir `LICENSE`). L'écran « Licences »
affiche cette licence et les mentions des composants tiers :
`licenses/THIRD-PARTY-mobile.txt` (moteur) et `THIRD-PARTY-android.txt`
(JNA, bibliothèque standard Kotlin).
