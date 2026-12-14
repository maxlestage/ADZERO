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
- Résolveur muet ou réseau absent : réponse SERVFAIL, le système réessaie.
  Moteur inutilisable : le tunnel ne démarre pas (on reste sans filtrage,
  jamais sans réseau).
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
  Réseau → VPN → ADZERO → VPN permanent.

Aucune liste n'est fournie : on ajoute ses listes (format hosts ou un domaine
par ligne, en HTTPS) depuis l'écran. Elles sont revérifiées chaque jour, et
une nouvelle version n'est installée que si elle est saine.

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
| `AdzeroVpnService.kt` | Le tunnel : lecture des paquets, transmission, maintenance (5 s), listes (24 h) |
| `DnsForwarder.kt` | Envoi au résolveur du réseau par une socket protégée hors tunnel |
| `UpstreamServers.kt` | Résolveurs du réseau par défaut (`LinkProperties`) |
| `HttpsListFetcher.kt` | Téléchargement des listes (HTTPS, redirections vers HTTPS seulement, taille plafonnée) |
| `MainActivity.kt` | L'écran : état, pause, listes, détections, domaines autorisés, licences |
| `AdzeroApplication.kt` | Le moteur unique du processus (base `adzero.db` privée de l'application) |

`DnsForwarder`, `UpstreamServers` et `Tunnel` ne dépendent pas d'Android :
le test Kotlin du moteur (`crates/adzero-ffi/tests/run-kotlin.sh`) les fait
tourner sur la JVM avec le vrai moteur et un résolveur factice.

## Licences

ADZERO est un logiciel propriétaire (voir `LICENSE`). L'écran « Licences »
affiche cette licence et les mentions des composants tiers :
`licenses/THIRD-PARTY-mobile.txt` (moteur) et `THIRD-PARTY-android.txt`
(JNA, bibliothèque standard Kotlin).
