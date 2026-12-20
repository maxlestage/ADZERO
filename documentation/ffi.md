# Moteur sur Android et Apple (`adzero-ffi`)

Le même moteur Rust que la passerelle, lié à Kotlin et Swift par UniFFI. Les
applications n'ont qu'un adaptateur minimal : recevoir les requêtes DNS du
système, demander au moteur, appliquer sa réponse. Aucune décision n'est
prise en Kotlin ou en Swift.

## Construire

| Plateforme | Commande | Résultat |
|---|---|---|
| Android | `ANDROID_NDK_HOME=... crates/adzero-ffi/build-android.sh` | `target/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libadzero_ffi.so` et `kotlin/adzero/engine/adzero_ffi.kt` |
| Apple (sur macOS) | `crates/adzero-ffi/build-apple.sh` | `target/apple/AdzeroEngineFFI.xcframework` (iOS, simulateur, macOS) et `AdzeroEngine.swift` |

La CI produit les deux (artefacts `adzero-android` et `adzero-apple`) et
fait tourner un programme Kotlin (JVM) et un programme Swift contre le
moteur réel.

- Android : dépendance `net.java.dev.jna:jna:5.17.0@aar` ; bibliothèques
  alignées sur des pages de 16 Kio (exigé à partir d'Android 15) ;
  API 24 au minimum (liaisons générées en mode `java_8_compatible` : ni
  `java.lang.ref.Cleaner` ni `Reference.reachabilityFence`, absents avant
  Android 13 et 9). L'application qui les utilise : [`apps/android`](../apps/android/README.md).
- Apple : iOS 15 et macOS 12 au minimum. **tvOS n'est pas encore construit** :
  Rust ne fournit pas de bibliothèque standard précompilée pour
  `aarch64-apple-tvos` (cible de niveau 3) ; il faudra une chaîne nightly.

## Utiliser

```kotlin
val engine = Engine(EngineConfig(
    database = File(context.filesDir, "adzero.db").path,
    bundledLists = emptyList(),
))
// Pour chaque paquet IP lu sur l'interface du VpnService :
when (val verdict = engine.handlePacket(packet)) {
    is PacketVerdict.Respond -> tun.write(verdict.packet)   // domaine bloqué
    is PacketVerdict.Forward -> verdict.query.use { q ->
        // hors du fil de lecture ; reply() vérifie que la réponse correspond
        val answer = sendToResolver(q.payload())?.let { q.reply(it) } ?: q.servfail()
        answer?.let { tun.write(it) }
    }
    PacketVerdict.Ignore -> {}                               // pas du DNS
}
// Toutes les 5 s environ, hors du fil réseau :
engine.maintain()
```

```swift
let engine = try Engine(config: EngineConfig(database: dbURL.path, bundledLists: []))
switch engine.handleDns(packet: packet, client: nil) {
case .respond(let answer): reply(answer)
case .forward: forward(packet)
}
```

| Appel | Quand | Coût |
|---|---|---|
| `handlePacket` | chaque paquet IP du tunnel (IPv4 ou IPv6, UDP 53), depuis n'importe quel fil | quelques µs, sans entrée/sortie ni attente |
| `PendingQuery.reply` / `servfail` | réponse du résolveur, ou son absence | rejette une réponse qui ne correspond pas ; tronque (bit TC) au-delà de `tunnelMtu()` |
| `handleDns` | chaque requête DNS nue (sans en-têtes IP), depuis n'importe quel fil | quelques µs, sans entrée/sortie ni attente |
| `maintain` | toutes les quelques secondes | écrit les détections, relit la configuration |
| `flush` | à l'arrêt de l'extension ou du service | écrit ce qui reste |
| `updateLists(fetcher)` | au plus une fois par jour, hors du fil réseau | télécharge par le `ListFetcher` de l'application |
| `pause`, `allowDomain`, `reportFalsePositive`... | actions de l'utilisateur | prises en compte aussitôt |
| `addCatalogLists()` | à l'ouverture du moteur | ajoute les listes recommandées pour les téléphones (monde et régions, environ 100 000 domaines) jamais proposées ; une liste retirée n'est pas remise ([listes](listes.md)) ; `catalogLists()` les décrit |
| `setListPublicKey(name, key)` | une fois, pour une liste signée | chaque nouvelle version doit porter une signature minisign valide ([signatures](signatures.md)) ; `ListSourceInfo.signingKeyId` l'indique |

Le moteur ne télécharge rien lui-même : l'application fournit un
`ListFetcher` (`HttpURLConnection`, `URLSession`), qui suit le proxy et les certificats du
système. Le moteur valide chaque version avant de l'installer, comme sur la
passerelle : une liste vide, tronquée ou qui n'en est pas une est refusée.

Les erreurs arrivent en exception (`EngineException` en Kotlin,
`EngineError` en Swift) avec un message en français pour l'utilisateur.

## Ce que l'adaptateur ne doit pas faire

- Décider lui-même de bloquer : seul le moteur (`handlePacket`, `handleDns`) décide.
- Inspecter le trafic chiffré, les flux vidéo, ou autre chose que les
  requêtes DNS (règles D5).
- Enregistrer des noms de domaine ailleurs que dans la base du moteur, qui
  ne garde que les domaines effectivement bloqués.

## Mémoire

Avec 200 000 domaines, le moteur occupe environ 33 Mo sur Linux. Une
Network Extension iOS est limitée en mémoire par le système (de l'ordre de
50 Mo) : sur iPhone et Apple TV, il faudra des listes plus courtes et une
mesure sur l'appareil avant de promettre quoi que ce soit.
