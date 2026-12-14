# ADZERO pour iPhone et iPad

L'application protège l'appareil seul, sans passerelle : une extension réseau
(`NEPacketTunnelProvider`) reçoit les requêtes DNS du système, le moteur
ADZERO (Rust, le même que sur Android et la passerelle) décide, et ce qui
n'est pas bloqué part vers les résolveurs du réseau (box, opérateur). Rien ne
quitte l'appareil vers un serveur d'ADZERO. iOS et iPadOS 15 ou plus récent.

## Ce que fait l'application, et ce qu'elle ne fait pas

- Seule l'adresse DNS virtuelle (`10.111.222.1`, `fdad:2e00::1`) est routée
  dans le tunnel ; elle devient le DNS de l'appareil. Le reste du trafic
  n'est ni lu ni détourné.
- Les paquets IP sont lus et écrits par le moteur (`handlePacket`), comme
  sur Android : une réponse n'est réinjectée que si elle répond bien à la
  requête, et tronquée (bit TC) si elle dépasse le MTU.
- Résolveurs : ceux du réseau, lus avant d'installer le tunnel ; à chaque
  changement de réseau (Wi-Fi, données mobiles), le tunnel s'efface un
  instant pour relire ceux du nouveau réseau (le DNS passe alors sans
  filtrage, jamais sans réseau). Aucun résolveur : le tunnel ne démarre pas.
- Résolveur muet : SERVFAIL, le système réessaie.
- Protection permanente (« Toujours active ») : règle « à la demande » d'iOS.
- Avant la demande d'iOS, l'écran explique que le VPN est celui d'ADZERO,
  local, sans abonnement ni serveur, et qu'iOS n'en accepte qu'un à la fois.
- Le relais privé iCloud et les profils DNS chiffrés contournent le DNS de
  l'appareil : ADZERO ne filtre pas ces requêtes (l'écran le signale).
- Les publicités insérées dans les flux vidéo ne sont **pas** supprimées ;
  rien de ce qui est regardé n'est enregistré.

L'application et l'extension partagent la base du moteur (groupe
d'applications) ; l'extension relit la configuration toutes les 5 secondes.
Les listes sont revérifiées chaque jour par l'extension (8 Mio au plus :
iOS limite sa mémoire), ou à la demande par l'application (32 Mio).
Préférer des listes de moins de 100 000 domaines sur iPhone.

## Construire

Sur macOS, avec Xcode et [XcodeGen](https://github.com/yonaskolb/XcodeGen) :

```sh
crates/adzero-ffi/build-apple.sh       # moteur : XCFramework et liaisons Swift
apps/ios/generate.sh                   # apps/ios/ADZERO.xcodeproj
open apps/ios/ADZERO.xcodeproj
swift test --package-path apps/ios/AdzeroKit
```

Pour l'essayer sur un iPhone : dans `project.yml`, renseigner
`DEVELOPMENT_TEAM` (et si besoin `ADZERO_BUNDLE_ID`, `ADZERO_APP_GROUP`),
puis activer pour les deux identifiants, dans le compte développeur Apple,
les capacités **Network Extensions** et **App Groups**. Une extension
réseau ne fonctionne pas dans le simulateur : seulement sur un appareil.

La CI fait tourner les tests d'`AdzeroKit` sur macOS et construit
l'application, sans signature, pour le simulateur et pour iPhone.

## Structure

| Chemin | Rôle |
|---|---|
| `Tunnel/PacketTunnelProvider.swift` | L'extension : tunnel, transmission, maintenance (5 s), listes (24 h), changements de réseau |
| `App/` | L'écran (SwiftUI) : protection, pause, listes, détections, faux positifs, domaines autorisés, licences |
| `Shared/` | Le moteur sur la base commune, le téléchargeur donné au moteur |
| `AdzeroKit/` | Logique testée seule : résolveurs du système (libresolv), transmission DNS (Network), téléchargement HTTPS plafonné |
| `project.yml` | Le projet Xcode (XcodeGen) |
