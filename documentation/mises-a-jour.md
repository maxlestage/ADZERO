# Mises à jour automatiques

ADZERO se tient à jour sans rien demander à l'utilisateur : les listes de
filtrage chaque jour, le logiciel de la passerelle dès qu'une nouvelle
version est publiée. Aucune fenêtre, aucune question. Sur la passerelle,
chaque mise à jour est notée dans le journal du système (`journalctl`) ;
le journal de sécurité note les changements de version du logiciel, les
listes refusées et les retours arrière, et l'historique de chaque liste
garde ses versions (`adzero lists history`).

## Listes de filtrage (toutes les plateformes)

Chaque jour (`ADZERO_UPDATE_HOURS` sur la passerelle), chaque liste est
retéléchargée si elle a changé, validée, puis mise en service sans
interruption. Sur la passerelle, après un passage en échec (réseau coupé,
serveur en panne), un nouvel essai a lieu 5 minutes plus tard, puis après
un délai doublé à chaque échec, jamais plus long que l'intervalle normal.
Une version annulée par un retour arrière (`adzero lists rollback`) n'est
pas réinstallée tant que la source la sert ; une autre version l'est
normalement. Voir [listes](listes.md).

## Logiciel de la passerelle (Linux)

Installée par paquet, la passerelle se met à jour seule :

1. `adzero-upgrade.timer` lance `adzero upgrade` une fois par jour, à une
   heure tirée au hasard, et au démarrage si une vérification a été manquée.
2. `adzero upgrade` lit le manifeste de la dernière publication
   (`latest.json`, sur GitHub Releases) et **vérifie sa signature** avec la
   clé publique installée par le paquet (`/usr/share/adzero/adzero.pub`).
3. Seule une version **plus récente** que celle en service est prise : pas
   de retour à une version plus ancienne.
4. Le paquet de l'architecture de la passerelle (`amd64`, `arm64`) est
   téléchargé ; son empreinte doit être celle du manifeste et **sa propre
   signature** doit être valide ; son contenu doit dire `adzero` et la
   version annoncée.
5. `dpkg --install` le met en place, sans aucune question : un
   `/etc/adzero/adzero.env` modifié par l'administrateur est gardé ; si le
   modèle de la nouvelle version a changé, il est posé à côté
   (`/etc/adzero/adzero.env.dpkg-dist`). Le service redémarre, la base est
   migrée, le journal de sécurité note « logiciel mis à jour ».

Au moindre doute (signature, empreinte, contenu du paquet,
téléchargement), rien n'est installé et la version en service reste ;
nouvel essai le lendemain. Si `dpkg` échoue après avoir décompressé le
nouveau paquet, `adzero upgrade` dit l'état réel du paquet (par exemple
« décompressé mais pas configuré ») ; la configuration est alors terminée
au passage suivant (ou par `sudo dpkg --configure adzero`). Si le paquet a
été retiré pendant le téléchargement, rien n'est réinstallé.

| Réglage (`/etc/adzero/adzero.env`) | Effet |
|---|---|
| `ADZERO_AUTO_UPGRADE=0` | coupe la mise à jour automatique (aussi `non`, `n`, `faux`, `off`...) |
| `ADZERO_UPGRADE_URL` | autre adresse de publication (miroir), terminée par `/` |
| `ADZERO_UPGRADE_KEY` | autre clé publique (fichier ou ligne `RW...`) |

Pour ces trois réglages, comme pour `ADZERO_CATALOG` et
`ADZERO_DISCOVERY`, une valeur vide (`ADZERO_AUTO_UPGRADE=`) vaut la valeur
par défaut. Ce n'est pas le cas des autres réglages du fichier
(`ADZERO_UPSTREAM`, `ADZERO_LISTEN`, `ADZERO_ADS`, `ADZERO_TRACKERS`,
`ADZERO_UPDATE_HOURS`, `ADZERO_RETENTION_DAYS`, `ADZERO_API`,
`ADZERO_CONTROL`) : vides, ils empêchent le service de démarrer ; laisser
la ligne en commentaire.

`sudo adzero upgrade` lit les mêmes réglages que le minuteur (option, puis
environnement, puis `/etc/adzero/adzero.env`, ou le fichier donné par
`--config`). Quand la mise à jour automatique est coupée, il n'installe
rien et le dit ; pour installer quand même la dernière version, à la main :
`sudo adzero upgrade --auto 1`. `sudo adzero upgrade --check` dit s'il y a
une nouvelle version, sans l'installer, même quand la mise à jour
automatique est coupée. `systemctl list-timers adzero-upgrade.timer` montre
la prochaine vérification ; `journalctl -u adzero-upgrade` les
précédentes.

**Sans clé publique, rien n'est installé.** Un paquet construit avant la
création de la clé d'ADZERO (voir [signatures](signatures.md)) n'en
contient pas : sa mise à jour automatique reste inactive. La première
version publiée avec la clé l'active.

## Applications iPhone, iPad et Android

Une application ne peut pas se remplacer elle-même sur un téléphone : c'est
le magasin d'applications qui installe les nouvelles versions.

- **App Store** (iOS, iPadOS) : les mises à jour automatiques sont activées
  par défaut (Réglages → App Store → Mises à jour des apps) ; une nouvelle
  version publiée s'installe sans rien demander.
- **Google Play** (Android, Android TV) : de même (Play Store → Paramètres
  → Préférences réseau → Mise à jour automatique des applis).
- **Android hors Google Play** (APK installé à la main) : Android exige
  l'accord de l'utilisateur pour chaque installation ; une mise à jour
  silencieuse n'y est pas possible.

Les listes, elles, se mettent à jour sans le magasin, chaque jour, et les
listes du catalogue qui manquent sont ajoutées à chaque lancement. Le
moteur et le catalogue lui-même sont dans l'application : un correctif du
moteur ou une liste nouvelle au catalogue n'arrive qu'avec une nouvelle
version de l'application.

## Publier une version

```sh
# 1. Version dans Cargo.toml et CHANGELOG.md, CI au vert sur master
git tag v0.11.0 && git push origin v0.11.0
```

Le workflow **Publication** (`.github/workflows/release.yml`) vérifie que
l'étiquette correspond à la version de `Cargo.toml` et que la clé est là,
puis lance toute la CI (`ci.yml`) sur le commit étiqueté. Si elle échoue,
rien n'est publié. Sinon, il reprend les paquets `amd64` et `arm64` que
cette CI a construits (le paquet `amd64` y est installé et essayé sous
systemd, mise à jour et retrait compris ; le paquet `arm64` est seulement
construit et passé à lintian), les signe avec le secret
`ADZERO_SIGNING_KEY`, écrit et signe `latest.json`, vérifie le tout avec
`keys/adzero.pub` et crée la publication GitHub. Les passerelles
l'installent dans les 24 heures. Sans clé, le workflow s'arrête : rien n'est
publié. Les paquets de l'artefact `adzero-deb` de la CI ne sont pas signés
([signatures](signatures.md)).

Le dépôt doit rester public pour que les passerelles téléchargent les
publications (ou `ADZERO_UPGRADE_URL` doit désigner un miroir public).
