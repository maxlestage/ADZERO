# Mises à jour automatiques

ADZERO se tient à jour sans rien demander à l'utilisateur : les listes de
filtrage chaque jour, le logiciel dès qu'une nouvelle version est publiée.
Aucune fenêtre, aucune question ; chaque mise à jour est notée dans le
journal du système et dans le journal de sécurité.

## Listes de filtrage (toutes les plateformes)

Chaque jour (`ADZERO_UPDATE_HOURS` sur la passerelle), chaque liste est
retéléchargée si elle a changé, validée, puis mise en service sans
interruption. Voir [listes](listes.md).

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
5. `dpkg --install` le met en place ; le service redémarre, la base est
   migrée, le journal de sécurité note « logiciel mis à jour ».

Au moindre doute (signature, empreinte, téléchargement), rien n'est
installé et la version en service reste ; nouvel essai le lendemain.

| Réglage (`/etc/adzero/adzero.env`) | Effet |
|---|---|
| `ADZERO_AUTO_UPGRADE=0` | coupe la mise à jour automatique |
| `ADZERO_UPGRADE_URL` | autre adresse de publication (miroir), terminée par `/` |
| `ADZERO_UPGRADE_KEY` | autre clé publique (fichier ou ligne `RW...`) |

`sudo adzero upgrade --check` dit s'il y a une nouvelle version, sans
l'installer. `systemctl list-timers adzero-upgrade.timer` montre la
prochaine vérification ; `journalctl -u adzero-upgrade` les précédentes.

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

Le moteur et les listes, eux, se mettent à jour sans le magasin : les
listes chaque jour, le catalogue à chaque lancement.

## Publier une version

```sh
# 1. Version dans Cargo.toml et CHANGELOG.md, CI au vert sur master
git tag v0.11.0 && git push origin v0.11.0
```

Le workflow **Publication** (`.github/workflows/release.yml`) construit les
paquets `amd64` et `arm64`, les signe avec le secret `ADZERO_SIGNING_KEY`,
écrit et signe `latest.json`, vérifie le tout avec `keys/adzero.pub` et
crée la publication GitHub. Les passerelles l'installent dans les 24 heures.
Sans clé, le workflow s'arrête : rien n'est publié.

Le dépôt doit rester public pour que les passerelles téléchargent les
publications (ou `ADZERO_UPGRADE_URL` doit désigner un miroir public).
