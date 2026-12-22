# Passerelle ADZERO (Linux)

La passerelle protège tout le réseau domestique, y compris les appareils qui
ne peuvent rien installer (Smart TV Tizen et webOS) : elle sert de DNS aux
appareils, bloque les domaines publicitaires et les traqueurs, et transmet
le reste au résolveur amont.

Matériel : n'importe quelle machine Linux allumée en permanence (mini-PC,
Raspberry Pi, NAS, serveur domestique). Avec tout le catalogue des listes
recommandées (environ 386 000 domaines bloqués), le service occupe environ
50 Mo de mémoire (53 Mo au plus fort).

## Installation par paquet (Debian, Ubuntu, Raspberry Pi OS)

Paquets `amd64` (mini-PC, NAS) et `arm64` (Raspberry Pi 3, 4 et 5 avec un
système 64 bits) ; il faut Debian 11, Ubuntu 20.04, Raspberry Pi OS bullseye
ou plus récent. Les paquets publiés et signés sont sur
[GitHub Releases](https://github.com/maxlestage/ADZERO/releases), avec leur
signature (`.minisig`). La CI produit aussi des paquets d'essai (artefact
`adzero-deb`), **non signés** : la clé des publications ne signe que ce
que le workflow Publication publie. On peut aussi les construire localement :

```sh
pip install ziglang && cargo install cargo-zigbuild
rustup target add aarch64-unknown-linux-gnu
apps/gateway/debian/build.sh arm64          # ou amd64 → target/deb/
```

Vérifier la signature d'un paquet publié (voir
[signatures](../../documentation/signatures.md)), puis l'installer sur la
passerelle :

```sh
minisign -Vm adzero_0.11.0_arm64.deb -p keys/adzero.pub
sudo apt install ./adzero_0.11.0_arm64.deb
sudoedit /etc/adzero/adzero.env             # ADZERO_UPSTREAM, obligatoire
sudo systemctl enable --now adzero
journalctl -u adzero -f
```

Au premier démarrage, les listes recommandées (publicités du monde entier et
de chaque région, [catalogue](../../documentation/listes.md)) sont ajoutées
et téléchargées : rien d'autre à faire. `adzero lists catalog` les montre.

Le paquet crée l'utilisateur `adzero` et `/var/lib/adzero`, installe le
service sans le démarrer (il faut d'abord un résolveur amont), active la
[mise à jour automatique](../../documentation/mises-a-jour.md) du logiciel,
et redémarre le service lors d'une mise à jour. `apt remove` garde la base et la
configuration ; `apt purge` les efface, et le service n'est plus démarré
au démarrage de la machine.

## Installation depuis les sources (systemd)

```sh
# 1. Le programme
cargo build --release
sudo install -m 0755 target/release/adzero /usr/bin/adzero

# 2. L'utilisateur système et le service
sudo install -m 0644 apps/gateway/systemd/adzero.sysusers /usr/lib/sysusers.d/adzero.conf
sudo systemd-sysusers
sudo install -m 0644 apps/gateway/systemd/adzero.service /etc/systemd/system/adzero.service

# 3. La configuration (indiquer au moins ADZERO_UPSTREAM)
sudo install -d -m 0755 /etc/adzero
sudo install -m 0644 apps/gateway/adzero.env /etc/adzero/adzero.env
sudoedit /etc/adzero/adzero.env

# 4. La base et les listes, en tant qu'utilisateur adzero
sudo install -d -o adzero -g adzero -m 0750 /var/lib/adzero
sudo -u adzero adzero --db /var/lib/adzero/adzero.db init

# 5. Démarrage
sudo systemctl daemon-reload
sudo systemctl enable --now adzero
journalctl -u adzero -f
```

Toutes les commandes d'administration se lancent en tant qu'utilisateur
`adzero` : `sudo -u adzero adzero status`. La commande trouve d'elle-même la
base du service (`/var/lib/adzero/adzero.db`).

## Réglage du routeur

Dans les réglages DHCP du routeur :

- **DNS principal** : l'adresse de la passerelle ;
- **DNS secondaire** : le routeur lui-même (ou le résolveur amont).

Si la passerelle s'arrête, les appareils passent au DNS secondaire :
Internet continue de fonctionner, sans filtrage.

Pour reconnaître un appareil (exclusion, historique par appareil), réservez
son adresse dans le routeur puis :

```sh
sudo -u adzero adzero device add "Salon" --kind tizen --address 192.168.1.20
```

## Diagnostic

```sh
sudo -u adzero adzero doctor          # ce qui va, ce qui ne va pas, quoi faire
sudo -u adzero adzero doctor --json   # à joindre à une demande d'assistance
```

Vérifie l'horloge, la protection, les listes, le résolveur amont, la
passerelle elle-même (elle répond-elle ?), les appareils qui l'utilisent
(le routeur est-il réglé ?) et la mise à jour automatique. Le centre de
contrôle en montre la partie qui ne demande pas de sonde réseau (Réglages →
Diagnostic). Guide pour l'utilisateur : [guide](../../documentation/guide.md).

## Appareils du réseau

La passerelle note les appareils du réseau local qui l'interrogent : leur
adresse, le nombre de requêtes, leur adresse matérielle (table ARP) et le nom
que leur donne le routeur (DNS inverse). Jamais ce qu'ils demandent.

```sh
sudo -u adzero adzero device discovered
# 192.168.1.23     lgwebostv.lan   a4:5e:60:11:22:33   1520 req.  vu à l'instant  non déclaré
#                  adzero device add "lgwebostv" --kind webos --address 192.168.1.23
```

Le centre de contrôle les montre dans l'onglet Appareils (« Vus sur le
réseau ») : « Déclarer » les ajoute d'un geste, avec un type deviné d'après
leur nom ; on peut ensuite les renommer ou les exclure du filtrage. Ils sont
oubliés au bout de la durée de conservation de l'historique
(`ADZERO_RETENTION_DAYS`) ; `ADZERO_DISCOVERY=0` s'en passe.

## Ce que le service peut faire

L'unité [`systemd/adzero.service`](systemd/adzero.service) accorde le
minimum :

- un utilisateur dédié, sans droits d'administration ;
- la seule capacité `CAP_NET_BIND_SERVICE`, pour le port 53 ;
- l'écriture seulement dans `/var/lib/adzero` ; le reste du système est en
  lecture seule, `/home` est invisible ;
- les familles réseau IPv4, IPv6 et Unix ; les appels système d'un service
  ordinaire (`@system-service`) ;
- 256 Mo de mémoire au plus.

Arrêt : `SIGTERM` (envoyé par `systemctl stop`) arrête le service proprement,
après avoir écrit les dernières détections.

La CI installe le paquet sur une machine Ubuntu avec systemd, démarre le
service, vérifie un blocage, une réponse transmise, l'API, le centre de
contrôle en HTTPS (vérifié par curl avec l'autorité téléchargée) et
l'appairage, la mise à jour automatique (paquet falsifié refusé ; nouvelle
version installée sans question, configuration modifiée gardée), le
retrait pendant une mise à jour, l'arrêt propre puis la purge. Ces essais
portent sur le paquet `amd64` seulement : le paquet `arm64` est construit
(version de glibc vérifiée) et passé à lintian, mais ni installé ni
démarré par la CI. Une publication n'a lieu que si tout cela passe, et
publie les paquets mêmes que la CI a construits. Le service n'a pas encore
tourné sur la passerelle de référence (Raspberry Pi) : le binaire `arm64`
n'a été essayé qu'en émulation, hors de la CI.

## API locale

Pour un tableau de bord ou un script sur la passerelle elle-même :
décommenter `ADZERO_API=127.0.0.1:8053` dans `/etc/adzero/adzero.env`, puis

```sh
sudo -u adzero adzero api token     # le jeton, affiché une seule fois
sudo systemctl restart adzero
```

L'API n'écoute qu'en local ; voir [la référence](../../documentation/api.md).

## Centre de contrôle (iPhone, iPad, ordinateur)

Le centre de contrôle se pilote depuis n'importe quel appareil de la maison,
en HTTPS. Donner d'abord à la passerelle une **adresse fixe** (bail DHCP
réservé dans le routeur), puis dans `/etc/adzero/adzero.env` :

```sh
ADZERO_CONTROL=192.168.1.10          # l'adresse de la passerelle (port 8443)
```

```sh
sudo systemctl restart adzero
sudo journalctl -u adzero | grep -A1 "Centre de contrôle"   # adresse et empreinte
```

Sur l'iPhone, une seule fois : ouvrir `http://192.168.1.10:8443/` dans
Safari et suivre la page (profil, confiance, icône sur l'écran d'accueil).
Puis, pour chaque appareil :

```sh
sudo -u adzero adzero api pair        # code à saisir, valable 10 minutes
sudo -u adzero adzero api clients     # appareils appairés
sudo -u adzero adzero api revoke 2    # retirer un accès
```

L'autorité de la passerelle (`/var/lib/adzero/control/`) ne peut garantir
que des adresses du réseau local ; `adzero api certificate` affiche son
empreinte. La supprimer (puis redémarrer) en crée une nouvelle : il faut
alors réinstaller le profil sur chaque appareil. Le port 8443 n'a pas à être
ouvert vers Internet, et ne doit pas l'être : la passerelle refuse les
appareils hors du réseau local.

## Mise à jour d'ADZERO

Installé par paquet, ADZERO se met à jour **seul**, chaque jour, sans rien
demander : `adzero-upgrade.timer` cherche une nouvelle version publiée,
vérifie sa signature et l'installe ; le service redémarre et le journal de
sécurité le note. `ADZERO_AUTO_UPGRADE=0` dans `/etc/adzero/adzero.env` la
coupe, pour le minuteur comme pour `sudo adzero upgrade` ; installer
quand même la dernière version : `sudo adzero upgrade --auto 1`.
`sudo adzero upgrade --check` dit s'il y a une nouvelle version (avec les
réglages de `/etc/adzero/adzero.env`, comme le minuteur).
Une nouvelle version ne remplace jamais un `/etc/adzero/adzero.env`
modifié : son modèle est posé à côté, dans
`/etc/adzero/adzero.env.dpkg-dist`.
Détails : [mises à jour](../../documentation/mises-a-jour.md).

À la main : `sudo apt install ./adzero_<version>_<arch>.deb`. Depuis les
sources :

```sh
cargo build --release
sudo install -m 0755 target/release/adzero /usr/bin/adzero
sudo systemctl restart adzero
```

La base est migrée automatiquement au démarrage. Une base créée par une
version plus récente est refusée plutôt qu'abîmée.
