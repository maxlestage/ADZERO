# Passerelle ADZERO (Linux)

La passerelle protège tout le réseau domestique, y compris les appareils qui
ne peuvent rien installer (Smart TV Tizen et webOS) : elle sert de DNS aux
appareils, bloque les domaines publicitaires et les traqueurs, et transmet
le reste au résolveur amont.

Matériel : n'importe quelle machine Linux allumée en permanence (mini-PC,
Raspberry Pi, NAS, serveur domestique). Avec 200 000 domaines bloqués, le
service occupe environ 35 Mo de mémoire.

## Installation (systemd)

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
sudo -u adzero adzero lists add pubs https://exemple.org/liste-pubs.txt
sudo -u adzero adzero lists update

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

L'unité est vérifiée par `systemd-analyze verify` dans la CI ; elle n'a pas
encore été exercée sur la passerelle de référence.

## API locale

Pour un tableau de bord ou un script sur la passerelle elle-même :
décommenter `ADZERO_API=127.0.0.1:8053` dans `/etc/adzero/adzero.env`, puis

```sh
sudo -u adzero adzero api token     # le jeton, affiché une seule fois
sudo systemctl restart adzero
```

L'API n'écoute qu'en local ; voir [la référence](../../documentation/api.md).

## Mise à jour d'ADZERO

```sh
cargo build --release
sudo install -m 0755 target/release/adzero /usr/bin/adzero
sudo systemctl restart adzero
```

La base est migrée automatiquement au démarrage. Une base créée par une
version plus récente est refusée plutôt qu'abîmée.
