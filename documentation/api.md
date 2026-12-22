# API (`/api/v1`) et centre de contrôle

L'API HTTP/JSON de la passerelle, pour le centre de contrôle et les
applications. Deux façons de la servir, éteintes par défaut :

- **Locale** : `adzero serve --api 127.0.0.1:8053` (`ADZERO_API`), en HTTP,
  pour un script ou un tunnel SSH. Le centre de contrôle y est aussi servi
  (`http://127.0.0.1:8053/`).
- **Sur le réseau local, chiffrée** : `adzero serve --control 192.168.1.10`
  (`ADZERO_CONTROL`, port 8443 par défaut) : le centre de contrôle et l'API
  en HTTPS, pour l'iPhone, l'iPad et les autres appareils de la maison.

## Sécurité

- **Locale, ou HTTPS sur le réseau local.** `--api` refuse une adresse qui
  n'est pas `127.0.0.1` ou `::1`. `--control` exige une adresse privée de
  la passerelle (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`,
  `fc00::/7`, `fe80::/10`) et ne sert que les appareils dont l'adresse est
  privée. En clair, ce port ne sert que la page d'installation, le profil,
  le certificat de l'autorité et les trois fichiers de la page
  (`/app.css`, `/icon.svg`, `/icons/apple-touch-icon.png`) ; l'API y répond
  403, et tout le reste (autres fichiers, pages, écritures) est renvoyé
  vers HTTPS (308).
- **Autorité limitée au réseau local.** Au premier démarrage, la passerelle
  crée son autorité de certification (ECDSA P-256, dans
  `/var/lib/adzero/control/`, lisible par elle seule). Une **contrainte de
  noms critique** (RFC 5280) la limite aux adresses privées ci-dessus et aux
  noms en `.local` et `.home.arpa` : installée sur un iPhone, elle ne peut
  pas garantir un site d'Internet, même si sa clé était volée. Son
  certificat porte aussi l'usage étendu `serverAuth` seul, et sa contrainte
  de noms n'admet aucune adresse de courriel réelle (sous-arbre `rfc822Name`
  « invalid ») : un certificat de courriel émis avec sa clé est refusé, et
  l'usage étendu limite l'autorité à TLS chez les vérificateurs qui
  l'appliquent aux autorités (pas OpenSSL pour la signature de logiciel ;
  sur iPhone et iPad, une autorité installée par profil n'est de toute façon
  approuvée que pour TLS). Ces deux
  protections ne valent que pour une autorité créée par ADZERO 0.14.0 ou
  plus récent (l'autorité naît au premier démarrage du centre de
  contrôle) ; une autorité plus ancienne est gardée telle quelle. Pour la
  recréer : effacer `/var/lib/adzero/control/` et redémarrer le service ;
  sur chaque appareil, supprimer l'ancien profil ADZERO (Réglages →
  Général → VPN et gestion de l'appareil), installer le nouveau, puis
  réactiver la confiance (Réglages → Général → Informations → Réglages des
  certificats). Sans cette suppression, l'ancien profil, dont l'identifiant
  dépend de l'autorité, reste installé et approuvé à côté du nouveau. Les
  appairages sont gardés. Le certificat
  du serveur (adresse d'écoute et `<machine>.local`) dure 90 jours ; il est
  renouvelé en mémoire après 60 jours, sa clé n'est jamais écrite. TLS 1.2
  et 1.3 (rustls).
- **Jeton obligatoire.** Chaque requête, sauf `GET /health` et
  `POST /pair`, porte `Authorization: Bearer <jeton>` :
  - le jeton principal, créé par `adzero api token` et affiché une seule
    fois (un nouveau remplace le précédent) ;
  - ou le jeton d'un **appareil appairé** : un par appareil, révocable seul
    (`adzero api clients`, `adzero api revoke N`, ou depuis le centre de
    contrôle).

  Seules les empreintes SHA-256 sont gardées. Sans jeton principal ni
  appareil appairé, l'API répond 503 à tout.
- **Appairage.** `adzero api pair` (ou `POST /pairing` depuis un appareil
  appairé) crée un code de 8 caractères, valable 10 minutes, à usage unique ;
  5 essais manqués l'effacent. Un nouveau code remplace le précédent.
- **Pas de CORS** : une page d'un autre site ne peut pas piloter l'API. Le
  centre de contrôle est servi par la passerelle elle-même (même origine),
  avec une politique de contenu stricte (aucun script en ligne, aucune
  ressource extérieure) et `X-Frame-Options: DENY`.
- **HTTP minimal.** Corps de 64 Kio au plus, de taille connue
  (`Content-Length`) ; un corps découpé (`Transfer-Encoding`) est refusé
  (501), ce qui écarte les requêtes ambiguës. En-têtes de 16 Kio au plus.
  Réponses de l'API `Cache-Control: no-store`.
- **Délais et connexions bornés**, en clair comme en HTTPS :
  - 15 s au plus pour chaque lecture (une connexion inactive est fermée
    sans réponse), et 15 s pour toute la poignée de main TLS ;
  - 30 s pour recevoir une requête entière (en-têtes et corps), à compter
    de son premier octet ; au-delà, réponse 408 si un début de requête a
    été lu, sinon fermeture. Un client qui envoie un octet de temps en temps
    ne fait donc pas durer une requête plus de 45 s ;
  - écritures bornées à 15 s par appel ;
  - 200 requêtes au plus par connexion, 64 connexions simultanées ;
  - sur le port du centre de contrôle seulement, 16 connexions simultanées
    au plus par adresse (chaque adresse IPv6 compte à part). L'API locale
    n'a pas cette limite, ses clients partageant `127.0.0.1` ou `::1`.

  Une connexion refusée faute de place est fermée sans réponse.

```sh
TOKEN=$(sudo -u adzero adzero api token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8053/api/v1/status
# Sur le réseau, avec l'autorité de la passerelle :
curl -o ca.der http://192.168.1.10:8443/adzero-ca.crt
openssl x509 -inform der -in ca.der -out ca.pem
curl --cacert ca.pem -H "Authorization: Bearer $TOKEN" https://192.168.1.10:8443/api/v1/status
```

## Installer le centre de contrôle sur iPhone

Une fois par appareil : ouvrir `http://<passerelle>:8443/` dans Safari et
suivre la page. Le profil (`adzero.mobileconfig`) installe l'autorité et
l'icône ADZERO sur l'écran d'accueil ; il faut ensuite activer la confiance
(Réglages → Général → Informations → Réglages des certificats). L'empreinte
SHA-256 à comparer est affichée par la page, au démarrage du service et par
`adzero api certificate`. Puis ouvrir ADZERO et saisir le code de
`adzero api pair`.

Le centre de contrôle (`/`) est une application web installable : service
worker (interface lisible hors ligne, avec les dernières données),
manifeste, icônes et écrans de démarrage iPhone et iPad, zones sûres, mode
sombre. Onglets : Accueil (état, pause, statistiques, derniers blocages),
Historique (débloquer un domaine), Appareils (appareils du réseau, accès au
centre de contrôle, codes d'appairage), Réglages (liste blanche,
plateformes, listes, journal de sécurité, déconnexion).

| Chemin (en clair et en HTTPS) | Contenu |
|---|---|
| `/` (en clair), `/setup` | Page d'installation (empreinte, étapes) |
| `/adzero.mobileconfig` | Profil iOS et iPadOS : autorité et icône de l'écran d'accueil |
| `/adzero-ca.crt`, `/adzero-ca.pem` | Certificat de l'autorité (DER, PEM) |

## Points d'accès

| Méthode | Chemin | Corps | Rôle |
|---|---|---|---|
| GET | `/health` | | Vivant ? (sans jeton) |
| GET | `/status` | | Protection, appareils, statistiques, catalogue |
| GET | `/statistics` | | Statistiques cumulées |
| GET | `/devices` | | Appareils |
| GET | `/diagnostics` | | Diagnostic d'après la base : `errors`, `warnings`, `checks` (`id`, `level` `ok`/`warning`/`error`, `summary`, `remedy`) ; les sondes réseau sont dans `adzero doctor` |
| GET | `/network/clients` | | Appareils vus sur le réseau (ils interrogent la passerelle) : `address`, `hostname` (donné par le routeur), `mac`, `first_seen`, `last_seen`, `queries`, `device` (identifiant de l'appareil déclaré à cette adresse, sinon `null`), `suggested_name`, `suggested_kind` ; à déclarer avec `POST /devices` |
| POST | `/devices` | `{"name", "kind", "address"?}` | Ajoute un appareil (201) |
| GET | `/devices/{id}` | | Un appareil |
| PATCH | `/devices/{id}` | `{"name"?, "excluded"?, "address"?}` | Modifie ; `"address": null` retire l'adresse |
| DELETE | `/devices/{id}` | | Supprime |
| GET | `/detections?limit=N` | | Historique (50 par défaut, 500 au plus) |
| POST | `/detections/{id}/false-positive` | | Faux positif : le domaine bloqué passe en liste blanche |
| GET | `/allowlist` | | Liste blanche des domaines |
| POST | `/allowlist` | `{"domain"}` | Ajoute (201 ; 200 s'il y était) |
| DELETE | `/allowlist/{domain}` | | Retire |
| GET | `/platforms` | | Catalogue et liste blanche des plateformes |
| PUT | `/platforms/{slug}/allowlisted` | `{"allowlisted": bool}` | Liste blanche d'une plateforme |
| GET | `/compatibility` | | Fiches de compatibilité écrites ; toute autre combinaison est `unknown` |
| GET | `/lists` | | Listes téléchargées et leur état ; `signing_key_id` (clé dont la signature est exigée, sinon `null`), `signed_at` (heure signée de la version en service) et `rolled_back` (retour arrière en vigueur : la source sert encore la version annulée, qui n'est pas réinstallée ; `last_error` en donne l'explication, ce n'est pas une erreur). La clé se pose sur la passerelle (`adzero lists key`), pas par l'API |
| POST | `/lists/{name}/update` | `{"force"?}` (facultatif) | Télécharge, valide, installe : `{"result": "installed"`, `"unchanged"`, `"rejected"` ou `"failed"`, …`}`. L'API reste disponible pendant le téléchargement (jusqu'à quelques minutes) ; une seconde demande pour la même liste reçoit 409 tant que la première n'est pas finie. Si la source change entre-temps (adresse, étiquette), rien n'est installé (`failed`) |
| POST | `/lists/{name}/rollback` | | Remet la version précédente (409 s'il n'y en a pas). Le retour arrière dure : tant que la source sert la version annulée, les mises à jour ne la réinstallent pas (`rejected`, noté comme dernière erreur de la liste) ; une autre version s'installe normalement, un second retour arrière remet la version annulée |
| GET | `/pause` | | État de la pause |
| PUT | `/pause` | `{"minutes"}` (1 à 10 080) | Met en pause |
| DELETE | `/pause` | | Reprend la protection |
| GET | `/security-events?limit=N` | | Journal de sécurité |
| POST | `/pair` | `{"code", "name"}` | Appaire un appareil (sans jeton) : 201 `{"token", "client"}` ; 403 si le code est faux ou expiré |
| POST | `/pairing` | | Crée un code d'appairage : 201 `{"code", "expires_at"}` |
| GET | `/clients` | | Appareils appairés (`"current"` : celui qui appelle) |
| DELETE | `/clients/{id}` | | Révoque un appareil appairé |

Erreurs : `{"error": "message en français"}` avec 400 (requête invalide,
champ inconnu), 401 (jeton), 403 (code d'appairage ; API en clair), 404,
405, 408 (requête trop lente), 409 (conflit : adresse déjà prise, liste
existante, mise à jour de la liste déjà en cours, pas de version
précédente), 413 (corps trop grand), 431 (en-têtes trop grands ou trop
nombreux), 500, 501 (corps découpé), 503 (API
sans jeton ni appareil appairé).

Les identifiants, slugs et noms de champs sont stables : en ajouter, ne
jamais en renommer.
