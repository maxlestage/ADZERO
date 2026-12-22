# Signatures (listes et paquets)

ADZERO signe et vérifie avec **minisign** (Ed25519) : un fichier
`.minisig` à côté du fichier signé, vérifié avec une clé publique connue
d'avance. Le format est exactement celui de l'outil
[minisign](https://jedisct1.github.io/minisign/) : on peut signer ou
vérifier avec lui comme avec `adzero` (la CI vérifie les deux sens).

## Ce qui est signé

| Quoi | Signé par | Vérifié par |
|---|---|---|
| Une liste de filtrage dont la source exige une clé | l'éditeur de la liste (`adzero signature sign` ou `minisign -S`) | la passerelle et les applications, à chaque mise à jour |
| Les paquets Debian de la passerelle et leur manifeste (`latest.json`) | le workflow Publication seulement, avec le secret `ADZERO_SIGNING_KEY` (la clé d'ADZERO), et seulement les paquets que la CI vient de construire sur le commit étiqueté (le paquet `amd64` y est aussi installé et essayé) | la passerelle elle-même avant toute mise à jour automatique ([mises à jour](mises-a-jour.md)) ; l'administrateur avant `apt install` |

Les applications iOS et Android sont signées par les magasins d'applications
(App Store, Google Play) : rien à ajouter.

## Ce qui est garanti

- **Authenticité.** Une version sans signature valide de la bonne clé n'est
  pas installée : la version en service reste, le refus est noté dans le
  journal de sécurité (`list-rejected`). C'est aussi le cas quand la
  signature est introuvable ; la mise à jour compte alors comme un échec
  (une panne du miroir reste possible), pas comme un refus.
- **Pas de rejeu.** La signature porte son heure (`timestamp:` du
  commentaire de confiance, signé). Une version signée plus tôt que celle en
  service est refusée : un miroir compromis ne peut pas remettre une
  ancienne liste, même bien signée.
- **Intégrité du commentaire.** Le commentaire de confiance est signé ; le
  commentaire non signé (première ligne) n'est pas utilisé.

Une signature ne remplace pas la validation : une liste signée est aussi
validée (texte, règles lisibles, pas de chute brutale) avant d'être
installée.

## Créer la clé d'ADZERO (une fois)

```sh
adzero signature keygen adzero        # adzero.key (secrète), adzero.pub
```

1. Copier `adzero.pub` dans `keys/adzero.pub` du dépôt (publique, versionnée).
2. Mettre le contenu de `adzero.key` dans le secret `ADZERO_SIGNING_KEY` du
   dépôt GitHub (Settings → Secrets and variables → Actions).
3. Garder une copie hors ligne de `adzero.key`, puis l'effacer de la machine.

La clé secrète n'est pas chiffrée (pour le workflow Publication, qui la lit
dans le secret `ADZERO_SIGNING_KEY`). Pour une clé protégée par
mot de passe, utiliser `minisign -G` et signer avec `minisign -S` : la
vérification d'ADZERO l'accepte de la même façon.

Qui signe quoi :

- **La CI** (`ci.yml`, à chaque envoi) n'utilise jamais `ADZERO_SIGNING_KEY`.
  Elle essaie toute la chaîne de signature avec une clé jetable, puis efface
  cette clé et ses signatures : l'artefact `adzero-deb` qu'elle produit
  contient des paquets **non signés**, qu'aucune signature ne garantit.
- **Le workflow Publication** (`release.yml`, sur une étiquette `v*`) est le
  seul à lire le secret. Il lance d'abord toute la CI sur le commit
  étiqueté ; si elle échoue, rien n'est signé ni publié. Il signe ensuite,
  avec la clé d'ADZERO, les paquets mêmes que cette CI a construits (le
  paquet `amd64` y est installé et essayé sous systemd, le paquet `arm64`
  seulement construit et passé à lintian), puis `latest.json`.
- Les paquets à vérifier avec `keys/adzero.pub` sont ceux des publications
  GitHub (GitHub Releases), à côté de leurs fichiers `.minisig`.

## Signer une liste

```sh
adzero signature sign pubs.txt --key adzero.key   # écrit pubs.txt.minisig
# publier pubs.txt et pubs.txt.minisig côte à côte
```

La signature est cherchée à l'adresse de la liste suivie de `.minisig`
(avant les paramètres : `l.txt?v=2` → `l.txt.minisig?v=2`).

## Exiger la signature d'une liste

Sur la passerelle :

```sh
adzero lists add pubs https://exemple.org/pubs.txt --public-key keys/adzero.pub
adzero lists key pubs RWS...           # ou pour une liste existante
adzero lists key pubs                  # affiche la clé exigée
adzero lists key pubs --remove         # n'en exige plus
```

Dans une application : `engine.setListPublicKey(name, "RWS...")`. Poser
une clé fait retélécharger et vérifier la version en service à la
prochaine mise à jour.

## Vérifier un paquet

```sh
minisign -Vm adzero_0.11.0_arm64.deb -p keys/adzero.pub
# ou, avec une passerelle déjà installée :
adzero signature verify adzero_0.11.0_arm64.deb --public-key keys/adzero.pub
```
