# Guide d'ADZERO

Ce guide s'adresse à celles et ceux qui installent ADZERO chez eux. Pas
besoin d'être informaticien : il faut savoir ouvrir les réglages de sa box
(ou de son routeur) et taper quelques commandes recopiées d'ici.

## ADZERO en deux mots

ADZERO bloque les **serveurs** qui envoient les publicités et les
traqueurs, pour tous les appareils de la maison, téléviseurs compris. Tout
se passe chez vous : aucun compte, aucun cloud, rien de ce que vous
regardez n'est enregistré.

Ce qu'ADZERO **ne fait pas** : il ne coupe jamais une vidéo. Une publicité
insérée dans le flux d'un film ou d'une série (c'est le cas de beaucoup de
plateformes de streaming) arrive en même temps que le programme ; la bloquer
couperait le film. ADZERO la laisse passer. Il ne contourne aucune
protection (DRM) et ne demande aucun identifiant de plateforme.

## Passerelle ou application ?

| | Passerelle | Application |
|---|---|---|
| Protège | tous les appareils de la maison, téléviseurs compris | le téléphone ou la tablette où elle est installée, partout |
| Matériel | un petit ordinateur allumé en permanence (Raspberry Pi, mini-PC, NAS) | rien |
| Réglage | une fois, dans la box | aucun |

Les deux se complètent : la passerelle pour la maison (et les téléviseurs,
qui ne peuvent rien installer), l'application pour le téléphone dehors.

## Installer la passerelle

Il faut une machine Linux (Debian, Ubuntu, Raspberry Pi OS 64 bits)
branchée au réseau, de préférence par câble.

1. **Une adresse fixe pour la passerelle.** Dans la box, rubrique DHCP
   (ou « baux », « réservations »), réserver une adresse pour la machine,
   par exemple `192.168.1.10`. Ainsi elle ne change jamais.
2. **Installer le paquet** (`amd64` pour un mini-PC, `arm64` pour un
   Raspberry Pi) :

   ```sh
   sudo apt install ./adzero_<version>_arm64.deb
   ```

3. **Dire à ADZERO où envoyer ce qu'il ne bloque pas** : l'adresse de la
   box, en général `192.168.1.1` (ou `192.168.0.1`).

   ```sh
   sudoedit /etc/adzero/adzero.env      # décommenter et adapter ADZERO_UPSTREAM=192.168.1.1
   sudo systemctl enable --now adzero
   ```

Au premier démarrage, ADZERO ajoute et télécharge les listes de blocage
recommandées : les publicités du monde entier et de chaque région
([détail](listes.md)). Rien d'autre à faire. Il se met ensuite à jour tout
seul, chaque jour ([mises à jour](mises-a-jour.md)).

## Régler le routeur

C'est l'étape qui fait passer les appareils de la maison par ADZERO.

1. Dans la box, ouvrir les réglages **DHCP** (parfois « réseau local »,
   « LAN »).
2. Dans **serveur DNS** (ou « DNS principal »), mettre l'adresse de la
   passerelle : `192.168.1.10` dans notre exemple.
3. **DNS secondaire** : deux choix.
   - Le laisser vide (ou y mettre aussi la passerelle) : tout est filtré,
     mais si la passerelle s'arrête, Internet s'arrête aussi.
   - Y mettre la box : si la passerelle s'arrête, Internet continue, sans
     filtrage ; en contrepartie, certains appareils interrogent parfois le
     DNS secondaire, qui ne filtre pas.
4. Enregistrer, puis **éteindre et rallumer le Wi-Fi** des appareils (ou
   les redémarrer) pour qu'ils prennent le nouveau réglage.

Si la box ne permet pas de changer le DNS (certaines box d'opérateur) :
régler le DNS à la main sur chaque appareil (réglages Wi-Fi → DNS manuel →
adresse de la passerelle).

Si la box distribue aussi un DNS en IPv6, certains appareils peuvent
l'utiliser et contourner la passerelle : le diagnostic le laisse voir
(peu d'appareils vus). Désactiver dans la box l'annonce de son propre DNS
IPv6, si elle le permet.

## Vérifier que tout marche

```sh
sudo -u adzero adzero doctor
```

Le diagnostic dit ce qui va (✓), ce qui est à surveiller (!) et ce qui ne
va pas (✗), avec à chaque fois quoi faire. Le centre de contrôle montre le
même diagnostic (Réglages → Diagnostic).

```sh
sudo -u adzero adzero device discovered    # les appareils qui utilisent la passerelle
sudo -u adzero adzero status               # protection, publicités bloquées
```

## Le centre de contrôle (iPhone, iPad, ordinateur)

Une application web servie par la passerelle, chiffrée (HTTPS), pour tout
gérer depuis son téléphone : protection, pause, appareils, listes,
déblocage d'un site, diagnostic. Installation : voir
[la passerelle](../apps/gateway/README.md), « Centre de contrôle ».

## Les applications iPhone, iPad et Android

L'application crée un « VPN » qui reste **sur le téléphone** : seules les
questions DNS y passent, rien ne quitte l'appareil. Les listes
recommandées (version allégée pour les téléphones) sont ajoutées d'office.
Voir [Android](../apps/android/README.md) et [iOS](../apps/ios/README.md).

## Un site ou une application ne marche plus

Une liste peut parfois bloquer un serveur utile (un « faux positif »).

- **Débloquer le domaine** : dans le centre de contrôle, Historique →
  « Débloquer » sur la ligne en cause ; ou `adzero false-positive <n°>`
  (numéro donné par `adzero history`). Le domaine passe sur la liste
  blanche, tout de suite.
- **Mettre en pause** 15 minutes, le temps de vérifier : Accueil → Pause
  (ou `adzero pause 15`).
- **Exclure un appareil** du filtrage (une console, un téléviseur
  capricieux) : Appareils → déclarer l'appareil, puis décocher « Filtrer ».
- **Retirer une liste** : `adzero lists disable <nom>` (une liste retirée
  du catalogue n'est jamais remise d'office).

## Ce qu'ADZERO garde

Sur la passerelle seulement, jamais ailleurs :

- les publicités et traqueurs **bloqués** (nom du serveur, heure, appareil),
  pour pouvoir corriger un faux positif ; effacés au bout de 30 jours
  (`ADZERO_RETENTION_DAYS`) ;
- les appareils du réseau : adresse, nombre de requêtes, adresse matérielle,
  nom donné par la box ; jamais ce qu'ils consultent ;
- des statistiques agrégées (nombre de publicités bloquées).

Rien de ce que vous regardez n'est enregistré, et rien n'est envoyé.

## Désinstaller

```sh
sudo apt remove adzero     # garde la configuration et les statistiques
sudo apt purge adzero      # efface tout
```

Puis remettre dans la box le DNS d'origine (la box elle-même).

## Assistance

Joindre le diagnostic à toute demande d'aide :

```sh
sudo -u adzero adzero doctor --json > diagnostic.json
```

Il ne contient ni ce que vous regardez, ni les sites consultés : seulement
l'état de la passerelle (horloge, listes, réponses DNS, mises à jour).
