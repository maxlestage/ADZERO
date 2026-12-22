# Listes : les publicités de tous les pays

ADZERO filtre par **nom de domaine** (DNS) : il bloque les serveurs qui
envoient les publicités, sur tous les appareils du réseau. Pour couvrir les
publicités du monde entier, il s'abonne d'office à un catalogue de listes
(`crates/adzero-update/catalog.toml`) : des listes mondiales faites pour le
DNS, et une liste par région ou par langue.

## Ajoutées sans rien demander

- **Passerelle** : au démarrage du service, les listes du catalogue qui
  n'ont jamais été proposées sont ajoutées, puis téléchargées. Une liste
  ajoutée au catalogue par une nouvelle version d'ADZERO l'est aussi.
- **iPhone, iPad, Android** : au lancement de l'application (et de son
  extension VPN), même chose, avec la version allégée du catalogue ;
  téléchargées à la mise à jour suivante (une minute après le démarrage de
  la protection, puis chaque jour).
- **Une liste retirée par l'utilisateur n'est jamais remise.** Une source
  de l'utilisateur du même nom est gardée telle quelle.
- `ADZERO_CATALOG=0` (passerelle) pour se passer du catalogue ;
  `adzero lists catalog` le montre, `--add` l'ajoute à la main.

Chaque liste reste validée avant d'entrer en service (texte, règles
lisibles, pas de chute brutale) et mise à jour chaque jour.

## Ce qu'il contient (mesuré le 20 décembre 2026)

| Liste | Zone | Domaines | Passerelle | Téléphone |
|---|---|---|---|---|
| AdGuard DNS filter | Monde | 207 000 | oui | |
| HaGeZi Multi NORMAL | Monde | 180 000 | oui | |
| HaGeZi Multi LIGHT | Monde (sites les plus visités) | 93 000 | | oui |
| StevenBlack Unified hosts | Monde | 92 000 | oui | |
| AdGuard Mobile Ads | Monde (publicités des applications) | 900 | oui | oui |
| 32 listes régionales | Albanie, Allemagne/Suisse/Autriche, pays arabophones, Bulgarie, Chine/Taïwan, Corée, Croatie/Serbie/Bosnie, Espagne et Amérique latine, Espagne/Portugal/Brésil, Estonie, France/Belgique/Canada, Grèce/Chypre, Hongrie, Indonésie/Malaisie, Islande, Israël, Italie, Japon, Lettonie, Lituanie, Macédoine du Nord, Norvège/Danemark, Pays-Bas, Pologne, Roumanie/Moldavie, Russie et voisins (compteurs), Slovénie, Suède, Tchéquie/Slovaquie, Turquie, Ukraine, Viêt Nam | 1 à 6 000 chacune | oui | oui |

- **Passerelle** : environ 386 000 domaines distincts ; 50 Mo de mémoire
  (53 Mo au plus fort), mesuré avec le binaire de production.
- **Téléphone** : environ 100 000 domaines, choisis pour rester sous la
  limite de mémoire de la Network Extension d'iOS (de l'ordre de 50 Mo) ;
  à mesurer sur un appareil réel avant de rien promettre (voir
  [ffi.md](ffi.md), « Mémoire »).

Ces chiffres précèdent l'écart des règles de script et de filtrage HTML
précédées d'un nom de domaine (`site.fr#$#...`, `site.fr#%#...`) : une
liste régionale peut désormais compter quelques domaines de moins
(`adzero rules lint` le montre).

## Ce qu'un filtre DNS ne peut pas faire

Les listes régionales sont faites pour les navigateurs : la plupart de
leurs règles cachent des emplacements dans la page (règles cosmétiques) ou
visent un chemin précis. Un filtre DNS ne voit que le nom du serveur : il
n'applique que leurs règles de domaine entier ; une règle cosmétique ou de
script est écartée même quand elle commence par un nom de domaine
([D5.5](decisions.md#d5-règles-de-sûreté-inscrites-dans-le-code)). C'est pourquoi une liste
régionale n'apporte souvent que quelques dizaines de domaines, et pourquoi
les listes mondiales faites pour le DNS (qui reprennent des sources
régionales) font l'essentiel du travail.

Ne sont pas dans le catalogue, faute d'un seul domaine utilisable par un
filtre DNS : les listes de l'Inde, de la Thaïlande, de l'Iran, de la
Finlande et la liste principale RU AdList (décembre 2026). Les serveurs
publicitaires de ces pays restent couverts par les listes mondiales.

Les publicités insérées dans le flux vidéo ne sont jamais bloquées par le
réseau (D5) : le programme ne doit pas être coupé.

## Licences

Les listes sont téléchargées par l'appareil chez leur éditeur, jamais
redistribuées par ADZERO ; chacune garde la licence de son éditeur
(GPL-3.0 pour AdGuard et HaGeZi, MIT pour StevenBlack, GPL-3.0 ou
CC BY-SA 3.0 pour la famille EasyList...).

## Ajouter une liste au catalogue

Une entrée dans `catalog.toml` (nom, titre, adresse HTTPS, catégorie, zone,
pays, profils). Avant de l'ajouter : la télécharger et la lire avec
`adzero rules lint` ; elle doit contenir des règles de domaine entier. Les
essais vérifient noms, adresses et profils (`cargo test -p adzero-update`).
