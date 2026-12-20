# Décisions de conception verrouillées

Validées le 13 décembre 2026, au lancement du développement. Une décision
verrouillée ne change que par une nouvelle entrée datée dans ce fichier, qui
dit ce qu'elle remplace et pourquoi.

## D1. Infrastructure : hybride, cloud facultatif

**Choix retenu :** hybride avec cloud facultatif, conçu « local d'abord ».

- Toutes les fonctions locales (filtrage, détection, décision, statistiques,
  historique) marchent sans réseau ni compte. La base SQLite locale est la
  source de vérité.
- Le cloud ne sert qu'à des services facultatifs : synchronisation chiffrée
  entre appareils (ADZERO SYNC), distribution des règles et des modèles
  (ADZERO UPDATE). Un utilisateur qui le refuse garde un produit complet en
  mode local.
- Écartés : « cloud centralisé » (contraire à la confidentialité et au
  fonctionnement hors ligne) ; « 100 % local » strict (pas de mise à jour
  rapide des règles ni de synchronisation, pourtant demandées aux §4.5 et §14).

## D2. Langages : Rust pour le moteur, Swift et Kotlin pour les adaptateurs

**Choix retenu :** Rust intégral pour le moteur ; Swift (iOS, iPadOS, tvOS) et
Kotlin (Android, Android TV) uniquement comme adaptateurs système.

- Toute la logique métier (règles, décisions, classification, statistiques,
  stockage) est dans les crates Rust.
- Un adaptateur ne fait que relier le moteur à l'API du système :
  `NEPacketTunnelProvider` / `NEDNSProxyProvider` côté Apple, `VpnService`
  côté Android. Il ne prend aucune décision.
- Écarté : « Rust uniquement » — impossible, car Network Extension et
  `VpnService` exigent du code Swift ou Kotlin enregistré auprès du système.

## D3. Passerelle : facultative, fonctionnalités réseau complètes

**Choix retenu :** la passerelle Linux est facultative et offre toutes les
fonctions réseau.

- Elle protège les appareils qui ne peuvent rien héberger (Smart TV Tizen et
  webOS) : c'est le mode `gateway` des appareils (`DeviceKind::default_mode`).
- Les appareils qui le permettent (iPhone, iPad, Android) fonctionnent seuls
  en mode `local`.
- Écartés : passerelle obligatoire (barrière à l'entrée) ; applications
  seules (pas de couverture des Smart TV).

## D4. Les autres décisions du §22

| Élément | Décision |
|---|---|
| Nom | ADZERO |
| Moteur | ADZERO CORE (`crates/adzero-core`) |
| IA | Locale ; aucune vidéo envoyée à un serveur |
| Base de données | SQLite (`crates/adzero-storage`) |
| Synchronisation | Facultative et chiffrée |
| Applications | iOS, iPadOS, tvOS, Android, Android TV |
| Modèle économique | Free + Premium + Lifetime (prix à valider) |
| Fonctionnement | Automatique lorsque le système le permet |

## D5. Règles de sûreté inscrites dans le code

Ces règles du cahier des charges sont appliquées par le moteur et protégées
par des tests de non-régression :

1. **Dans le doute, rien.** Sous le seuil d'action (95 % par défaut), une
   détection est au plus signalée (`adzero_core::decide`).
2. **Aucune action hors de celles autorisées.** `Action` ne connaît que :
   ne rien faire, signaler, bloquer une requête, utiliser le saut **officiel**
   d'un lecteur. Couper un segment vidéo ou toucher aux DRM n'existe pas.
3. **Une publicité intégrée au flux n'est jamais bloquée par le réseau** : ses
   segments arrivent avec ceux du programme, la bloquer couperait le film.
4. **Une exception l'emporte toujours sur un blocage** (`adzero_rules::RuleSet`).
5. **Une règle de portée incertaine est écartée**, pas élargie au domaine
   entier ; une règle d'un seul label (`com`) est refusée.
6. **Aucune compatibilité annoncée sans test documenté.** Le référentiel est
   refusé au chargement si une fiche affirme une compatibilité ou une capacité
   sans vérification (`adzero_compatibility::Matrix`). Sans test validé,
   aucun saut n'est jamais demandé à un lecteur.
7. **Le temps économisé n'est compté que s'il est mesuré** sur une publicité
   effectivement neutralisée ; la base refuse un résultat « neutralisé » pour
   une action qui ne neutralise rien.
8. **Fail-open.** Une requête DNS incomprise est transmise telle quelle ;
   une liste illisible laisse les règles précédentes en service ;
   l'enregistrement d'une détection ne retarde jamais une réponse.
9. **Domaines essentiels jamais bloqués.** Détection de portail captif,
   test de connectivité et heure réseau (`adzero_rules::ESSENTIAL_DOMAINS`)
   passent quelle que soit la liste : les bloquer couperait le réseau, pas
   une publicité.
10. **Une liste n'entre en service que si elle est saine** (UTF-8, règles
    lisibles, pas de chute brutale) ; sinon la version en service reste, et
    la précédente est toujours disponible pour un retour arrière.
11. **Aucune donnée de visionnage n'est stockée.** Une détection ne porte ni
   titre ni contenu ; un nom d'hôte n'est gardé que pour une requête
   publicitaire effectivement bloquée, afin de pouvoir corriger un faux positif.

## D6. Centre de contrôle : HTTPS local, autorité de la passerelle

Le centre de contrôle est une application web servie par la passerelle, pas
un service en ligne : rien ne quitte le réseau de la maison (D1).

- **HTTPS obligatoire sur le réseau.** Un navigateur n'installe une
  application web et n'active son service worker que dans un contexte sûr ;
  et un jeton ne doit pas circuler en clair sur le Wi-Fi. Le HTTP en clair
  ne sert que la page d'installation, le profil et le certificat.
- **Une autorité par passerelle, limitée au réseau local.** Pas d'autorité
  publique possible pour une adresse privée. L'autorité créée par la
  passerelle porte une contrainte de noms critique (adresses privées,
  `.local`, `.home.arpa`) : installée sur un iPhone, elle ne peut rien
  garantir d'autre, même volée. Les vérificateurs qui l'appliquent (rustls,
  OpenSSL) sont testés par la CI.
- **Un jeton par appareil, obtenu par un code court.** Saisir un jeton de
  64 caractères sur un téléphone est impraticable ; un code de 8 caractères,
  10 minutes, usage unique, 5 essais, l'est. Chaque appareil se révoque seul.
- **Un serveur HTTP minimal plutôt qu'une pile asynchrone.** Quelques
  dizaines de requêtes par minute au plus : un fil par connexion suffit.
  Corps de taille connue seulement, pas de corps découpé : aucune
  ambiguïté d'analyse possible.

## D7. Signatures : minisign (Ed25519)

- **Un format existant plutôt qu'un format maison.** Le format minisign
  est court, documenté, et son outil de référence existe partout (Debian,
  Homebrew) : un éditeur de liste peut signer sans ADZERO, et un
  administrateur vérifier un paquet sans ADZERO. La CI vérifie les deux sens.
- **Signatures préhachées seulement** (BLAKE2b-512), l'ancien format est
  refusé ; vérification stricte d'Ed25519 (clés faibles et signatures non
  canoniques refusées).
- **L'heure signée bloque le rejeu.** Une version signée plus tôt que celle
  en service est refusée. Une signature sans heure est refusée.
- **Rust pur.** `ed25519-dalek` et `blake2`, sans code C : la même
  vérification tourne sur la passerelle, sous Android et sous iOS.
- **La clé se pose sur la passerelle, pas par l'API.** Changer la clé d'une
  liste est une décision d'administrateur (`adzero lists key`) ; l'API la
  montre sans permettre de la changer.

## D8. Mises à jour silencieuses, listes de tous les pays d'office

- **Rien à demander, tout à vérifier.** Les mises à jour (listes et
  logiciel) s'installent sans question à l'utilisateur, mais jamais sans
  signature valide ni vers une version plus ancienne. Le journal de
  sécurité garde la trace de chaque changement de version.
- **Le logiciel des téléphones passe par les magasins.** iOS et Android
  n'autorisent pas une application à se remplacer elle-même ; les mises à
  jour automatiques de l'App Store et de Google Play sont le seul chemin
  silencieux.
- **Catalogue d'office, choix respecté.** Les listes recommandées sont
  ajoutées sans rien demander ; une liste retirée par l'utilisateur ne
  revient pas.
- **Deux profils.** La passerelle prend les listes complètes ; les
  téléphones une version allégée (≈ 100 000 domaines), la mémoire d'une
  Network Extension iOS étant limitée.
- **Listes Adblock acceptées pour leurs domaines.** Une liste régionale
  faite pour les navigateurs n'est plus refusée à cause de ses règles
  cosmétiques : son en-tête Adblock la distingue d'une page d'erreur.
