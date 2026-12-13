# Journal des modifications

## 0.2.0 — phase 2 : ADZERO NETWORK

- `adzero serve` : serveur DNS filtrant de la passerelle, UDP et TCP sur le
  même port, transmission au résolveur amont choisi par l'utilisateur.
- Fail-open : une requête incomprise est transmise telle quelle ; un
  résolveur amont muet donne SERVFAIL (le client réessaie) ; une liste
  devenue illisible laisse les règles précédentes en service.
- `adzero-dns` : lecture des requêtes et réponses de blocage (`0.0.0.0`,
  `::`, réponse vide pour les autres types), sans entrée/sortie.
- Listes par catégorie (publicités, traqueurs) ; les traqueurs bloqués sont
  comptés à part.
- Appareils reconnus par leur adresse IP (`adzero device address`) :
  exclusion et historique par appareil. Schéma de base 2.
- Rechargement à chaud toutes les 5 s : listes modifiées, liste blanche,
  appareils, pause.
- Détections écrites par lots, sans jamais ralentir une réponse ; historique
  détaillé purgé après 30 jours, statistiques conservées.
- Mesures sur 200 000 domaines : décision en 0,5 µs en moyenne (budget
  10 ms), 33 Mo en mémoire (objectif 50 Mo), 0,4 % de CPU au repos.

## 0.1.0 — phase 1 : ADZERO CORE

- Décisions de conception verrouillées : hybride avec cloud facultatif,
  moteur Rust et adaptateurs Swift/Kotlin, passerelle facultative.
- `adzero-core` : appareils (identifiant aléatoire, modes local et
  passerelle), détections avec niveau de confiance, politique de décision
  sûre (dans le doute, rien), statistiques au temps économisé mesuré.
- `adzero-rules` : listes hosts, domaines et Adblock (sous-ensemble sûr),
  listes blanches prioritaires, recherche par suffixe.
- `adzero-compatibility` : catalogue de 10 plateformes, fiches par
  combinaison, refus de toute compatibilité annoncée sans test.
- `adzero-storage` : base SQLite (10 tables), migrations, statistiques
  agrégées par jour, correction des faux positifs.
- `adzero` : commande d'administration locale.
