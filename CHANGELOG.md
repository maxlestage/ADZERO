# Journal des modifications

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
