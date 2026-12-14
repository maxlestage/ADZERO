# Licences

ADZERO est propriétaire : voir [`LICENSE`](../LICENSE).

Les binaires distribués contiennent des composants libres dont les licences
exigent de reproduire les mentions. Elles sont générées par `cargo-about`
(licences acceptées : [`about.toml`](../about.toml)) :

| Fichier | Livré avec |
|---|---|
| `THIRD-PARTY-gateway.txt` | paquet Debian (`/usr/share/doc/adzero/THIRD-PARTY.txt`) |
| `THIRD-PARTY-mobile.txt` | bibliothèques Android et Apple, à afficher dans l'écran « Licences » des applications |

Après un changement de dépendances :

```sh
cargo install cargo-about --locked --features cli
licenses/generate.sh
```

La CI échoue si ces fichiers ne sont plus à jour, ou si une dépendance arrive
sous une licence non acceptée (pas de copyleft fort dans un produit
propriétaire). Les composants MPL-2.0 (UniFFI) sont utilisés sans
modification.
