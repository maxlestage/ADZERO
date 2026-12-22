# Fuzzing

Les entrées qui viennent du réseau passent ici par des millions de variantes
aléatoires (libFuzzer) : aucune ne doit faire paniquer ADZERO, et les
propriétés de sûreté doivent tenir.

| Cible | Entrée | Propriétés vérifiées |
|---|---|---|
| `dns` | requêtes et réponses DNS, réponses PTR (noms des appareils) | SERVFAIL et réponse de blocage répondent à la requête (identifiant, question) ; une réponse acceptée sans question à une requête lue est une erreur à réessayer (FORMERR, SERVFAIL, NOTIMP, REFUSED) ; un nom d'appareil lu est un nom d'hôte valide |
| `tunnel` | paquets IPv4 et IPv6 du tunnel | un datagramme lu se reconstruit à l'identique, sens inversé |
| `lists` | listes de filtrage, noms de domaine | aucune règle d'un seul label ; domaines essentiels jamais bloqués ; forme canonique stable ; une marque cosmétique hors du commentaire de fin ne donne jamais de règle |
| `http` | octets reçus par le serveur HTTP de la passerelle | réponses HTTP/1.1 bien formées |
| `engine` | moteur mobile : paquet du tunnel, puis réponse du résolveur | réponse réinjectée lisible et dans le MTU ; jamais de réponse étrangère ; réponse du moteur : datagramme UDP lisible, ou RST bien formé (adresses et ports inversés, sommes de contrôle) à un segment TCP vers le port 53 |
| `release` | manifeste de publication `latest.json` | seuls des noms de paquet simples (`adzero_<version>_<arch>.deb`) sont acceptés |
| `signature` | fichiers `.minisig` et clés (minisign) | seule la vraie signature du contenu signé est acceptée ; pas de panique sur une clé ou une signature malformée |

```sh
rustup toolchain install nightly && cargo +nightly install cargo-fuzz
cargo +nightly fuzz run dns fuzz/corpus/dns fuzz/seeds/dns -- -max_total_time=300
```

`seeds/` : exemples valides écrits à la main, versionnés. `corpus/` : ce
que le fuzzer découvre, non versionné. La CI lance chaque cible 2 minutes à
chaque envoi et 20 minutes chaque semaine (`.github/workflows/fuzz.yml`) ;
une entrée qui fait planter est jointe au rapport.
