# API locale (`/api/v1`)

L'API HTTP/JSON de la passerelle, pour le futur Control Center et les
applications. Elle démarre avec `adzero serve --api 127.0.0.1:8053` (ou
`ADZERO_API` dans `/etc/adzero/adzero.env`) ; elle est éteinte par défaut.

## Sécurité

- **Locale seulement.** Une adresse d'écoute qui n'est pas `127.0.0.1` ou
  `::1` est refusée. L'accès depuis le réseau, chiffré (TLS) et associé aux
  appareils, viendra avec le Control Center (phase 8).
- **Jeton obligatoire.** `adzero api token` crée un jeton et l'affiche une
  seule fois ; seule son empreinte SHA-256 est gardée, comparée en temps
  constant. Un nouveau jeton remplace le précédent. Chaque requête, sauf
  `GET /api/v1/health`, porte `Authorization: Bearer <jeton>`. Sans jeton
  créé, l'API répond 503 à tout.
- **Pas de CORS** : une page web ouverte dans un navigateur ne peut pas
  piloter l'API. Corps limités à 64 Kio ; réponses `Cache-Control: no-store`.

```sh
TOKEN=$(sudo -u adzero adzero api token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8053/api/v1/status
```

## Points d'accès

| Méthode | Chemin | Corps | Rôle |
|---|---|---|---|
| GET | `/health` | | Vivant ? (sans jeton) |
| GET | `/status` | | Protection, appareils, statistiques, catalogue |
| GET | `/statistics` | | Statistiques cumulées |
| GET | `/devices` | | Appareils |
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
| GET | `/lists` | | Listes téléchargées et leur état |
| POST | `/lists/{name}/update` | `{"force"?}` (facultatif) | Télécharge, valide, installe |
| POST | `/lists/{name}/rollback` | | Remet la version précédente (409 s'il n'y en a pas) |
| GET | `/pause` | | État de la pause |
| PUT | `/pause` | `{"minutes"}` (1 à 10 080) | Met en pause |
| DELETE | `/pause` | | Reprend la protection |
| GET | `/security-events?limit=N` | | Journal de sécurité |

Erreurs : `{"error": "message en français"}` avec 400 (requête invalide,
champ inconnu), 401 (jeton), 404, 405, 409 (conflit : adresse déjà prise,
liste existante), 413 (corps trop grand), 500, 503 (API sans jeton).

Les identifiants, slugs et noms de champs sont stables : en ajouter, ne
jamais en renommer.
