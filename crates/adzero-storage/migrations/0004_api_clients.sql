-- ADZERO : schéma version 4.
--
-- Appareils appairés au centre de contrôle (iPhone, ordinateur...). Chacun a
-- son propre jeton, révocable seul ; seule son empreinte SHA-256 est gardée.
CREATE TABLE api_clients (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    token_sha256 TEXT    NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
    created_at   INTEGER NOT NULL,
    last_seen    INTEGER
) STRICT;
