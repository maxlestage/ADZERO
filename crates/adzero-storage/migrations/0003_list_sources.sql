-- ADZERO : schéma version 3.
--
-- Sources des listes de filtrage téléchargées. Le contenu des listes est sur
-- disque (une version en service et la précédente) ; ici, l'état de chaque
-- source. L'historique des versions installées va dans `updates`
-- (composant « list:<nom> »).
CREATE TABLE list_sources (
    name         TEXT    PRIMARY KEY,
    url          TEXT    NOT NULL,
    category     TEXT    NOT NULL CHECK (category IN ('ads', 'trackers')),
    enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    etag         TEXT,
    sha256       TEXT    CHECK (sha256 IS NULL OR length(sha256) = 64),
    rules        INTEGER NOT NULL DEFAULT 0 CHECK (rules >= 0),
    created_at   INTEGER NOT NULL,
    last_checked INTEGER,
    last_updated INTEGER,
    last_error   TEXT
) STRICT;
