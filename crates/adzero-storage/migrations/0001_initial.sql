-- ADZERO : schéma local, version 1.
--
-- Aucune table ne contient de donnée de visionnage : ni titre, ni programme,
-- ni image, ni son. Les dates sont en secondes Unix (UTC).

-- Appareils enregistrés. L'identifiant est aléatoire (32 caractères hexadécimaux).
CREATE TABLE devices (
    id             TEXT    PRIMARY KEY CHECK (length(id) = 32),
    name           TEXT    NOT NULL,
    kind           TEXT    NOT NULL,
    mode           TEXT    NOT NULL CHECK (mode IN ('local', 'gateway')),
    engine_version TEXT,
    profile        TEXT    NOT NULL DEFAULT 'default',
    excluded       INTEGER NOT NULL DEFAULT 0 CHECK (excluded IN (0, 1)),
    created_at     INTEGER NOT NULL,
    last_sync_at   INTEGER
) STRICT;

-- Plateformes prises en charge (copie du catalogue) et liste blanche par plateforme.
CREATE TABLE platforms (
    slug        TEXT    PRIMARY KEY,
    name        TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    allowlisted INTEGER NOT NULL DEFAULT 0 CHECK (allowlisted IN (0, 1))
) STRICT;

-- Matrice de compatibilité reçue par les mises à jour de règles.
CREATE TABLE compatibility (
    platform          TEXT    NOT NULL,
    device_kind       TEXT    NOT NULL,
    status            TEXT    NOT NULL,
    network_filtering TEXT    NOT NULL,
    ad_detection      TEXT    NOT NULL,
    automatic_removal TEXT    NOT NULL,
    player_control    TEXT    NOT NULL,
    verified_on       TEXT,
    report            TEXT,
    notes             TEXT,
    updated_at        INTEGER NOT NULL,
    PRIMARY KEY (platform, device_kind)
) STRICT;

-- Règles de filtrage de l'utilisateur (listes blanches, blocages personnels).
CREATE TABLE rules (
    id         INTEGER PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('block', 'allow')),
    domain     TEXT    NOT NULL,
    origin     TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (kind, domain, origin)
) STRICT;

-- Événements détectés. `blocked_host` n'est renseigné que pour une requête
-- publicitaire effectivement bloquée (un domaine de liste de filtrage), afin
-- de pouvoir corriger un faux positif.
CREATE TABLE detections (
    id           INTEGER PRIMARY KEY,
    at           INTEGER NOT NULL,
    kind         TEXT    NOT NULL,
    confidence   INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    source       TEXT    NOT NULL,
    platform     TEXT,
    device_id    TEXT    REFERENCES devices (id) ON DELETE SET NULL,
    action       TEXT    NOT NULL,
    reason       TEXT    NOT NULL,
    outcome      TEXT    NOT NULL,
    measured_ms  INTEGER CHECK (measured_ms IS NULL OR measured_ms >= 0),
    blocked_host TEXT
) STRICT;
CREATE INDEX detections_at ON detections (at);

-- Statistiques agrégées par jour (UTC) ; elles survivent à la purge des détections.
CREATE TABLE statistics (
    day              INTEGER PRIMARY KEY,
    ads_detected     INTEGER NOT NULL DEFAULT 0,
    ads_neutralized  INTEGER NOT NULL DEFAULT 0,
    trackers_blocked INTEGER NOT NULL DEFAULT 0,
    failures         INTEGER NOT NULL DEFAULT 0,
    time_saved_ms    INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Préférences.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- Versions installées (moteur, règles, signatures, modèles).
CREATE TABLE updates (
    id           INTEGER PRIMARY KEY,
    component    TEXT    NOT NULL,
    version      TEXT    NOT NULL,
    installed_at INTEGER NOT NULL,
    signature_ok INTEGER NOT NULL CHECK (signature_ok IN (0, 1)),
    rolled_back  INTEGER NOT NULL DEFAULT 0 CHECK (rolled_back IN (0, 1))
) STRICT;

-- Modèles IA disponibles.
CREATE TABLE models (
    name         TEXT    NOT NULL,
    version      TEXT    NOT NULL,
    sha256       TEXT    NOT NULL CHECK (length(sha256) = 64),
    installed_at INTEGER NOT NULL,
    active       INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1)),
    PRIMARY KEY (name, version)
) STRICT;

-- Journal de sécurité.
CREATE TABLE security_events (
    id     INTEGER PRIMARY KEY,
    at     INTEGER NOT NULL,
    kind   TEXT    NOT NULL,
    detail TEXT    NOT NULL
) STRICT;
