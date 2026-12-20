-- ADZERO : schéma version 6.
--
-- Appareils vus sur le réseau domestique par la passerelle : ceux qui lui
-- envoient des requêtes DNS. Rien de ce qu'ils consultent n'est gardé :
-- l'adresse, le nombre de requêtes, l'adresse matérielle et le nom donné
-- par le routeur, pour reconnaître l'appareil et le déclarer d'un geste.
CREATE TABLE network_clients (
    address     TEXT    PRIMARY KEY,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    queries     INTEGER NOT NULL DEFAULT 0 CHECK (queries >= 0),
    mac         TEXT    CHECK (mac IS NULL OR length(mac) = 17),
    hostname    TEXT    CHECK (hostname IS NULL OR length(hostname) BETWEEN 1 AND 253),
    named_at    INTEGER
) STRICT;
