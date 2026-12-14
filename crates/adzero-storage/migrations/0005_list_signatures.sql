-- ADZERO : schéma version 5.
--
-- Listes signées : une source peut exiger une signature minisign faite avec
-- sa clé publique (base64). `signed_at` est l'heure signée de la version en
-- service : une version signée plus tôt est refusée (rejeu d'une vieille
-- liste). `updates.signature_ok` note les versions vérifiées.
ALTER TABLE list_sources ADD COLUMN public_key TEXT
    CHECK (public_key IS NULL OR length(public_key) BETWEEN 1 AND 128);
ALTER TABLE list_sources ADD COLUMN signed_at INTEGER;
