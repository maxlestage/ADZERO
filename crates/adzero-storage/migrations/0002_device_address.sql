-- ADZERO : schéma version 2.
--
-- Adresse IP d'un appareil sur le réseau domestique : la passerelle reconnaît
-- ainsi l'appareil qui l'interroge (exclusion, historique par appareil).
ALTER TABLE devices ADD COLUMN address TEXT;
CREATE UNIQUE INDEX devices_address ON devices (address) WHERE address IS NOT NULL;
