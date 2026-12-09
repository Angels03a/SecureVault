-- Mantenimiento administrativo; no otorgar DELETE al usuario del Core.
-- No borrar reservas de IV: se conservan durante toda la vida de la clave.
USE securevault;
START TRANSACTION;
SELECT ultimo_instante INTO @ultimo_instante FROM control_nonces WHERE id=1 FOR UPDATE;
DELETE FROM nonce_m2m WHERE vence_utc < LEAST(@ultimo_instante, UNIX_TIMESTAMP());
COMMIT;
