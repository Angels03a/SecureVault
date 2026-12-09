-- Mantenimiento administrativo, con Core detenido y reloj UTC confiable.
-- No eliminar revocaciones mientras el JWT pueda aceptarse por tolerancia de reloj.
USE securevault;
START TRANSACTION;
DELETE FROM verificaciones_mfa_acceso WHERE vence_utc < UNIX_TIMESTAMP();
DELETE FROM tokens_revocados WHERE vence_utc < UNIX_TIMESTAMP() - 30;
COMMIT;
