-- Cuenta nueva: conservar la contrasena generada fuera de Git; no pegarla en informes.
CREATE USER 'sv_core'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD
    REQUIRE SSL WITH MAX_USER_CONNECTIONS 4;
GRANT SELECT ON securevault.roles TO 'sv_core'@'127.0.0.1';
GRANT SELECT ON securevault.usuarios TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (ultimo_intervalo_totp_aceptado) ON securevault.usuarios TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.verificaciones_mfa_acceso TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (intentos_fallidos, completada_utc) ON securevault.verificaciones_mfa_acceso TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.control_intentos_acceso TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (intentos_contrasena_fallidos, intentos_mfa_fallidos, inicio_ventana_utc)
    ON securevault.control_intentos_acceso TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.ordenes TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (supervisor_id, estado, version, decision_canonica_cifrada, firma_supervisor,
    llave_supervisor, resuelta_utc) ON securevault.ordenes TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.respaldos TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.tokens_revocados TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.bitacora_seguridad TO 'sv_core'@'127.0.0.1';
GRANT SELECT, UPDATE ON securevault.cabeza_bitacora TO 'sv_core'@'127.0.0.1';
GRANT SELECT, UPDATE ON securevault.control_nonces TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.nonce_m2m TO 'sv_core'@'127.0.0.1';
GRANT SELECT, UPDATE ON securevault.control_iv TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON securevault.claves_reposo TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.iv_reposo TO 'sv_core'@'127.0.0.1';
SHOW GRANTS FOR 'sv_core'@'127.0.0.1';
