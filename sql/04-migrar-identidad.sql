-- Ejecutar una sola vez como administrador, con Core detenido y respaldo verificado.
-- MySQL DDL confirma implicitamente; ante error revisar el estado antes de continuar.
USE securevault;
REVOKE UPDATE (ultimo_contador_totp) ON securevault.usuarios FROM 'sv_core'@'127.0.0.1';
ALTER TABLE usuarios
    RENAME COLUMN sal TO sal_contrasena,
    RENAME COLUMN iteraciones TO iteraciones_pbkdf2,
    RENAME COLUMN version_kdf TO version_derivacion_contrasena,
    RENAME COLUMN ultimo_contador_totp TO ultimo_intervalo_totp_aceptado;
ALTER TABLE tokens_revocados RENAME COLUMN jti TO identificador_token;
GRANT UPDATE (ultimo_intervalo_totp_aceptado) ON securevault.usuarios TO 'sv_core'@'127.0.0.1';

-- Identificador de 128 bits aleatorios, representado con 32 caracteres hexadecimales.
CREATE TABLE verificaciones_mfa_acceso (
    id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    usuario_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    creada_utc BIGINT NOT NULL,
    vence_utc BIGINT NOT NULL,
    intentos_fallidos TINYINT UNSIGNED NOT NULL DEFAULT 0,
    completada_utc BIGINT NULL,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    INDEX idx_verificacion_usuario (usuario_id, vence_utc),
    INDEX idx_verificacion_vence (vence_utc),
    CHECK (vence_utc > creada_utc),
    CHECK (intentos_fallidos <= 3),
    CHECK (completada_utc IS NULL OR (completada_utc >= creada_utc AND completada_utc < vence_utc))
) ENGINE=InnoDB;

-- Una fila por cuenta conocida; las cuotas se coordinan bajo bloqueo en el servicio de autenticacion.
CREATE TABLE control_intentos_acceso (
    usuario_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    intentos_contrasena_fallidos SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    intentos_mfa_fallidos SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    inicio_ventana_utc BIGINT NOT NULL,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
) ENGINE=InnoDB;

GRANT SELECT, INSERT ON securevault.verificaciones_mfa_acceso TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (intentos_fallidos, completada_utc) ON securevault.verificaciones_mfa_acceso TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.control_intentos_acceso TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (intentos_contrasena_fallidos, intentos_mfa_fallidos, inicio_ventana_utc)
    ON securevault.control_intentos_acceso TO 'sv_core'@'127.0.0.1';
SHOW GRANTS FOR 'sv_core'@'127.0.0.1';
