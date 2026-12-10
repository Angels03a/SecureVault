-- Propuesta: ejecutar solo tras autorizacion, con Core detenido y respaldo verificado.
-- DDL confirma implicitamente; revisar esquema y permisos antes de reintentar.
USE securevault;

-- No trasladar evidencia historica: el AAD de la nueva tabla es diferente.
-- La comprobacion debe terminar antes de retirar columnas o permisos.
DELIMITER $$
CREATE PROCEDURE verificar_migracion_resolucion()
BEGIN
    IF EXISTS (SELECT 1 FROM ordenes WHERE estado <> 'PENDIENTE' OR version <> 1
        OR supervisor_id IS NOT NULL OR decision_canonica_cifrada IS NOT NULL
        OR firma_supervisor IS NOT NULL OR llave_supervisor IS NOT NULL OR resuelta_utc IS NOT NULL)
        OR EXISTS (SELECT 1 FROM idempotencia_financiera WHERE accion = 'RESOLVE_ORDER')
        OR EXISTS (SELECT 1 FROM bitacora_seguridad WHERE accion = 'RESOLVE_ORDER' AND resultado = 'OK') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Existe evidencia de resolucion; requiere migracion dedicada';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.KEY_COLUMN_USAGE
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ordenes'
            AND CONSTRAINT_NAME = 'ordenes_ibfk_2' AND COLUMN_NAME = 'supervisor_id'
            AND REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = 'usuarios'
            AND REFERENCED_COLUMN_NAME = 'id') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'La FK de supervisor no coincide con el esquema esperado';
    END IF;
END$$
DELIMITER ;
CALL verificar_migracion_resolucion();
DROP PROCEDURE verificar_migracion_resolucion;

CREATE TABLE resoluciones_orden (
    orden_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    supervisor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    decision_canonica_cifrada BLOB NOT NULL,
    firma_supervisor VARBINARY(1024) NOT NULL,
    llave_supervisor VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    resuelta_utc BIGINT NOT NULL,
    FOREIGN KEY (orden_id) REFERENCES ordenes(id),
    FOREIGN KEY (supervisor_id) REFERENCES usuarios(id),
    CHECK (OCTET_LENGTH(firma_supervisor) BETWEEN 256 AND 1024),
    CHECK (CHAR_LENGTH(llave_supervisor) BETWEEN 1 AND 64),
    CHECK (resuelta_utc >= 0)
) ENGINE=InnoDB;

CREATE TABLE desafios_decision (
    id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    supervisor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    identificador_token CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    orden_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    hash_orden BINARY(32) NOT NULL,
    decision ENUM('AUTORIZADA','RECHAZADA') NOT NULL,
    version_orden INT UNSIGNED NOT NULL,
    creada_utc BIGINT NOT NULL,
    vence_utc BIGINT NOT NULL,
    intentos_fallidos TINYINT UNSIGNED NOT NULL DEFAULT 0,
    completada_utc BIGINT NULL,
    FOREIGN KEY (supervisor_id) REFERENCES usuarios(id),
    FOREIGN KEY (orden_id) REFERENCES ordenes(id),
    INDEX idx_desafio_contexto (supervisor_id, identificador_token, orden_id, decision, version_orden, creada_utc),
    INDEX idx_desafio_vence (vence_utc),
    CHECK (decision IN ('AUTORIZADA','RECHAZADA')),
    CHECK (version_orden >= 1),
    CHECK (creada_utc >= 0 AND vence_utc > creada_utc AND vence_utc - creada_utc = 90),
    CHECK (intentos_fallidos <= 3),
    CHECK (completada_utc IS NULL OR (completada_utc >= creada_utc AND completada_utc < vence_utc
        AND intentos_fallidos < 3))
) ENGINE=InnoDB;

-- Conservar UPDATE solo sobre estado y version; la evidencia es de solo insercion.
REVOKE UPDATE (supervisor_id, decision_canonica_cifrada, firma_supervisor, llave_supervisor, resuelta_utc)
    ON securevault.ordenes FROM 'sv_core'@'127.0.0.1';
ALTER TABLE ordenes
    DROP FOREIGN KEY ordenes_ibfk_2,
    DROP COLUMN supervisor_id,
    DROP COLUMN decision_canonica_cifrada,
    DROP COLUMN firma_supervisor,
    DROP COLUMN llave_supervisor,
    DROP COLUMN resuelta_utc;

GRANT SELECT, INSERT ON securevault.resoluciones_orden TO 'sv_core'@'127.0.0.1';
GRANT SELECT, INSERT ON securevault.desafios_decision TO 'sv_core'@'127.0.0.1';
GRANT UPDATE (intentos_fallidos, completada_utc) ON securevault.desafios_decision TO 'sv_core'@'127.0.0.1';
SHOW GRANTS FOR 'sv_core'@'127.0.0.1';
