-- Ejecutar como administrador, con Core detenido y respaldo verificado.
-- DDL confirma implicitamente; ante error, inspeccionar esquema y permisos antes de reintentar.
USE securevault;

CREATE TABLE idempotencia_financiera (
    actor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    accion VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    request_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    orden_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    digest_intencion BINARY(32) NOT NULL,
    vinculo_cifrado VARBINARY(512) NOT NULL,
    PRIMARY KEY (actor_id, accion, request_id),
    UNIQUE (accion, orden_id),
    FOREIGN KEY (actor_id) REFERENCES usuarios(id),
    FOREIGN KEY (orden_id) REFERENCES ordenes(id),
    CHECK (accion IN ('CREATE_ORDER','RESOLVE_ORDER'))
) ENGINE=InnoDB;

GRANT SELECT, INSERT ON securevault.idempotencia_financiera TO 'sv_core'@'127.0.0.1';
SHOW GRANTS FOR 'sv_core'@'127.0.0.1';
