-- Ejecutar como administrador en una instalacion nueva. No borra ni reemplaza datos.
CREATE DATABASE securevault CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin;
USE securevault;

CREATE TABLE roles (
    id TINYINT UNSIGNED PRIMARY KEY,
    nombre VARCHAR(16) NOT NULL UNIQUE
) ENGINE=InnoDB;
INSERT INTO roles (id, nombre) VALUES (1,'OPERADOR'), (2,'SUPERVISOR'), (3,'AUDITOR');

CREATE TABLE usuarios (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    nombre_usuario VARCHAR(64) NOT NULL UNIQUE,
    rol_id TINYINT UNSIGNED NOT NULL,
    activo BOOLEAN NOT NULL DEFAULT FALSE,
    sal_contrasena BINARY(16) NOT NULL,
    hash_contrasena BINARY(32) NOT NULL,
    iteraciones_pbkdf2 INT UNSIGNED NOT NULL,
    version_derivacion_contrasena SMALLINT UNSIGNED NOT NULL,
    semilla_totp_cifrada VARBINARY(512) NOT NULL,
    ultimo_intervalo_totp_aceptado BIGINT NULL,
    FOREIGN KEY (rol_id) REFERENCES roles(id)
) ENGINE=InnoDB;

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

CREATE TABLE ordenes (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    operador_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    supervisor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    estado ENUM('PENDIENTE','AUTORIZADA','RECHAZADA') NOT NULL,
    version INT UNSIGNED NOT NULL DEFAULT 1,
    monto_cifrado VARBINARY(512) NOT NULL,
    beneficiario_cifrado VARBINARY(2048) NOT NULL,
    descripcion_cifrada VARBINARY(8192) NOT NULL,
    orden_canonica_cifrada MEDIUMBLOB NOT NULL,
    hash_orden BINARY(32) NOT NULL,
    firma_operador VARBINARY(1024) NOT NULL,
    llave_operador VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    decision_canonica_cifrada BLOB NULL,
    firma_supervisor VARBINARY(1024) NULL,
    llave_supervisor VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
    creada_utc BIGINT NOT NULL,
    resuelta_utc BIGINT NULL,
    FOREIGN KEY (operador_id) REFERENCES usuarios(id),
    FOREIGN KEY (supervisor_id) REFERENCES usuarios(id),
    INDEX idx_orden_estado (estado, id)
) ENGINE=InnoDB;

CREATE TABLE respaldos (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    orden_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    posicion TINYINT UNSIGNED NOT NULL,
    nombre_cifrado VARBINARY(1024) NOT NULL,
    mime VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    contenido_cifrado MEDIUMBLOB NOT NULL,
    hash_contenido BINARY(32) NOT NULL,
    FOREIGN KEY (orden_id) REFERENCES ordenes(id),
    UNIQUE (orden_id, posicion)
) ENGINE=InnoDB;

CREATE TABLE tokens_revocados (
    identificador_token CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    vence_utc BIGINT NOT NULL,
    INDEX idx_token_vence (vence_utc)
) ENGINE=InnoDB;

CREATE TABLE bitacora_seguridad (
    secuencia BIGINT UNSIGNED PRIMARY KEY,
    instante_utc BIGINT NOT NULL,
    request_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    actor_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    rol VARCHAR(16) NULL,
    accion VARCHAR(32) NOT NULL,
    orden_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    resultado VARCHAR(32) NOT NULL,
    motivo VARCHAR(64) NOT NULL,
    digest_evidencia BINARY(32) NULL,
    hash_previo BINARY(32) NOT NULL,
    hash_evento BINARY(32) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE cabeza_bitacora (
    id TINYINT UNSIGNED PRIMARY KEY,
    secuencia BIGINT UNSIGNED NOT NULL,
    hash_cabeza BINARY(32) NOT NULL
) ENGINE=InnoDB;
INSERT INTO cabeza_bitacora VALUES (1, 0, UNHEX(REPEAT('00',32)));

-- Marca de tiempo durable para rechazar retrocesos del reloj incluso tras reiniciar.
CREATE TABLE control_nonces (
    id TINYINT UNSIGNED PRIMARY KEY,
    ultimo_instante BIGINT NOT NULL
) ENGINE=InnoDB;
INSERT INTO control_nonces VALUES (1, 0);
CREATE TABLE nonce_m2m (
    akid VARBINARY(64) NOT NULL,
    nonce BINARY(16) NOT NULL,
    vence_utc BIGINT NOT NULL,
    PRIMARY KEY (akid, nonce),
    INDEX idx_nonce_vence (vence_utc)
) ENGINE=InnoDB;

-- La huella liga un identificador a una clave aleatoria concreta; no almacena la clave.
CREATE TABLE control_iv (
    id TINYINT UNSIGNED PRIMARY KEY
) ENGINE=InnoDB;
INSERT INTO control_iv VALUES (1);
CREATE TABLE claves_reposo (
    kid VARBINARY(64) PRIMARY KEY,
    huella BINARY(32) NOT NULL UNIQUE,
    usos INT UNSIGNED NOT NULL DEFAULT 0
) ENGINE=InnoDB;
CREATE TABLE iv_reposo (
    kid VARBINARY(64) NOT NULL,
    iv BINARY(12) NOT NULL,
    PRIMARY KEY (kid, iv),
    FOREIGN KEY (kid) REFERENCES claves_reposo(kid)
) ENGINE=InnoDB;
