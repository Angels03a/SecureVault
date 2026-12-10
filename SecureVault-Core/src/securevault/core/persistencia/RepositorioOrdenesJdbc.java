package securevault.core.persistencia;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Savepoint;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Escritura y reconciliacion bajo el bloqueo de usuario y la transaccion del servicio autoritativo. */
final class RepositorioOrdenesJdbc {
    private static final int MAX_BYTES_CANONICA_CIFRADA = 8192;
    private static final int MAX_BYTES_SOBRE_RESPALDO = RespaldoCanonico.MAX_BYTES + 100;
    private static final String UUID_CANONICO = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private final CifradoReposo cifrado;

    RepositorioOrdenesJdbc(CifradoReposo cifrado) {
        if (cifrado == null) {
            throw new IllegalArgumentException("Cifrado de ordenes requerido");
        }
        this.cifrado = cifrado;
    }

    /** Ausencia de fila no es un exito; una fila existente requiere corroborar toda la evidencia. */
    ResultadoOperacion<CodigoRespuesta> buscarConfirmacion(Connection conexion, UUID solicitud, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        exigirTransaccion(conexion);
        ResultadoOperacion<CodigoRespuesta> confirmacion = ResultadoOperacion.rechazado();
        OrdenCanonica orden = firmada.obtenerOrden();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT orden_id,digest_intencion,vinculo_cifrado FROM idempotencia_financiera "
                + "WHERE actor_id=? AND accion=? AND request_id=?")) {
            consulta.setString(1, orden.obtenerIdentificadorOperador());
            consulta.setString(2, AccionProtocolo.CREATE_ORDER.name());
            consulta.setString(3, solicitud.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    confirmacion = ResultadoOperacion.aceptado(comprobarConfirmacion(filas, solicitud, firmada));
                }
            }
        }
        if (confirmacion.esAceptado() && confirmacion.obtenerValor() == CodigoRespuesta.OK) {
            comprobarOrden(conexion, firmada);
            comprobarRespaldos(conexion, firmada);
        }
        return confirmacion;
    }

    private CodigoRespuesta comprobarConfirmacion(ResultSet filas, UUID solicitud, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        CodigoRespuesta codigo = CodigoRespuesta.CONFLICT;
        byte[] digestAlmacenado = filas.getBytes("digest_intencion");
        byte[] digestRecibido = obtenerDigest(firmada);
        try {
            if (digestAlmacenado == null || digestAlmacenado.length != 32) {
                throw new GeneralSecurityException("Digest de idempotencia almacenado invalido");
            }
            comprobarCifrado(CampoCifrado.VINCULO_IDEMPOTENCIA, solicitud,
                    construirVinculo(firmada.obtenerOrden().obtenerIdentificadorOperador(), solicitud,
                            filas.getString("orden_id"), digestAlmacenado), filas.getBytes("vinculo_cifrado"));
            if (MessageDigest.isEqual(digestAlmacenado, digestRecibido)) {
                if (!firmada.obtenerOrden().obtenerIdentificadorOrden().equals(filas.getString("orden_id"))) {
                    throw new GeneralSecurityException("Confirmacion vinculada a otra orden");
                }
                codigo = CodigoRespuesta.OK;
            }
        } finally {
            Arrays.fill(digestRecibido, (byte) 0);
        }
        return codigo;
    }

    // Cuatro parametros: transaccion, requestId, evidencia y tiempo autoritativo; no se duplica el contexto.
    CodigoRespuesta guardar(Connection conexion, UUID solicitud, OrdenFirmada firmada, long instante)
            throws SQLException, IOException, GeneralSecurityException {
        exigirTransaccion(conexion);
        CodigoRespuesta codigo = CodigoRespuesta.CONFLICT;
        Savepoint punto = conexion.setSavepoint();
        try {
            insertarOrden(conexion, firmada, instante);
            insertarRespaldos(conexion, firmada);
            insertarConfirmacion(conexion, solicitud, firmada);
            codigo = CodigoRespuesta.OK;
        } catch (SQLIntegrityConstraintViolationException excepcion) {
            // Solo duplicados esperados. Todo lo escrito en esta intencion se revierte antes de auditar el conflicto.
            if (excepcion.getErrorCode() != 1062 || excepcion.getSuppressed().length > 0) {
                throw excepcion;
            }
            revertirConflicto(conexion, punto, excepcion);
        }
        conexion.releaseSavepoint(punto);
        return codigo;
    }

    private static void revertirConflicto(Connection conexion, Savepoint punto, SQLException conflicto)
            throws SQLException {
        try {
            conexion.rollback(punto);
        } catch (SQLException falloRollback) {
            conflicto.addSuppressed(falloRollback);
            throw conflicto;
        }
    }

    private void insertarOrden(Connection conexion, OrdenFirmada firmada, long instante)
            throws SQLException, IOException, GeneralSecurityException {
        OrdenCanonica orden = firmada.obtenerOrden();
        UUID identificador = UUID.fromString(orden.obtenerIdentificadorOrden());
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO ordenes (id,operador_id,estado,version,monto_cifrado,beneficiario_cifrado,"
                + "descripcion_cifrada,orden_canonica_cifrada,hash_orden,firma_operador,llave_operador,creada_utc) "
                + "VALUES (?,?,'PENDIENTE',1,?,?,?,?,?,?,?,?)")) {
            insercion.setString(1, identificador.toString());
            insercion.setString(2, orden.obtenerIdentificadorOperador());
            vincularCamposCifrados(insercion, identificador, orden);
            insercion.setBytes(7, orden.obtenerHash());
            byte[] firma = obtenerFirma(firmada);
            try {
                insercion.setBytes(8, firma);
                insercion.setString(9, orden.obtenerIdentificadorClaveOperador());
                insercion.setLong(10, instante);
                exigirUnaFila(insercion.executeUpdate());
            } finally {
                Arrays.fill(firma, (byte) 0);
            }
        }
    }

    private void vincularCamposCifrados(PreparedStatement insercion, UUID identificador, OrdenCanonica orden)
            throws SQLException, IOException, GeneralSecurityException {
        insercion.setBytes(3, cifrarTexto(CampoCifrado.MONTO, identificador, orden.obtenerMontoCanonico()));
        insercion.setBytes(4, cifrarTexto(CampoCifrado.BENEFICIARIO, identificador, orden.obtenerBeneficiario()));
        insercion.setBytes(5, cifrarTexto(CampoCifrado.DESCRIPCION, identificador, orden.obtenerDescripcion()));
        insercion.setBytes(6, cifrarCampo(CampoCifrado.ORDEN_CANONICA, identificador, orden.obtenerBytesCanonicos()));
    }

    private void insertarRespaldos(Connection conexion, OrdenFirmada firmada)
            throws SQLException, GeneralSecurityException {
        List<RespaldoCanonico> respaldos = firmada.obtenerOrden().obtenerRespaldos();
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO respaldos (id,orden_id,posicion,nombre_cifrado,mime,contenido_cifrado,hash_contenido) "
                + "VALUES (?,?,?,?,?,?,?)")) {
            for (int posicion = 0; posicion < respaldos.size(); posicion++) {
                insertarRespaldo(insercion, firmada, posicion);
            }
        }
    }

    private void insertarRespaldo(PreparedStatement insercion, OrdenFirmada firmada, int posicion)
            throws SQLException, GeneralSecurityException {
        OrdenCanonica orden = firmada.obtenerOrden();
        RespaldoCanonico respaldo = orden.obtenerRespaldos().get(posicion);
        UUID identificador = UUID.fromString(respaldo.obtenerIdentificador());
        insercion.setString(1, identificador.toString());
        insercion.setString(2, orden.obtenerIdentificadorOrden());
        insercion.setInt(3, posicion);
        insercion.setBytes(4, cifrarTexto(CampoCifrado.NOMBRE_RESPALDO, identificador,
                respaldo.obtenerNombreArchivo()));
        insercion.setString(5, respaldo.obtenerMime());
        insercion.setBytes(6, cifrarCampo(CampoCifrado.CONTENIDO_RESPALDO, identificador,
                obtenerContenido(firmada, posicion)));
        insercion.setBytes(7, respaldo.obtenerHashContenido());
        exigirUnaFila(insercion.executeUpdate());
    }

    private void insertarConfirmacion(Connection conexion, UUID solicitud, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        OrdenCanonica orden = firmada.obtenerOrden();
        byte[] digest = obtenerDigest(firmada);
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO idempotencia_financiera (actor_id,accion,request_id,orden_id,digest_intencion,"
                + "vinculo_cifrado) VALUES (?,?,?,?,?,?)")) {
            insercion.setString(1, orden.obtenerIdentificadorOperador());
            insercion.setString(2, AccionProtocolo.CREATE_ORDER.name());
            insercion.setString(3, solicitud.toString());
            insercion.setString(4, orden.obtenerIdentificadorOrden());
            insercion.setBytes(5, digest);
            insercion.setBytes(6, cifrarCampo(CampoCifrado.VINCULO_IDEMPOTENCIA, solicitud,
                    construirVinculo(orden.obtenerIdentificadorOperador(), solicitud,
                            orden.obtenerIdentificadorOrden(), digest)));
            exigirUnaFila(insercion.executeUpdate());
        } finally {
            Arrays.fill(digest, (byte) 0);
        }
    }

    // Cuatro campos independientes del vinculo autenticado; todos tienen longitud fija.
    private static byte[] construirVinculo(String actor, UUID solicitud, String orden, byte[] digest)
            throws GeneralSecurityException {
        if (actor == null || !actor.matches(UUID_CANONICO) || orden == null || !orden.matches(UUID_CANONICO)
                || solicitud == null || digest == null || digest.length != 32) {
            throw new GeneralSecurityException("Vinculo de idempotencia invalido");
        }
        byte[] etiqueta = "SV-IDEMPOTENCY-CREATE-RECORD-v1".getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(etiqueta.length + 3 * 36 + 32).put(etiqueta)
                .put(actor.getBytes(StandardCharsets.US_ASCII))
                .put(solicitud.toString().getBytes(StandardCharsets.US_ASCII))
                .put(orden.getBytes(StandardCharsets.US_ASCII)).put(digest).array();
    }

    private void comprobarOrden(Connection conexion, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        OrdenCanonica orden = firmada.obtenerOrden();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT operador_id,llave_operador,hash_orden,firma_operador,monto_cifrado,beneficiario_cifrado,"
                + "descripcion_cifrada,CASE WHEN OCTET_LENGTH(orden_canonica_cifrada)<=? "
                + "THEN orden_canonica_cifrada ELSE NULL END AS orden_canonica_cifrada FROM ordenes WHERE id=?")) {
            consulta.setInt(1, MAX_BYTES_CANONICA_CIFRADA);
            consulta.setString(2, orden.obtenerIdentificadorOrden());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new GeneralSecurityException("Orden confirmada ausente");
                }
                comprobarMetadatos(filas, firmada);
                comprobarCamposCifrados(filas, orden);
            }
        }
    }

    private static void comprobarMetadatos(ResultSet filas, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        OrdenCanonica orden = firmada.obtenerOrden();
        byte[] firma = obtenerFirma(firmada);
        try {
            boolean coincide = orden.obtenerIdentificadorOperador().equals(filas.getString("operador_id"))
                    && orden.obtenerIdentificadorClaveOperador().equals(filas.getString("llave_operador"))
                    && MessageDigest.isEqual(orden.obtenerHash(), filas.getBytes("hash_orden"))
                    && MessageDigest.isEqual(firma, filas.getBytes("firma_operador"));
            if (!coincide) {
                throw new GeneralSecurityException("Evidencia de orden almacenada no coincide");
            }
        } finally {
            Arrays.fill(firma, (byte) 0);
        }
    }

    private void comprobarCamposCifrados(ResultSet filas, OrdenCanonica orden)
            throws SQLException, IOException, GeneralSecurityException {
        UUID identificador = UUID.fromString(orden.obtenerIdentificadorOrden());
        comprobarCifrado(CampoCifrado.MONTO, identificador,
                orden.obtenerMontoCanonico().getBytes(StandardCharsets.UTF_8), filas.getBytes("monto_cifrado"));
        comprobarCifrado(CampoCifrado.BENEFICIARIO, identificador,
                orden.obtenerBeneficiario().getBytes(StandardCharsets.UTF_8), filas.getBytes("beneficiario_cifrado"));
        comprobarCifrado(CampoCifrado.DESCRIPCION, identificador,
                orden.obtenerDescripcion().getBytes(StandardCharsets.UTF_8), filas.getBytes("descripcion_cifrada"));
        comprobarCifrado(CampoCifrado.ORDEN_CANONICA, identificador, orden.obtenerBytesCanonicos(),
                filas.getBytes("orden_canonica_cifrada"));
    }

    private void comprobarRespaldos(Connection conexion, OrdenFirmada firmada)
            throws SQLException, GeneralSecurityException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id,posicion,mime,nombre_cifrado,CASE WHEN OCTET_LENGTH(contenido_cifrado)<=? "
                + "THEN contenido_cifrado ELSE NULL END AS contenido_cifrado,hash_contenido FROM respaldos "
                + "WHERE orden_id=? ORDER BY posicion LIMIT 4")) {
            consulta.setInt(1, MAX_BYTES_SOBRE_RESPALDO);
            consulta.setString(2, firmada.obtenerOrden().obtenerIdentificadorOrden());
            try (ResultSet filas = consulta.executeQuery()) {
                int posicion = 0;
                while (filas.next()) {
                    comprobarRespaldo(filas, firmada, posicion);
                    posicion++;
                }
                if (posicion != firmada.obtenerCantidadRespaldos()) {
                    throw new GeneralSecurityException("Cantidad de respaldos almacenados no coincide");
                }
            }
        }
    }

    private void comprobarRespaldo(ResultSet filas, OrdenFirmada firmada, int posicion)
            throws SQLException, GeneralSecurityException {
        if (posicion >= firmada.obtenerCantidadRespaldos() || posicion != filas.getInt("posicion")) {
            throw new GeneralSecurityException("Posicion de respaldo almacenado invalida");
        }
        RespaldoCanonico respaldo = firmada.obtenerOrden().obtenerRespaldos().get(posicion);
        if (!respaldo.obtenerIdentificador().equals(filas.getString("id"))
                || !respaldo.obtenerMime().equals(filas.getString("mime"))
                || !MessageDigest.isEqual(respaldo.obtenerHashContenido(), filas.getBytes("hash_contenido"))) {
            throw new GeneralSecurityException("Descriptor de respaldo almacenado no coincide");
        }
        UUID identificador = UUID.fromString(respaldo.obtenerIdentificador());
        comprobarCifrado(CampoCifrado.NOMBRE_RESPALDO, identificador,
                respaldo.obtenerNombreArchivo().getBytes(StandardCharsets.UTF_8), filas.getBytes("nombre_cifrado"));
        comprobarCifrado(CampoCifrado.CONTENIDO_RESPALDO, identificador, obtenerContenido(firmada, posicion),
                filas.getBytes("contenido_cifrado"));
    }

    private byte[] cifrarTexto(CampoCifrado campo, UUID fila, String texto) throws GeneralSecurityException {
        return cifrarCampo(campo, fila, texto.getBytes(StandardCharsets.UTF_8));
    }

    private byte[] cifrarCampo(CampoCifrado campo, UUID fila, byte[] claro) throws GeneralSecurityException {
        byte[] contenidoCifrado;
        try {
            ResultadoOperacion<byte[]> resultado = cifrado.cifrar(campo, fila, claro);
            if (!resultado.esAceptado()) {
                throw new GeneralSecurityException("Cifrado de orden no confirmado: " + resultado.obtenerEstado());
            }
            contenidoCifrado = resultado.obtenerValor();
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
        return contenidoCifrado;
    }

    // Cuatro parametros: contexto AAD (campo y fila), evidencia esperada y sobre almacenado.
    private void comprobarCifrado(CampoCifrado campo, UUID fila, byte[] esperado, byte[] sobre)
            throws GeneralSecurityException {
        try {
            ResultadoOperacion<byte[]> lectura = cifrado.descifrar(campo, fila, sobre);
            if (!lectura.esAceptado()) {
                throw new GeneralSecurityException("Campo almacenado no autenticado");
            }
            byte[] claro = lectura.obtenerValor();
            try {
                if (!MessageDigest.isEqual(esperado, claro)) {
                    throw new GeneralSecurityException("Campo almacenado no coincide con la evidencia");
                }
            } finally {
                Arrays.fill(claro, (byte) 0);
            }
        } finally {
            Arrays.fill(esperado, (byte) 0);
        }
    }

    private static byte[] obtenerFirma(OrdenFirmada firmada) throws GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = firmada.copiarFirma();
        if (!firma.esAceptado()) {
            throw new GeneralSecurityException("Evidencia de orden no disponible");
        }
        return firma.obtenerValor();
    }

    private static byte[] obtenerContenido(OrdenFirmada firmada, int posicion) throws GeneralSecurityException {
        ResultadoOperacion<byte[]> contenido = firmada.copiarContenidoRespaldo(posicion);
        if (!contenido.esAceptado()) {
            throw new GeneralSecurityException("Contenido de respaldo no disponible");
        }
        return contenido.obtenerValor();
    }

    private static byte[] obtenerDigest(OrdenFirmada firmada) throws IOException, GeneralSecurityException {
        ResultadoOperacion<byte[]> digest = firmada.calcularDigestIntencion();
        if (!digest.esAceptado()) {
            throw new GeneralSecurityException("Digest de intencion no disponible");
        }
        return digest.obtenerValor();
    }

    private static void exigirTransaccion(Connection conexion) throws SQLException {
        if (conexion.getAutoCommit() || conexion.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Persistencia financiera requiere transaccion READ COMMITTED");
        }
    }

    private static void exigirUnaFila(int filas) throws SQLException {
        if (filas != 1) {
            throw new SQLException("Escritura financiera no confirmo exactamente una fila");
        }
    }
}
