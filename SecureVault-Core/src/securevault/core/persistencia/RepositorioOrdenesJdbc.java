package securevault.core.persistencia;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Savepoint;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.DecodificadorUtf8;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Persistencia financiera bajo el bloqueo de usuario y la transaccion del servicio autoritativo. */
final class RepositorioOrdenesJdbc {
    private static final int MAX_BYTES_CANONICA_CIFRADA = 8192;
    private static final int MAX_BYTES_SOBRE_RESPALDO = RespaldoCanonico.MAX_BYTES + 100;
    // Se solicita una cuarta fila para detectar exceso de respaldos, no para aceptarla.
    private static final String CONSULTA_EVIDENCIA =
            "SELECT id,operador_id,llave_operador,hash_orden,firma_operador,monto_cifrado,beneficiario_cifrado,"
            + "descripcion_cifrada,CASE WHEN OCTET_LENGTH(orden_canonica_cifrada)<=? "
            + "THEN orden_canonica_cifrada ELSE NULL END AS orden_canonica_cifrada FROM ordenes WHERE id=?";
    private static final String CONSULTA_RESPALDOS =
            "SELECT id,posicion,mime,nombre_cifrado,CASE WHEN OCTET_LENGTH(contenido_cifrado)<=? "
            + "THEN contenido_cifrado ELSE NULL END AS contenido_cifrado,hash_contenido FROM respaldos "
            + "WHERE orden_id=? ORDER BY posicion LIMIT 4";
    private static final String UUID_CANONICO = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private final CifradoEvidenciaFinanciera cifrado;

    RepositorioOrdenesJdbc(CifradoReposo cifrado) {
        if (cifrado == null) {
            throw new IllegalArgumentException("Cifrado de ordenes requerido");
        }
        this.cifrado = new CifradoEvidenciaFinanciera(cifrado);
    }

    /** Solo identificadores candidatos; el servicio autoriza su lista y verifica evidencia en cada detalle. */
    ResultadoOperacion<List<UUID>> listarPendientes(Connection conexion, UUID supervisor, String cursor)
            throws SQLException, GeneralSecurityException {
        exigirTransaccion(conexion);
        ResultadoOperacion<List<UUID>> pagina = ResultadoOperacion.rechazado();
        if (supervisor != null && cursor != null && (cursor.isEmpty() || cursor.matches(UUID_CANONICO))) {
            List<UUID> identificadores = new ArrayList<UUID>();
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT id FROM ordenes WHERE estado='PENDIENTE' AND operador_id<>? AND id>? "
                    + "ORDER BY id LIMIT ?")) {
                consulta.setString(1, supervisor.toString());
                consulta.setString(2, cursor);
                consulta.setInt(3, ConsultaOrden.MAX_ORDENES_PAGINA);
                try (ResultSet filas = consulta.executeQuery()) {
                    while (filas.next()) {
                        identificadores.add(interpretarIdentificador(filas.getString("id")));
                    }
                }
            }
            pagina = ResultadoOperacion.aceptado(Collections.unmodifiableList(identificadores));
        }
        return pagina;
    }

    /** El llamador debe haber autorizado al supervisor; la lectura no acredita la firma RSA ni concede permiso. */
    ResultadoOperacion<OrdenFirmada> recuperarPendiente(Connection conexion, UUID supervisor, UUID identificador)
            throws SQLException, IOException, GeneralSecurityException {
        return recuperarOrden(conexion, supervisor, identificador, true);
    }

    /** Solo para revalidar una intencion de resolucion ya confirmada; no habilita consultas generales. */
    ResultadoOperacion<OrdenFirmada> recuperarResuelta(Connection conexion, UUID supervisor, UUID identificador)
            throws SQLException, IOException, GeneralSecurityException {
        return recuperarOrden(conexion, supervisor, identificador, false);
    }

    // Cuatro parametros: transaccion, supervisor, orden y restriccion de estado, sin duplicar lectura de evidencia.
    private ResultadoOperacion<OrdenFirmada> recuperarOrden(Connection conexion, UUID supervisor,
            UUID identificador, boolean esPendiente) throws SQLException, IOException, GeneralSecurityException {
        exigirTransaccion(conexion);
        ResultadoOperacion<OrdenFirmada> lectura = ResultadoOperacion.rechazado();
        if (supervisor != null && identificador != null) {
            try (PreparedStatement consulta = conexion.prepareStatement(
                    CONSULTA_EVIDENCIA + " AND operador_id<>? AND (estado='PENDIENTE')=? FOR UPDATE")) {
                consulta.setInt(1, MAX_BYTES_CANONICA_CIFRADA);
                consulta.setString(2, identificador.toString());
                consulta.setString(3, supervisor.toString());
                consulta.setBoolean(4, esPendiente);
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next()) {
                        exigirIdentificador(filas, identificador);
                        lectura = recuperarEvidencia(conexion, filas, true);
                    }
                }
            } catch (SQLException | RuntimeException excepcion) {
                if (lectura.esAceptado()) {
                    lectura.obtenerValor().close();
                }
                throw excepcion;
            }
        }
        return lectura;
    }

    /** Lectura sin bloqueos de fila: el auditor ya posee el bloqueo de cabeza y no modifica ordenes. */
    ResultadoOperacion<OrdenFirmada> recuperarParaAuditoria(Connection conexion, UUID identificador)
            throws SQLException, IOException, GeneralSecurityException {
        exigirTransaccion(conexion);
        ResultadoOperacion<OrdenFirmada> lectura = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(CONSULTA_EVIDENCIA)) {
            consulta.setInt(1, MAX_BYTES_CANONICA_CIFRADA);
            consulta.setString(2, identificador.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    exigirIdentificador(filas, identificador);
                    lectura = recuperarEvidencia(conexion, filas, false);
                }
            }
        } catch (SQLException | RuntimeException excepcion) {
            if (lectura.esAceptado()) {
                lectura.obtenerValor().close();
            }
            throw excepcion;
        }
        return lectura;
    }

    private ResultadoOperacion<OrdenFirmada> recuperarEvidencia(Connection conexion, ResultSet fila,
            boolean bloquearFilas) throws SQLException, IOException, GeneralSecurityException {
        UUID identificador = interpretarIdentificador(fila.getString("id"));
        ResultadoOperacion<OrdenFirmada> lectura = ResultadoOperacion.rechazado();
        try (RespaldosRecuperados respaldos = recuperarRespaldos(conexion, identificador, bloquearFilas)) {
            OrdenCanonica orden = reconstruirOrden(fila, identificador, respaldos.descriptores);
            ResultadoOperacion<OrdenFirmada> candidata = OrdenFirmada.crear(orden, respaldos.contenidos,
                    fila.getBytes("firma_operador"));
            if (!candidata.esAceptado()) {
                throw new GeneralSecurityException("Evidencia de orden almacenada invalida");
            }
            OrdenFirmada firmada = candidata.obtenerValor();
            try {
                comprobarMetadatos(fila, firmada);
                cifrado.comprobarCifrado(CampoCifrado.ORDEN_CANONICA, identificador, orden.obtenerBytesCanonicos(),
                        fila.getBytes("orden_canonica_cifrada"));
                comprobarRegistroCreacion(conexion, firmada, bloquearFilas);
                lectura = ResultadoOperacion.aceptado(firmada);
            } finally {
                if (!lectura.esAceptado()) {
                    firmada.close();
                }
            }
        }
        return lectura;
    }

    private OrdenCanonica reconstruirOrden(ResultSet fila, UUID identificador, List<RespaldoCanonico> respaldos)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<Monto> monto = Monto.crear(descifrarTexto(CampoCifrado.MONTO, identificador,
                fila.getBytes("monto_cifrado")));
        if (!monto.esAceptado()) {
            throw new GeneralSecurityException("Monto almacenado invalido");
        }
        ResultadoOperacion<OrdenCanonica> orden = OrdenCanonica.crear(identificador.toString(),
                fila.getString("operador_id"), fila.getString("llave_operador"), monto.obtenerValor(), "MXN",
                descifrarTexto(CampoCifrado.BENEFICIARIO, identificador, fila.getBytes("beneficiario_cifrado")),
                descifrarTexto(CampoCifrado.DESCRIPCION, identificador, fila.getBytes("descripcion_cifrada")),
                respaldos);
        if (!orden.esAceptado()) {
            throw new GeneralSecurityException("Representacion de orden almacenada invalida");
        }
        return orden.obtenerValor();
    }

    private RespaldosRecuperados recuperarRespaldos(Connection conexion, UUID identificador, boolean bloquearFilas)
            throws SQLException, GeneralSecurityException {
        RespaldosRecuperados respaldos = new RespaldosRecuperados();
        boolean esCompleta = false;
        try {
            String sentencia = CONSULTA_RESPALDOS;
            if (bloquearFilas) {
                sentencia += " FOR SHARE";
            }
            try (PreparedStatement consulta = conexion.prepareStatement(sentencia)) {
                consulta.setInt(1, MAX_BYTES_SOBRE_RESPALDO);
                consulta.setString(2, identificador.toString());
                try (ResultSet filas = consulta.executeQuery()) {
                    while (filas.next()) {
                        recuperarRespaldo(filas, respaldos);
                    }
                }
            }
            esCompleta = true;
        } finally {
            if (!esCompleta) {
                respaldos.close();
            }
        }
        return respaldos;
    }

    private void recuperarRespaldo(ResultSet fila, RespaldosRecuperados respaldos)
            throws SQLException, GeneralSecurityException {
        int posicion = respaldos.descriptores.size();
        if (posicion >= 3 || fila.getInt("posicion") != posicion) {
            throw new GeneralSecurityException("Cantidad o posicion de respaldo almacenado invalida");
        }
        UUID identificador = interpretarIdentificador(fila.getString("id"));
        byte[] contenido = cifrado.descifrarCampo(CampoCifrado.CONTENIDO_RESPALDO, identificador,
                fila.getBytes("contenido_cifrado"));
        // La coleccion toma posesion antes de cualquier validacion posterior, incluso si falla.
        respaldos.contenidos.add(contenido);
        ResultadoOperacion<RespaldoCanonico> descriptor = RespaldoCanonico.crear(identificador.toString(),
                fila.getString("mime"), descifrarTexto(CampoCifrado.NOMBRE_RESPALDO, identificador,
                        fila.getBytes("nombre_cifrado")), contenido);
        if (!descriptor.esAceptado() || !MessageDigest.isEqual(descriptor.obtenerValor().obtenerHashContenido(),
                fila.getBytes("hash_contenido"))) {
            throw new GeneralSecurityException("Descriptor o contenido de respaldo almacenado invalido");
        }
        respaldos.descriptores.add(descriptor.obtenerValor());
    }

    private void comprobarRegistroCreacion(Connection conexion, OrdenFirmada firmada, boolean bloquearFilas)
            throws SQLException, IOException, GeneralSecurityException {
        String sentencia = "SELECT actor_id,request_id,orden_id,digest_intencion,vinculo_cifrado "
                + "FROM idempotencia_financiera WHERE accion=? AND orden_id=?";
        if (bloquearFilas) {
            sentencia += " FOR SHARE";
        }
        try (PreparedStatement consulta = conexion.prepareStatement(sentencia)) {
            consulta.setString(1, AccionProtocolo.CREATE_ORDER.name());
            consulta.setString(2, firmada.obtenerOrden().obtenerIdentificadorOrden());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next() || !firmada.obtenerOrden().obtenerIdentificadorOperador().equals(
                        filas.getString("actor_id"))) {
                    throw new GeneralSecurityException("Registro de creacion ausente o ajeno");
                }
                UUID solicitud = interpretarIdentificador(filas.getString("request_id"));
                if (comprobarConfirmacion(filas, solicitud, firmada) != CodigoRespuesta.OK) {
                    throw new GeneralSecurityException("Registro de creacion no corresponde a la evidencia");
                }
            }
        }
    }

    private static void exigirIdentificador(ResultSet fila, UUID esperado)
            throws SQLException, GeneralSecurityException {
        if (!esperado.equals(interpretarIdentificador(fila.getString("id")))) {
            throw new GeneralSecurityException("Identificador de evidencia no corresponde a la consulta");
        }
    }

    private static UUID interpretarIdentificador(String texto) throws GeneralSecurityException {
        if (texto == null || !texto.matches(UUID_CANONICO)) {
            throw new GeneralSecurityException("Identificador almacenado invalido");
        }
        return UUID.fromString(texto);
    }

    private String descifrarTexto(CampoCifrado campo, UUID fila, byte[] sobre) throws GeneralSecurityException {
        byte[] claro = cifrado.descifrarCampo(campo, fila, sobre);
        String texto;
        try {
            ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(claro);
            if (!lectura.esAceptado()) {
                throw new GeneralSecurityException("Texto almacenado no es UTF-8 valido");
            }
            char[] caracteres = lectura.obtenerValor();
            try {
                texto = new String(caracteres);
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
        return texto;
    }

    /** Propiedad exclusiva durante la reconstruccion; OrdenFirmada toma copias antes del cierre. */
    private static final class RespaldosRecuperados implements AutoCloseable {
        private final List<RespaldoCanonico> descriptores = new ArrayList<RespaldoCanonico>();
        private final List<byte[]> contenidos = new ArrayList<byte[]>();

        @Override
        public void close() {
            for (byte[] contenido : contenidos) {
                Arrays.fill(contenido, (byte) 0);
            }
            contenidos.clear();
            descriptores.clear();
        }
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
            cifrado.comprobarCifrado(CampoCifrado.VINCULO_IDEMPOTENCIA, solicitud,
                    CifradoEvidenciaFinanciera.construirVinculo(AccionProtocolo.CREATE_ORDER,
                    firmada.obtenerOrden().obtenerIdentificadorOperador(), solicitud,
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
        insercion.setBytes(6, cifrado.cifrarCampo(CampoCifrado.ORDEN_CANONICA, identificador,
                    orden.obtenerBytesCanonicos()));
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
        insercion.setBytes(6, cifrado.cifrarCampo(CampoCifrado.CONTENIDO_RESPALDO, identificador,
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
            insercion.setBytes(6, cifrado.cifrarCampo(CampoCifrado.VINCULO_IDEMPOTENCIA, solicitud,
                    CifradoEvidenciaFinanciera.construirVinculo(AccionProtocolo.CREATE_ORDER,
                    orden.obtenerIdentificadorOperador(), solicitud,
                            orden.obtenerIdentificadorOrden(), digest)));
            exigirUnaFila(insercion.executeUpdate());
        } finally {
            Arrays.fill(digest, (byte) 0);
        }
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
        cifrado.comprobarCifrado(CampoCifrado.MONTO, identificador,
                orden.obtenerMontoCanonico().getBytes(StandardCharsets.UTF_8), filas.getBytes("monto_cifrado"));
        cifrado.comprobarCifrado(CampoCifrado.BENEFICIARIO, identificador,
                orden.obtenerBeneficiario().getBytes(StandardCharsets.UTF_8), filas.getBytes("beneficiario_cifrado"));
        cifrado.comprobarCifrado(CampoCifrado.DESCRIPCION, identificador,
                orden.obtenerDescripcion().getBytes(StandardCharsets.UTF_8), filas.getBytes("descripcion_cifrada"));
        cifrado.comprobarCifrado(CampoCifrado.ORDEN_CANONICA, identificador, orden.obtenerBytesCanonicos(),
                filas.getBytes("orden_canonica_cifrada"));
    }

    private void comprobarRespaldos(Connection conexion, OrdenFirmada firmada)
            throws SQLException, GeneralSecurityException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                CONSULTA_RESPALDOS)) {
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
        cifrado.comprobarCifrado(CampoCifrado.NOMBRE_RESPALDO, identificador,
                respaldo.obtenerNombreArchivo().getBytes(StandardCharsets.UTF_8), filas.getBytes("nombre_cifrado"));
        cifrado.comprobarCifrado(CampoCifrado.CONTENIDO_RESPALDO, identificador, obtenerContenido(firmada, posicion),
                filas.getBytes("contenido_cifrado"));
    }

    private byte[] cifrarTexto(CampoCifrado campo, UUID fila, String texto) throws GeneralSecurityException {
        return cifrado.cifrarCampo(campo, fila, texto.getBytes(StandardCharsets.UTF_8));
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
