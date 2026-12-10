package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;
import java.util.Arrays;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Persistencia de resoluciones e idempotencia; el servicio comprueba la autorizacion y las firmas. */
final class RepositorioResolucionesJdbc {
    private final Connection conexion;
    private final CifradoEvidenciaFinanciera cifrado;

    RepositorioResolucionesJdbc(Connection conexion, CifradoReposo cifrado) {
        this.conexion = conexion;
        this.cifrado = new CifradoEvidenciaFinanciera(cifrado);
    }

    /** Bloquea la orden antes de consultar resoluciones o estado; excluye las ordenes propias. */
    ResultadoOperacion<OrdenBloqueada> bloquearOrden(UUID orden, UUID supervisor)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<OrdenBloqueada> estado = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT estado,version FROM ordenes WHERE id=? AND operador_id<>? FOR UPDATE")) {
            consulta.setString(1, orden.toString());
            consulta.setString(2, supervisor.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    estado = ResultadoOperacion.aceptado(new OrdenBloqueada(filas.getString(1), filas.getLong(2)));
                }
            }
        }
        return estado;
    }

    /** La orden original no admite ediciones; su unica transicion incrementa la version inicial. */
    static final class OrdenBloqueada {
        private final boolean esPendiente;
        private final long version;

        OrdenBloqueada(String estado, long version) throws GeneralSecurityException {
            esPendiente = "PENDIENTE".equals(estado);
            boolean esTerminal = "AUTORIZADA".equals(estado) || "RECHAZADA".equals(estado);
            if ((esPendiente && version != 1) || (esTerminal && version != 2) || (!esPendiente && !esTerminal)) {
                throw new GeneralSecurityException("Estado o version de orden no corresponden al ciclo permitido");
            }
            this.version = version;
        }

        boolean esPendiente() {
            return esPendiente;
        }

        long obtenerVersion() {
            return version;
        }
    }

    /** Una fila pendiente no puede contradecir evidencia durable de una resolucion anterior. */
    void exigirSinResolucionPrevia(UUID orden) throws SQLException, GeneralSecurityException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT EXISTS(SELECT 1 FROM resoluciones_orden WHERE orden_id=?),"
                + "EXISTS(SELECT 1 FROM idempotencia_financiera WHERE orden_id=? AND accion='RESOLVE_ORDER'),"
                + "EXISTS(SELECT 1 FROM bitacora_seguridad WHERE orden_id=? AND accion='RESOLVE_ORDER' "
                + "AND resultado='OK')")) {
            for (int posicion = 1; posicion <= 3; posicion++) {
                consulta.setString(posicion, orden.toString());
            }
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next() || filas.getBoolean(1) || filas.getBoolean(2) || filas.getBoolean(3)) {
                    throw new GeneralSecurityException("Estado pendiente contradice evidencia de resolucion");
                }
            }
        }
    }

    /** Reintento por actor y requestId; comprueba el vinculo antes de devolver cualquier resultado. */
    ResultadoOperacion<CodigoRespuesta> buscarConfirmacion(SolicitudTransporte solicitud, UUID actor,
            DecisionFirmada evidencia) throws SQLException, IOException, GeneralSecurityException {
        ResultadoOperacion<CodigoRespuesta> confirmacion = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT orden_id,digest_intencion,vinculo_cifrado FROM idempotencia_financiera "
                + "WHERE actor_id=? AND accion='RESOLVE_ORDER' AND request_id=?")) {
            consulta.setString(1, actor.toString());
            consulta.setString(2, solicitud.obtenerIdentificadorSolicitud().toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    confirmacion = ResultadoOperacion.aceptado(comprobarVinculo(filas,
                            solicitud.obtenerIdentificadorSolicitud(), evidencia));
                }
            }
        }
        return confirmacion;
    }

    private CodigoRespuesta comprobarVinculo(ResultSet fila, UUID identificadorSolicitud, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        String orden = fila.getString("orden_id");
        byte[] digest = fila.getBytes("digest_intencion");
        String actor = evidencia.obtenerDecision().obtenerIdentificadorSupervisor();
        cifrado.comprobarCifrado(CampoCifrado.VINCULO_IDEMPOTENCIA, identificadorSolicitud,
                CifradoEvidenciaFinanciera.construirVinculo(AccionProtocolo.RESOLVE_ORDER,
                        actor, identificadorSolicitud, orden, digest), fila.getBytes("vinculo_cifrado"));
        CodigoRespuesta codigo = CodigoRespuesta.CONFLICT;
        if (MessageDigest.isEqual(digest, evidencia.calcularDigestIntencion())) {
            if (!evidencia.obtenerDecision().obtenerIdentificadorOrden().equals(orden)) {
                throw new GeneralSecurityException("Intencion vinculada a otra orden");
            }
            codigo = CodigoRespuesta.OK;
        }
        return codigo;
    }

    /** Comprueba evidencia persistida, estado terminal, version y correspondencia del evento original. */
    void comprobarResolucion(SolicitudTransporte solicitud, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        comprobarResolucion(solicitud.obtenerIdentificadorSolicitud(), evidencia);
    }

    private void comprobarResolucion(UUID solicitud, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        long instanteResolucion;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT o.estado,o.version,r.supervisor_id,r.llave_supervisor,r.firma_supervisor,"
                + "CASE WHEN OCTET_LENGTH(r.decision_canonica_cifrada)<=1024 THEN r.decision_canonica_cifrada "
                + "ELSE NULL END AS decision_canonica_cifrada,r.resuelta_utc FROM ordenes o JOIN resoluciones_orden r "
                + "ON o.id=r.orden_id WHERE o.id=?")) {
            consulta.setString(1, decision.obtenerIdentificadorOrden());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new GeneralSecurityException("Resolucion confirmada ausente");
                }
                comprobarEvidencia(filas, evidencia);
                instanteResolucion = filas.getLong("resuelta_utc");
            }
        }
        comprobarDesafioConsumido(decision, instanteResolucion);
        comprobarEvento(solicitud, evidencia, instanteResolucion);
    }

    private void comprobarDesafioConsumido(DecisionCanonica decision, long instante)
            throws SQLException, GeneralSecurityException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id FROM desafios_decision WHERE id=? AND supervisor_id=? AND identificador_token=? "
                + "AND orden_id=? AND hash_orden=? AND decision=? AND version_orden=? AND completada_utc=? "
                + "AND intentos_fallidos<3 AND creada_utc<=? AND vence_utc>?")) {
            consulta.setString(1, decision.obtenerIdentificadorDesafio());
            consulta.setString(2, decision.obtenerIdentificadorSupervisor());
            consulta.setString(3, decision.obtenerIdentificadorSesion());
            consulta.setString(4, decision.obtenerIdentificadorOrden());
            consulta.setBytes(5, decision.obtenerHashOrden());
            consulta.setString(6, decision.obtenerDecision().name());
            consulta.setLong(7, decision.obtenerVersion());
            consulta.setLong(8, instante);
            consulta.setLong(9, instante);
            consulta.setLong(10, instante);
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new GeneralSecurityException("Desafio consumido no corresponde a la resolucion");
                }
            }
        }
    }

    private void comprobarEvidencia(ResultSet fila, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        boolean coincide = decision.obtenerDecision().name().equals(fila.getString("estado"))
                && decision.obtenerVersion() + 1 == fila.getLong("version")
                && decision.obtenerIdentificadorSupervisor().equals(fila.getString("supervisor_id"))
                && decision.obtenerIdentificadorClaveSupervisor().equals(fila.getString("llave_supervisor"))
                && MessageDigest.isEqual(evidencia.copiarFirma(), fila.getBytes("firma_supervisor"));
        if (!coincide) {
            throw new GeneralSecurityException("Metadatos de resolucion alterados");
        }
        cifrado.comprobarCifrado(CampoCifrado.DECISION_CANONICA, UUID.fromString(decision.obtenerIdentificadorOrden()),
                decision.obtenerBytesCanonicos(), fila.getBytes("decision_canonica_cifrada"));
    }

    private void comprobarEvento(UUID solicitud, DecisionFirmada evidencia, long instante)
            throws SQLException, IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT digest_evidencia FROM bitacora_seguridad WHERE accion='RESOLVE_ORDER' AND resultado='OK' "
                + "AND motivo='ORDEN_RESUELTA' AND request_id=? AND actor_id=? AND orden_id=? "
                + "AND rol='SUPERVISOR' AND instante_utc=? LIMIT 2")) {
            consulta.setString(1, solicitud.toString());
            consulta.setString(2, decision.obtenerIdentificadorSupervisor());
            consulta.setString(3, decision.obtenerIdentificadorOrden());
            consulta.setLong(4, instante);
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next() || !MessageDigest.isEqual(evidencia.calcularDigestIntencion(), filas.getBytes(1))
                        || filas.next()) {
                    throw new GeneralSecurityException("Evento de resolucion no corresponde a la evidencia");
                }
            }
        }
    }

    /** Recupera y contrasta la resolucion con idempotencia, reto consumido y evento terminal. */
    DecisionFirmada recuperarParaAuditoria(UUID orden) throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada evidencia;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT CASE WHEN OCTET_LENGTH(decision_canonica_cifrada)<=1024 THEN decision_canonica_cifrada "
                + "ELSE NULL END, firma_supervisor FROM resoluciones_orden WHERE orden_id=?")) {
            consulta.setString(1, orden.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new GeneralSecurityException("Resolucion terminal sin evidencia");
                }
                evidencia = reconstruirDecision(orden, filas);
            }
        }
        UUID solicitud = comprobarIdempotenciaAuditoria(orden, evidencia);
        comprobarResolucion(solicitud, evidencia);
        return evidencia;
    }

    private DecisionFirmada reconstruirDecision(UUID orden, ResultSet fila)
            throws SQLException, GeneralSecurityException {
        byte[] canonica = cifrado.descifrarCampo(CampoCifrado.DECISION_CANONICA, orden, fila.getBytes(1));
        DecisionFirmada evidencia;
        try {
            ResultadoOperacion<DecisionCanonica> lectura = DecisionCanonica.interpretar(canonica);
            if (!lectura.esAceptado() || !orden.toString().equals(lectura.obtenerValor().obtenerIdentificadorOrden())) {
                throw new GeneralSecurityException("Representacion de resolucion no corresponde a la orden");
            }
            ResultadoOperacion<DecisionFirmada> firma = DecisionFirmada.crear(lectura.obtenerValor(), fila.getBytes(2));
            if (!firma.esAceptado()) {
                throw new GeneralSecurityException("Firma de resolucion almacenada invalida");
            }
            evidencia = firma.obtenerValor();
        } finally {
            Arrays.fill(canonica, (byte) 0);
        }
        return evidencia;
    }

    private UUID comprobarIdempotenciaAuditoria(UUID orden, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        UUID solicitud;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT request_id,actor_id,orden_id,digest_intencion,vinculo_cifrado FROM idempotencia_financiera "
                + "WHERE accion='RESOLVE_ORDER' AND orden_id=?")) {
            consulta.setString(1, orden.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next() || !evidencia.obtenerDecision().obtenerIdentificadorSupervisor()
                        .equals(filas.getString("actor_id"))) {
                    throw new GeneralSecurityException("Idempotencia de resolucion ausente o ajena");
                }
                String identificador = filas.getString("request_id");
                if (!identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
                    throw new GeneralSecurityException("Solicitud de resolucion almacenada invalida");
                }
                solicitud = UUID.fromString(identificador);
                if (comprobarVinculo(filas, solicitud, evidencia) != CodigoRespuesta.OK) {
                    throw new GeneralSecurityException("Idempotencia no corresponde a la resolucion");
                }
            }
        }
        return solicitud;
    }

    void guardar(SolicitudTransporte solicitud, DecisionFirmada evidencia, long instante)
            throws SQLException, IOException, GeneralSecurityException {
        actualizarEstado(evidencia.obtenerDecision());
        insertarEvidencia(evidencia, instante);
        insertarConfirmacion(solicitud, evidencia);
    }

    private void actualizarEstado(DecisionCanonica decision) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE ordenes SET estado=?,version=version+1 WHERE id=? AND estado='PENDIENTE' AND version=? "
                + "AND operador_id<>?")) {
            actualizacion.setString(1, decision.obtenerDecision().name());
            actualizacion.setString(2, decision.obtenerIdentificadorOrden());
            actualizacion.setLong(3, decision.obtenerVersion());
            actualizacion.setString(4, decision.obtenerIdentificadorSupervisor());
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    private void insertarEvidencia(DecisionFirmada evidencia, long instante)
            throws SQLException, IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        UUID orden = UUID.fromString(decision.obtenerIdentificadorOrden());
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO resoluciones_orden(orden_id,supervisor_id,decision_canonica_cifrada,"
                + "firma_supervisor,llave_supervisor,resuelta_utc) VALUES (?,?,?,?,?,?)")) {
            insercion.setString(1, orden.toString());
            insercion.setString(2, decision.obtenerIdentificadorSupervisor());
            insercion.setBytes(3, cifrado.cifrarCampo(CampoCifrado.DECISION_CANONICA, orden,
                    decision.obtenerBytesCanonicos()));
            insercion.setBytes(4, evidencia.copiarFirma());
            insercion.setString(5, decision.obtenerIdentificadorClaveSupervisor());
            insercion.setLong(6, instante);
            exigirUnaFila(insercion.executeUpdate());
        }
    }

    private void insertarConfirmacion(SolicitudTransporte solicitud, DecisionFirmada evidencia)
            throws SQLException, IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        UUID identificadorSolicitud = solicitud.obtenerIdentificadorSolicitud();
        byte[] digest = evidencia.calcularDigestIntencion();
        String actor = decision.obtenerIdentificadorSupervisor();
        String orden = decision.obtenerIdentificadorOrden();
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO idempotencia_financiera(actor_id,accion,request_id,orden_id,digest_intencion,"
                + "vinculo_cifrado) VALUES (?,'RESOLVE_ORDER',?,?,?,?)")) {
            insercion.setString(1, actor);
            insercion.setString(2, identificadorSolicitud.toString());
            insercion.setString(3, orden);
            insercion.setBytes(4, digest);
            insercion.setBytes(5, cifrado.cifrarCampo(CampoCifrado.VINCULO_IDEMPOTENCIA, identificadorSolicitud,
                    CifradoEvidenciaFinanciera.construirVinculo(AccionProtocolo.RESOLVE_ORDER,
                        actor, identificadorSolicitud, orden, digest)));
            exigirUnaFila(insercion.executeUpdate());
        }
    }

    private static void exigirUnaFila(int filas) throws SQLException {
        if (filas != 1) {
            throw new SQLException("No se modifico exactamente una fila financiera");
        }
    }
}
