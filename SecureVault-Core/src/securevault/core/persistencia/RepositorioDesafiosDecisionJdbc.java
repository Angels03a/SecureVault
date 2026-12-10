package securevault.core.persistencia;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.core.seguridad.IdentidadSesion;

/** Acceso a retos financieros de una cuenta ya bloqueada; no concede autorizacion. */
final class RepositorioDesafiosDecisionJdbc {
    private static final int MAX_DESAFIOS_VIGENTES = 5;
    private static final String CONTEXTO = "supervisor_id=? AND identificador_token=? AND orden_id=? "
            + "AND hash_orden=? AND decision=? AND version_orden=?";
    private static final String VIGENCIA = "completada_utc IS NULL AND intentos_fallidos<? "
            + "AND creada_utc<=? AND vence_utc>?";
    private final Connection conexion;
    private final IdentidadSesion identidad;
    private final long instante;

    RepositorioDesafiosDecisionJdbc(Connection conexion, IdentidadSesion identidad, long instante) {
        this.conexion = conexion;
        this.identidad = identidad;
        this.instante = instante;
    }

    ResultadoOperacion<DesafioDecision> emitir(SolicitudDecision solicitud, long version, SecureRandom generador)
            throws SQLException {
        ResultadoOperacion<DesafioDecision> desafio = buscarVigente(solicitud, version);
        if (!desafio.esAceptado() && admiteNuevoDesafio()) {
            String identificador = VerificacionMfaAcceso.generarIdentificador(generador);
            desafio = DesafioDecision.crear(identificador, identidad.obtenerIdentificadorSesion(), version,
                    Math.addExact(instante, VerificacionMfaAcceso.SEGUNDOS_VIGENCIA));
            if (desafio.esAceptado()) {
                insertar(solicitud, desafio.obtenerValor());
            }
        }
        return desafio;
    }

    private ResultadoOperacion<DesafioDecision> buscarVigente(SolicitudDecision solicitud, long version)
            throws SQLException {
        ResultadoOperacion<DesafioDecision> desafio = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id,vence_utc FROM desafios_decision WHERE " + CONTEXTO + " AND " + VIGENCIA
                + " ORDER BY creada_utc DESC,id DESC LIMIT 1 FOR UPDATE")) {
            vincularContexto(consulta, solicitud, version);
            vincularVigencia(consulta, 7);
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    desafio = DesafioDecision.crear(filas.getString(1), identidad.obtenerIdentificadorSesion(),
                            version, filas.getLong(2));
                    if (!desafio.esAceptado()) {
                        throw new SQLException("Desafio vigente almacenado invalido");
                    }
                }
            }
        }
        return desafio;
    }

    /** Acota tambien la emision de retos, incluso cuando nunca se envia un codigo TOTP. */
    private boolean admiteNuevoDesafio() throws SQLException {
        boolean admite = false;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id FROM desafios_decision WHERE supervisor_id=? AND vence_utc>? LIMIT ?")) {
            consulta.setString(1, identidad.obtenerIdentificadorUsuario().toString());
            consulta.setLong(2, instante);
            consulta.setInt(3, MAX_DESAFIOS_VIGENTES);
            try (ResultSet filas = consulta.executeQuery()) {
                int cantidad = 0;
                while (filas.next()) {
                    cantidad++;
                }
                admite = cantidad < MAX_DESAFIOS_VIGENTES;
            }
        }
        return admite;
    }

    private void insertar(SolicitudDecision solicitud, DesafioDecision desafio) throws SQLException {
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO desafios_decision(supervisor_id,identificador_token,orden_id,hash_orden,decision,"
                + "version_orden,id,creada_utc,vence_utc) VALUES (?,?,?,?,?,?,?,?,?)")) {
            vincularContexto(insercion, solicitud, desafio.obtenerVersion());
            insercion.setString(7, desafio.obtenerIdentificador());
            insercion.setLong(8, instante);
            insercion.setLong(9, desafio.obtenerVenceUtc());
            exigirUnaFila(insercion.executeUpdate());
        }
    }

    boolean admiteCodigo(SolicitudDecision solicitud, DecisionCanonica decision) throws SQLException {
        boolean admite = false;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id FROM desafios_decision WHERE " + CONTEXTO + " AND " + VIGENCIA + " AND id=? FOR UPDATE")) {
            vincularContexto(consulta, solicitud, decision.obtenerVersion());
            vincularVigencia(consulta, 7);
            consulta.setString(10, decision.obtenerIdentificadorDesafio());
            try (ResultSet filas = consulta.executeQuery()) {
                admite = filas.next();
            }
        }
        return admite;
    }

    /** Solo despues de admitir el contexto exacto bajo bloqueo. */
    void registrarFallo(DecisionCanonica decision) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE desafios_decision SET intentos_fallidos=intentos_fallidos+1 "
                + "WHERE id=? AND supervisor_id=? AND " + VIGENCIA)) {
            actualizacion.setString(1, decision.obtenerIdentificadorDesafio());
            actualizacion.setString(2, identidad.obtenerIdentificadorUsuario().toString());
            vincularVigencia(actualizacion, 3);
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    void consumir(DecisionCanonica decision) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE desafios_decision SET completada_utc=? WHERE id=? AND supervisor_id=? AND " + VIGENCIA)) {
            actualizacion.setLong(1, instante);
            actualizacion.setString(2, decision.obtenerIdentificadorDesafio());
            actualizacion.setString(3, identidad.obtenerIdentificadorUsuario().toString());
            vincularVigencia(actualizacion, 4);
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    private void vincularContexto(PreparedStatement sentencia, SolicitudDecision solicitud, long version)
            throws SQLException {
        sentencia.setString(1, identidad.obtenerIdentificadorUsuario().toString());
        sentencia.setString(2, identidad.obtenerIdentificadorSesion().toString());
        sentencia.setString(3, solicitud.obtenerOrden().toString());
        sentencia.setBytes(4, solicitud.obtenerHashOrden());
        sentencia.setString(5, solicitud.obtenerDecision().name());
        sentencia.setLong(6, version);
    }

    private void vincularVigencia(PreparedStatement sentencia, int posicion) throws SQLException {
        sentencia.setInt(posicion, VerificacionMfaAcceso.MAX_FALLOS);
        sentencia.setLong(posicion + 1, instante);
        sentencia.setLong(posicion + 2, instante);
    }

    private static void exigirUnaFila(int filas) throws SQLException {
        if (filas != 1) {
            throw new SQLException("No se modifico exactamente un desafio de decision");
        }
    }
}
