package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLNonTransientException;
import java.time.Clock;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.RegistroNonces;

/** Rechaza si no puede confirmar el registro durable del nonce. */
public final class RegistroNoncesJdbc implements RegistroNonces {
    private static final int MAX_NONCES_REGISTRADOS = 16384;
    private static final int MARGEN_SEGUNDOS = 5;
    private final ConexionesMysql conexiones;
    private final Clock reloj;

    public RegistroNoncesJdbc(ConexionesMysql conexiones, Clock reloj) {
        this.conexiones = conexiones;
        this.reloj = reloj;
    }

    @Override
    public boolean registrar(String identificadorClaveM2m, byte[] nonce, long instanteSolicitud) {
        boolean aceptado = false;
        if (identificadorClaveM2m != null && identificadorClaveM2m.matches("[!-~]{1,64}") && nonce != null
                && nonce.length == 16) {
            try (Connection conexion = conexiones.abrir()) {
                conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
                conexion.setAutoCommit(false);
                try {
                    aceptado = registrarEnTransaccion(conexion,
                            identificadorClaveM2m.getBytes(StandardCharsets.US_ASCII),
                            nonce, instanteSolicitud);
                    conexion.commit();
                } catch (SQLException excepcion) {
                    conexiones.revertir(conexion, excepcion);
                    conexiones.notificarFallo(excepcion);
                    aceptado = false;
                }
            } catch (SQLException excepcion) {
                // El resultado incierto de un commit nunca autoriza la solicitud.
                conexiones.notificarFallo(excepcion);
                aceptado = false;
            }
        }
        return aceptado;
    }

    // Excepcion de 4 parametros: la conexion bloqueada y la identidad, nonce e instante autenticados.
    private boolean registrarEnTransaccion(Connection conexion, byte[] identificadorClaveM2m, byte[] nonce,
            long instanteSolicitud)
            throws SQLException {
        boolean aceptado = false;
        long ultimoInstanteRegistrado = bloquearControlNonces(conexion);
        long ahora = reloj.instant().getEpochSecond();
        if (ahora >= ultimoInstanteRegistrado && ahora > 0) {
            actualizarInstanteRegistrado(conexion, ahora);
            if (instanteSolicitud >= ahora - AutenticadorM2m.VENTANA_SEGUNDOS
                    && instanteSolicitud <= ahora + AutenticadorM2m.VENTANA_SEGUNDOS
                            && hayCapacidadParaNonce(conexion)) {
                aceptado = insertarNonce(conexion, identificadorClaveM2m, nonce, instanteSolicitud);
            }
        }
        return aceptado;
    }

    private long bloquearControlNonces(Connection conexion) throws SQLException {
        long ultimoInstanteRegistrado;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT ultimo_instante FROM control_nonces WHERE id=1 FOR UPDATE");
                ResultSet filas = consulta.executeQuery()) {
            if (!filas.next()) {
                throw new SQLNonTransientException("Control de nonces ausente");
            }
            ultimoInstanteRegistrado = filas.getLong(1);
        }
        return ultimoInstanteRegistrado;
    }

    private void actualizarInstanteRegistrado(Connection conexion, long ahora) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "UPDATE control_nonces SET ultimo_instante=? WHERE id=1")) {
            consulta.setLong(1, ahora);
            consulta.executeUpdate();
        }
    }

    private boolean hayCapacidadParaNonce(Connection conexion) throws SQLException {
        boolean capacidad;
        try (PreparedStatement consulta = conexion.prepareStatement("SELECT COUNT(*) FROM nonce_m2m");
                ResultSet filas = consulta.executeQuery()) {
            capacidad = filas.next() && filas.getLong(1) < MAX_NONCES_REGISTRADOS;
        }
        return capacidad;
    }

    // Excepcion de 4 parametros: se usa la misma transaccion y los tres datos del registro persistente.
    private boolean insertarNonce(Connection conexion, byte[] identificadorClaveM2m, byte[] nonce,
            long instanteSolicitud)
            throws SQLException {
        boolean insertado = false;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "INSERT INTO nonce_m2m (akid,nonce,vence_utc) VALUES (?,?,?)")) {
            consulta.setBytes(1, identificadorClaveM2m);
            consulta.setBytes(2, nonce);
            consulta.setLong(3, instanteSolicitud + AutenticadorM2m.VENTANA_SEGUNDOS + MARGEN_SEGUNDOS);
            insertado = consulta.executeUpdate() == 1;
        } catch (SQLIntegrityConstraintViolationException excepcion) {
            if (excepcion.getErrorCode() != 1062) {
                throw excepcion;
            }
        }
        return insertado;
    }
}
