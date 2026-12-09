package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLNonTransientException;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.core.seguridad.RegistroIv;

public final class RegistroIvJdbc implements RegistroIv {
    private static final int MAX_USOS_CLAVE = 1000000;
    private final ConexionesMysql conexiones;

    public RegistroIvJdbc(ConexionesMysql conexiones) {
        this.conexiones = conexiones;
    }

    @Override
    public Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
        Estado estado = Estado.RECHAZADO;
        if (esReservaValida(identificadorClaveAes, huellaClaveAes, iv)) {
            try (Connection conexion = conexiones.abrir()) {
                conexion.setAutoCommit(false);
                estado = confirmarReserva(conexion, identificadorClaveAes, huellaClaveAes, iv);
            } catch (SQLException excepcion) {
                conexiones.notificarFallo(excepcion);
                estado = Estado.FALLO_TECNICO;
            }
        }
        return estado;
    }

    private static boolean esReservaValida(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
        return identificadorClaveAes != null && identificadorClaveAes.matches("[!-~]{1,64}")
                && huellaClaveAes != null && huellaClaveAes.length == 32 && iv != null && iv.length == 12;
    }

    // Excepcion de 4 parametros: conexion transaccional y los tres campos de la reserva de IV.
    private Estado confirmarReserva(Connection conexion, String identificadorClaveAes, byte[] huellaClaveAes,
            byte[] iv) throws SQLException {
        Estado estado = Estado.RECHAZADO;
        try {
            boolean reservado = intentarReserva(conexion, identificadorClaveAes, huellaClaveAes, iv);
            if (reservado) {
                conexion.commit();
                estado = Estado.ACEPTADO;
            } else {
                conexion.rollback();
            }
        } catch (SQLException excepcion) {
            conexiones.revertir(conexion, excepcion);
            throw excepcion;
        }
        return estado;
    }

    // Excepcion de 4 parametros: no se guarda el contexto de la transaccion en estado compartido.
    private boolean intentarReserva(Connection conexion, String identificadorClaveAes, byte[] huellaClaveAes,
            byte[] iv) throws SQLException {
        boolean reservado = false;
        try {
            reservado = reservarEnTransaccion(conexion,
                    identificadorClaveAes.getBytes(StandardCharsets.US_ASCII), huellaClaveAes, iv);
        } catch (SQLIntegrityConstraintViolationException excepcion) {
            // Una restriccion unica impide reutilizar el IV o asociar la misma clave a otro identificador.
            if (excepcion.getErrorCode() != 1062 || excepcion.getSuppressed().length > 0) {
                throw excepcion;
            }
        }
        return reservado;
    }

    // Excepcion de 4 parametros: mantiene la misma conexion y los bytes exactos de la reserva.
    private boolean reservarEnTransaccion(Connection conexion, byte[] identificadorClaveAes, byte[] huellaClaveAes,
            byte[] iv)
            throws SQLException {
        bloquearControlIv(conexion);
        boolean tieneCuota = comprobarCuotaClave(conexion, identificadorClaveAes, huellaClaveAes);
        boolean reservado = false;
        if (tieneCuota) {
            try (PreparedStatement insercionIv = conexion.prepareStatement(
                    "INSERT INTO iv_reposo(kid,iv) VALUES (?,?)");
                    PreparedStatement actualizacionUsos = conexion.prepareStatement(
                            "UPDATE claves_reposo SET usos=usos+1 WHERE kid=?")) {
                insercionIv.setBytes(1, identificadorClaveAes);
                insercionIv.setBytes(2, iv);
                actualizacionUsos.setBytes(1, identificadorClaveAes);
                if (insercionIv.executeUpdate() != 1 || actualizacionUsos.executeUpdate() != 1) {
                    throw new SQLNonTransientException("Reserva IV no actualizo exactamente una fila por sentencia");
                }
                reservado = true;
            }
        }
        return reservado;
    }

    private void bloquearControlIv(Connection conexion) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement("SELECT id FROM control_iv WHERE id=1 FOR UPDATE");
                ResultSet filas = consulta.executeQuery()) {
            if (!filas.next()) {
                throw new SQLNonTransientException("Control de IV ausente");
            }
        }
    }

    private boolean comprobarCuotaClave(Connection conexion, byte[] identificadorClaveAes, byte[] huellaClaveAes)
            throws SQLException {
        boolean tieneCuota;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT huella,usos FROM claves_reposo WHERE kid=?")) {
            consulta.setBytes(1, identificadorClaveAes);
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    tieneCuota = MessageDigest.isEqual(filas.getBytes(1), huellaClaveAes)
                            && filas.getInt(2) < MAX_USOS_CLAVE;
                } else {
                    tieneCuota = insertarClave(conexion, identificadorClaveAes, huellaClaveAes);
                }
            }
        }
        return tieneCuota;
    }

    private boolean insertarClave(Connection conexion, byte[] identificadorClaveAes, byte[] huellaClaveAes)
            throws SQLException {
        boolean insertada;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "INSERT INTO claves_reposo(kid,huella) VALUES (?,?)")) {
            consulta.setBytes(1, identificadorClaveAes);
            consulta.setBytes(2, huellaClaveAes);
            if (consulta.executeUpdate() != 1) {
                throw new SQLNonTransientException("Registro de clave AES no actualizo exactamente una fila");
            }
            insertada = true;
        }
        return insertada;
    }
}
