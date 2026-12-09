package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLNonTransientException;
import securevault.core.seguridad.RegistroIv;

public final class RegistroIvJdbc implements RegistroIv {
    private static final int MAX_USOS_CLAVE = 1000000;
    private final ConexionesMysql conexiones;

    public RegistroIvJdbc(ConexionesMysql conexiones) {
        this.conexiones = conexiones;
    }

    @Override
    public boolean reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
        boolean reservado = false;
        if (identificadorClaveAes != null && identificadorClaveAes.matches("[!-~]{1,64}") && huellaClaveAes != null
                && huellaClaveAes.length == 32
                && iv != null && iv.length == 12) {
            try (Connection conexion = conexiones.abrir()) {
                conexion.setAutoCommit(false);
                try {
                    reservado = reservarEnTransaccion(conexion,
                            identificadorClaveAes.getBytes(StandardCharsets.US_ASCII), huellaClaveAes, iv);
                    if (reservado) {
                        conexion.commit();
                    } else {
                        conexion.rollback();
                    }
                } catch (SQLException excepcion) {
                    conexiones.revertir(conexion, excepcion);
                    if (!(excepcion instanceof SQLIntegrityConstraintViolationException)
                            || excepcion.getErrorCode() != 1062 || excepcion.getSuppressed().length > 0) {
                        conexiones.notificarFallo(excepcion);
                    }
                    reservado = false;
                }
            } catch (SQLException excepcion) {
                conexiones.notificarFallo(excepcion);
                reservado = false;
            }
        }
        return reservado;
    }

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
                reservado = insercionIv.executeUpdate() == 1 && actualizacionUsos.executeUpdate() == 1;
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
            insertada = consulta.executeUpdate() == 1;
        }
        return insertada;
    }
}
