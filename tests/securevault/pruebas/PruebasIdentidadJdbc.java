package securevault.pruebas;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import securevault.core.persistencia.ConexionesMysql;

/** Solo contra el esquema aislado de pruebas. Las consultas no alteran filas. */
public final class PruebasIdentidadJdbc {
    private ConexionesMysql conexiones;

    @Before
    public void preparar() {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        conexiones = ConexionesMysql.cargar();
    }

    @Test
    public void consultarIdentidad_nombresNuevos_disponibles() throws SQLException {
        ejecutar("SELECT sal_contrasena, iteraciones_pbkdf2, version_derivacion_contrasena, "
                + "ultimo_intervalo_totp_aceptado FROM usuarios WHERE 1=0");
        ejecutar("SELECT identificador_token FROM tokens_revocados WHERE 1=0");
        ejecutar("SELECT id, usuario_id, completada_utc FROM verificaciones_mfa_acceso WHERE 1=0");
        ejecutar("SELECT intentos_contrasena_fallidos, intentos_mfa_fallidos FROM control_intentos_acceso WHERE 1=0");
    }

    @Test
    public void actualizarIntervalo_cuentaRuntime_permiteColumna() throws SQLException {
        ejecutar("UPDATE usuarios SET ultimo_intervalo_totp_aceptado=0 WHERE 1=0");
    }

    @Test
    public void actualizarCredenciales_cuentaRuntime_rechaza() throws SQLException {
        comprobarDenegacion("UPDATE usuarios SET iteraciones_pbkdf2=1 WHERE 1=0");
        comprobarDenegacion("UPDATE usuarios SET semilla_totp_cifrada='x' WHERE 1=0");
    }

    @Test
    public void actualizarVerificacion_cuentaRuntime_noCambiaIdentidad() throws SQLException {
        ejecutar("UPDATE verificaciones_mfa_acceso SET intentos_fallidos=1 WHERE 1=0");
        comprobarDenegacion("UPDATE verificaciones_mfa_acceso SET vence_utc=1 WHERE 1=0");
    }

    @Test
    public void eliminarIdentidad_cuentaRuntime_rechaza() throws SQLException {
        comprobarDenegacion("DELETE FROM verificaciones_mfa_acceso WHERE 1=0");
        comprobarDenegacion("DELETE FROM control_intentos_acceso WHERE 1=0");
        comprobarDenegacion("DELETE FROM tokens_revocados WHERE 1=0");
    }

    private void ejecutar(String sql) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.execute();
        }
    }

    private void comprobarDenegacion(String sql) throws SQLException {
        boolean denegado = false;
        try {
            ejecutar(sql);
        } catch (SQLException excepcion) {
            int codigo = excepcion.getErrorCode();
            if (codigo == 1044 || codigo == 1142 || codigo == 1143) {
                denegado = true;
            } else {
                throw excepcion;
            }
        }
        assertTrue("La cuenta runtime no debe tener ese permiso", denegado);
    }
}
