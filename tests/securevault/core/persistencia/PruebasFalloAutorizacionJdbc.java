package securevault.core.persistencia;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.SolicitudSesion;
import securevault.core.seguridad.ServicioTokenSesion;

public final class PruebasFalloAutorizacionJdbc {
    @Test
    public void procesar_credencialJdbcIncorrecta_deniegaLogout() throws SQLException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        ConexionesMysql conexiones = ConexionesMysql.cargar();
        try (Connection conexion = conexiones.abrir()) {
            fail("La credencial incorrecta obtuvo una conexion JDBC");
        } catch (SQLException excepcion) {
            assertEquals(1045, excepcion.getErrorCode());
            assertEquals("28000", excepcion.getSQLState());
        }
        byte[] clave = new byte[32];
        try {
            Clock reloj = Clock.systemUTC();
            ServicioTokenSesion tokens = new ServicioTokenSesion(clave, reloj);
            ServicioAutorizacion servicio = new ServicioAutorizacion(conexiones, tokens,
                    UUID.fromString(System.getenv("SV_INSTALLATION_ID")), reloj);
            String token = tokens.emitir(UUID.randomUUID());
            try (SolicitudSesion acceso = PruebasAutorizacionJdbc.crearSolicitud(UUID.randomUUID(),
                    AccionProtocolo.LOGOUT, token)) {
                assertEquals(CodigoRespuesta.UNAVAILABLE, servicio.procesar(acceso));
            }
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
    }
}
