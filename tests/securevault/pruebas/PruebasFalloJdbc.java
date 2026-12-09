package securevault.pruebas;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.core.persistencia.ConexionesMysql;
import securevault.core.persistencia.RegistroIvJdbc;
import securevault.core.persistencia.RegistroNoncesJdbc;

public final class PruebasFalloJdbc {
    private final SecureRandom aleatorio = new SecureRandom();
    private ConexionesMysql conexiones;

    @Before
    public void preparar() throws SQLException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        conexiones = ConexionesMysql.cargar();
        try (Connection conexion = conexiones.abrir()) {
            fail("La credencial incorrecta obtuvo una conexion JDBC");
        } catch (SQLException excepcion) {
            assertEquals("Debe ser rechazo de autenticacion, no un fallo de infraestructura", 1045,
                    excepcion.getErrorCode());
            assertEquals("28000", excepcion.getSQLState());
        }
    }

    @Test
    public void registrar_credencialIncorrecta_rechazaNonce() {
        RegistroNoncesJdbc nonces = new RegistroNoncesJdbc(conexiones, Clock.systemUTC());
        assertFalse("sin acceso JDBC no se acepta nonce",
                nonces.registrar(UUID.randomUUID().toString(), aleatorio(16), Instant.now().getEpochSecond()));
    }

    @Test
    public void reservar_credencialIncorrecta_informaFalloTecnico() {
        RegistroIvJdbc iv = new RegistroIvJdbc(conexiones);
        assertEquals("sin acceso JDBC no se reserva IV", Estado.FALLO_TECNICO,
                iv.reservar(UUID.randomUUID().toString(), aleatorio(32), aleatorio(12)));
    }

    private byte[] aleatorio(int longitud) {
        byte[] bytes = new byte[longitud];
        aleatorio.nextBytes(bytes);
        return bytes;
    }
}
