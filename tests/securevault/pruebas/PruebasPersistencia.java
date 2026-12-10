package securevault.pruebas;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertEquals;
import org.junit.Before;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.core.persistencia.ConexionesMysql;
import securevault.core.persistencia.RegistroIvJdbc;
import securevault.core.persistencia.RegistroNoncesJdbc;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Solo ejecutar contra un esquema desechable, con la cuenta runtime de pruebas. */
public final class PruebasPersistencia {
    private final SecureRandom aleatorio = new SecureRandom();
    private ConexionesMysql conexiones;

    @Before
    public void preparar() {
        assertTrue("Se requiere esquema JDBC aislado", "securevault_pruebas".equals(System.getenv("SV_DB_SCHEMA")));
        assertTrue("Se requiere cuenta JDBC de pruebas", "sv_core_prueba".equals(System.getenv("SV_DB_USER")));
        conexiones = ConexionesMysql.cargar();
    }

    @Test
    public void verificar_cuentaRuntime_acepta() throws SQLException {
        conexiones.verificar();
    }

    @Test
    public void consultarRoles_instalacion_contieneTresRoles() throws SQLException {
        assertTrue("roles de instalacion", consultarRoles() == 3);
    }

    private int consultarRoles() throws SQLException {
        int total = 0;
        try (Connection conexion = conexiones.abrir();
                PreparedStatement consulta = conexion.prepareStatement("SELECT COUNT(*) FROM roles");
                ResultSet filas = consulta.executeQuery()) {
            if (filas.next()) {
                total = filas.getInt(1);
            }
        }
        return total;
    }

    @Test
    public void registrar_reinicioYVentana_rechazaReplay() {
        long ahora = Instant.now().getEpochSecond();
        Clock reloj = Clock.fixed(Instant.ofEpochSecond(ahora), ZoneOffset.UTC);
        RegistroNoncesJdbc registro = new RegistroNoncesJdbc(conexiones, reloj);
        byte[] nonce = aleatorio(16);
        String identificadorClaveM2m = UUID.randomUUID().toString();
        assertTrue("frontera futura valida", registro.registrar(identificadorClaveM2m, nonce, ahora + 60));
        assertTrue("replay con nuevo repositorio y nueva conexion",
                !new RegistroNoncesJdbc(conexiones, reloj).registrar(identificadorClaveM2m, nonce, ahora + 60));
        assertTrue("futuro fuera de ventana", !registro.registrar(identificadorClaveM2m, aleatorio(16), ahora + 61));
        assertTrue("pasado fuera de ventana", !registro.registrar(identificadorClaveM2m, aleatorio(16), ahora - 61));
        Clock anterior = Clock.fixed(Instant.ofEpochSecond(ahora - 1), ZoneOffset.UTC);
        assertTrue("retroceso de reloj durable",
                !new RegistroNoncesJdbc(conexiones, anterior).registrar(identificadorClaveM2m, aleatorio(16), ahora));
    }

    @Test
    public void registrar_concurrencia_admiteUno() throws InterruptedException, ExecutionException, TimeoutException {
        RegistroNoncesJdbc registro = new RegistroNoncesJdbc(conexiones, Clock.systemUTC());
        String identificadorClaveM2m = UUID.randomUUID().toString();
        byte[] nonce = aleatorio(16);
        long ahora = Instant.now().getEpochSecond();
        ExecutorService trabajadores = Executors.newFixedThreadPool(4);
        try {
            Callable<Boolean> tarea = new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return registro.registrar(identificadorClaveM2m, nonce, ahora);
                }
            };
            Future<Boolean> primero = trabajadores.submit(tarea);
            Future<Boolean> segundo = trabajadores.submit(tarea);
            assertTrue("exactamente un registro concurrente",
                    primero.get(20, TimeUnit.SECONDS) ^ segundo.get(20, TimeUnit.SECONDS));
        } finally {
            trabajadores.shutdownNow();
        }
    }

    @Test
    public void reservar_ivYClave_rechazaReutilizacion() throws GeneralSecurityException {
        RegistroIvJdbc registro = new RegistroIvJdbc(conexiones);
        String identificadorClaveAes = UUID.randomUUID().toString();
        byte[] huella = MessageDigest.getInstance("SHA-256").digest(aleatorio(32));
        byte[] iv = aleatorio(12);
        assertEquals("reserva IV persistente", Estado.ACEPTADO, registro.reservar(identificadorClaveAes, huella, iv));
        assertEquals("IV repetido", Estado.RECHAZADO,
                new RegistroIvJdbc(conexiones).reservar(identificadorClaveAes, huella, iv));
        assertEquals("KID con otra clave", Estado.RECHAZADO,
                registro.reservar(identificadorClaveAes, aleatorio(32), aleatorio(12)));
        assertEquals("misma clave con otro KID", Estado.RECHAZADO,
                registro.reservar(UUID.randomUUID().toString(), huella, aleatorio(12)));
        assertEquals("IV distinto", Estado.ACEPTADO, registro.reservar(identificadorClaveAes, huella, aleatorio(12)));
    }

    @Test
    public void cifrar_reservaReal_recuperaContenido() throws GeneralSecurityException, SQLException {
        byte[] clave = aleatorio(32);
        String identificadorClaveAes = UUID.randomUUID().toString();
        UUID fila = UUID.randomUUID();
        byte[] claro = "dato ficticio".getBytes(StandardCharsets.UTF_8);
        try {
            CifradoReposo cifrado = new CifradoReposo(identificadorClaveAes, clave, new RegistroIvJdbc(conexiones));
            byte[] sobre = cifrado.cifrar(CampoCifrado.BENEFICIARIO, fila, claro).obtenerValor();
            byte[] almacenado = persistirYLeer(fila, sobre);
            assertTrue("MySQL conserva sobre cifrado exacto", Arrays.equals(sobre, almacenado));
            assertTrue("MySQL no almacena texto claro de prueba", !Arrays.equals(claro, almacenado));
            CifradoReposo nuevo = new CifradoReposo(identificadorClaveAes, clave, new RegistroIvJdbc(conexiones));
            assertTrue("cifrado con reserva real y reconstruccion del servicio",
                    Arrays.equals(claro, nuevo.descifrar(CampoCifrado.BENEFICIARIO, fila, almacenado).obtenerValor()));
            assertTrue("AAD con campo cambiado", !nuevo.descifrar(CampoCifrado.MONTO, fila, almacenado).esAceptado());
        } finally {
            Arrays.fill(clave, (byte) 0);
            Arrays.fill(claro, (byte) 0);
        }
    }

    private byte[] persistirYLeer(UUID fila, byte[] sobre) throws SQLException {
        byte[] contenido = null;
        try (Connection conexion = conexiones.abrir(); PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO pruebas_cifrado(id,contenido) VALUES (?,?)");
                PreparedStatement consulta = conexion.prepareStatement(
                        "SELECT contenido FROM pruebas_cifrado WHERE id=?")) {
            insercion.setString(1, fila.toString());
            insercion.setBytes(2, sobre);
            if (insercion.executeUpdate() == 1) {
                consulta.setString(1, fila.toString());
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next()) {
                        contenido = filas.getBytes(1);
                    }
                }
            }
        }
        return contenido;
    }

    @Test
    public void actualizarBitacora_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin UPDATE bitacora", esDenegada("UPDATE bitacora_seguridad SET motivo='prueba' WHERE 1=0"));
    }

    @Test
    public void eliminarBitacora_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin DELETE bitacora", esDenegada("DELETE FROM bitacora_seguridad WHERE 1=0"));
    }

    @Test
    public void eliminarNonce_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin DELETE nonces", esDenegada("DELETE FROM nonce_m2m WHERE 1=0"));
    }

    @Test
    public void eliminarIv_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin DELETE IV", esDenegada("DELETE FROM iv_reposo WHERE 1=0"));
    }

    @Test
    public void cambiarEstadoUsuario_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin cambiar estado de usuario", esDenegada("UPDATE usuarios SET activo=1 WHERE 1=0"));
    }

    @Test
    public void cambiarMontoOrden_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("orden original inmutable", esDenegada("UPDATE ordenes SET monto_cifrado='x' WHERE 1=0"));
    }

    @Test
    public void actualizarRoles_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("roles solo lectura", esDenegada("UPDATE roles SET nombre='prueba' WHERE 1=0"));
    }

    @Test
    public void crearTabla_cuentaRuntime_rechaza() throws SQLException {
        assertTrue("sin DDL", esDenegada("CREATE TABLE prueba_ddl (id INT)"));
    }

    @Test
    public void consultarRoles_entradaManipulada_noCambiaSql() throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT COUNT(*) FROM roles WHERE nombre=?")) {
            consulta.setString(1, "' OR 1=1 -- ");
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("entrada parametrizada no cambia SQL", filas.next() && filas.getInt(1) == 0);
            }
        }
    }

    private boolean esDenegada(String sql) throws SQLException {
        final int ACCESO_ESQUEMA_DENEGADO = 1044;
        final int ACCESO_TABLA_DENEGADO = 1142;
        final int ACCESO_COLUMNA_DENEGADO = 1143;

        boolean denegada = false;

        try (Connection conexion = conexiones.abrir()) {
            try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
                consulta.execute();
            } catch (SQLException excepcion) {
                int codigoError = excepcion.getErrorCode();
                if (codigoError == ACCESO_ESQUEMA_DENEGADO || codigoError == ACCESO_TABLA_DENEGADO
                        || codigoError == ACCESO_COLUMNA_DENEGADO) {
                    denegada = true;
                } else {
                    throw excepcion;
                }
            }
        }

        return denegada;
    }

    private byte[] aleatorio(int longitud) {
        byte[] bytes = new byte[longitud];
        aleatorio.nextBytes(bytes);
        return bytes;
    }

}
