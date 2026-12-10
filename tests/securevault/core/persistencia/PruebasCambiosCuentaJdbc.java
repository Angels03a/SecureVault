package securevault.core.persistencia;

import java.io.Console;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.Properties;
import java.util.UUID;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.core.seguridad.ServicioTokenSesion;

/** Pruebas administrativas opcionales: todas las mutaciones se revierten, incluso ante fallo de una asercion. */
public final class PruebasCambiosCuentaJdbc {
    private static Connection conexion;
    private final byte[] clave = new byte[32];
    private ServicioTokenSesion tokens;
    private ServicioAutorizacion servicio;
    private UUID usuario;

    @BeforeClass
    public static void abrir() throws SQLException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        Console consola = System.console();
        assertNotNull("Ejecutar en consola interactiva", consola);
        char[] contrasena = consola.readPassword("Clave administrativa MySQL SOLO para pruebas (no se muestra): ");
        assertNotNull(contrasena);
        Properties propiedades = ConexionesMysql.propiedades("root");
        try {
            propiedades.setProperty("password", new String(contrasena));
            int puerto = ConfiguracionEntorno.obtenerPuertoObligatorio("SV_DB_PORT");
            conexion = DriverManager.getConnection("jdbc:mysql://127.0.0.1:" + puerto + "/securevault_pruebas",
                    propiedades);
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
        } finally {
            Arrays.fill(contrasena, '\0');
            propiedades.clear();
        }
    }

    @AfterClass
    public static void cerrar() throws SQLException {
        if (conexion != null) {
            try {
                conexion.rollback();
            } finally {
                conexion.close();
            }
        }
    }

    @Before
    public void preparar() throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT u.id,u.activo,r.nombre FROM usuarios u JOIN roles r ON u.rol_id=r.id "
                        + "WHERE u.nombre_usuario=? FOR UPDATE")) {
            consulta.setString(1, "operador_prueba");
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                assertTrue(filas.getBoolean("activo"));
                assertEquals("OPERADOR", filas.getString("nombre"));
                usuario = UUID.fromString(filas.getString("id"));
            }
        }
        Clock reloj = Clock.systemUTC();
        new SecureRandom().nextBytes(clave);
        tokens = new ServicioTokenSesion(clave, reloj);
        servicio = new ServicioAutorizacion(ConexionesMysql.cargar(), tokens,
                UUID.fromString(System.getenv("SV_INSTALLATION_ID")), reloj);
    }

    @After
    public void revertir() throws SQLException {
        try {
            if (conexion != null) {
                conexion.rollback();
            }
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
    }

    @Test
    public void procesarEnTransaccion_cambioRol_reconsultaSinReemitirJwt()
            throws SQLException, GeneralSecurityException {
        String token = tokens.emitir(usuario);
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(AccionProtocolo.AUDIT, token));
        cambiarRol("AUDITOR");
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(AccionProtocolo.CREATE_ORDER, token));
        assertEquals(CodigoRespuesta.UNAVAILABLE, procesar(AccionProtocolo.AUDIT, token));
        cambiarRol("SUPERVISOR");
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(AccionProtocolo.AUDIT, token));
        assertEquals(CodigoRespuesta.UNAVAILABLE, procesar(AccionProtocolo.LIST_PENDING, token));
        cambiarRol("OPERADOR");
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(AccionProtocolo.LIST_PENDING, token));
    }

    @Test
    public void procesarEnTransaccion_cuentaInactiva_rechazaJwtValido()
            throws SQLException, GeneralSecurityException {
        String token = tokens.emitir(usuario);
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(AccionProtocolo.AUDIT, token));
        try (PreparedStatement cambio = conexion.prepareStatement("UPDATE usuarios SET activo=FALSE WHERE id=?")) {
            cambio.setString(1, usuario.toString());
            assertEquals(1, cambio.executeUpdate());
        }
        assertTrue(tokens.validar(token).esAceptado());
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(AccionProtocolo.LOGOUT, token));
    }

    private void cambiarRol(String rol) throws SQLException {
        try (PreparedStatement cambio = conexion.prepareStatement(
                "UPDATE usuarios SET rol_id=(SELECT id FROM roles WHERE nombre=?) WHERE id=?")) {
            cambio.setString(1, rol);
            cambio.setString(2, usuario.toString());
            assertEquals(1, cambio.executeUpdate());
        }
    }

    private CodigoRespuesta procesar(AccionProtocolo accion, String token)
            throws SQLException, GeneralSecurityException {
        CodigoRespuesta codigo;
        try (SolicitudSesion solicitud = crearSolicitud(accion, token)) {
            codigo = servicio.procesarEnTransaccion(conexion, solicitud.obtenerTransporte(), tokens.validar(token));
        }
        return codigo;
    }

    private SolicitudSesion crearSolicitud(AccionProtocolo accion, String token) {
        SolicitudSesion solicitud;
        if (accion == AccionProtocolo.LIST_PENDING) {
            ResultadoOperacion<ConsultaOrden> consulta = ConsultaOrden.crearListado("");
            assertTrue(consulta.esAceptado());
            ResultadoOperacion<byte[]> trama = SolicitudSesion.crearConsulta(UUID.randomUUID(),
                    consulta.obtenerValor(), new CredencialLecturaUnica(token.toCharArray()));
            assertTrue(trama.esAceptado());
            byte[] cuerpo = trama.obtenerValor();
            try {
                ResultadoOperacion<SolicitudSesion> lectura = SolicitudSesion.interpretar(cuerpo);
                assertTrue(lectura.esAceptado());
                solicitud = lectura.obtenerValor();
            } finally {
                Arrays.fill(cuerpo, (byte) 0);
            }
        } else {
            solicitud = PruebasAutorizacionJdbc.crearSolicitud(UUID.randomUUID(), accion, token);
        }
        return solicitud;
    }
}
