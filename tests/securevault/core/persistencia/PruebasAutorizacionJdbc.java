package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.ServicioTokenSesion;

/** Usa tokens sinteticos y conserva los eventos confirmados; nunca requiere secretos del usuario de aplicacion. */
public final class PruebasAutorizacionJdbc {
    private final byte[] clave = new byte[32];
    private ConexionesMysql conexiones;
    private ServicioTokenSesion tokens;
    private ServicioAutorizacion servicio;
    private UUID instalacion;
    private UUID usuario;
    private Clock reloj;

    @Before
    public void preparar() throws SQLException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        assertNotNull("Conservar SV_INSTALLATION_ID de la cadena de pruebas", System.getenv("SV_INSTALLATION_ID"));
        instalacion = UUID.fromString(System.getenv("SV_INSTALLATION_ID"));
        conexiones = ConexionesMysql.cargar();
        reloj = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        new SecureRandom().nextBytes(clave);
        tokens = new ServicioTokenSesion(clave, reloj);
        servicio = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj);
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT u.id,u.activo,r.nombre FROM usuarios u JOIN roles r ON u.rol_id=r.id "
                        + "WHERE u.nombre_usuario=?")) {
            consulta.setString(1, "operador_prueba");
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Se requiere operador_prueba existente", filas.next());
                assertTrue(filas.getBoolean("activo"));
                assertEquals("OPERADOR", filas.getString("nombre"));
                usuario = UUID.fromString(filas.getString("id"));
            }
        }
    }

    @After
    public void limpiar() {
        Arrays.fill(clave, (byte) 0);
    }

    @Test
    public void procesar_permisoDeOperador_negocioCerradoYAuditado() throws SQLException {
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAVAILABLE, procesar(solicitud, AccionProtocolo.CREATE_ORDER,
                tokens.emitir(usuario)));
        comprobarEvento(solicitud, CodigoRespuesta.UNAVAILABLE, "OPERACION_NO_HABILITADA");
    }

    @Test
    public void procesar_rolCruzado_deniegaYAudita() throws SQLException {
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(solicitud, AccionProtocolo.AUDIT, tokens.emitir(usuario)));
        comprobarEvento(solicitud, CodigoRespuesta.FORBIDDEN, "ROL_NO_PERMITIDO");
    }

    @Test
    public void procesar_tokenMalFormado_rechazaYAudita() throws SQLException {
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(solicitud, AccionProtocolo.LOGOUT, "invalido"));
        comprobarEvento(solicitud, CodigoRespuesta.UNAUTHENTICATED, "TOKEN_INVALIDO");
    }

    @Test
    public void procesar_tokenManipulado_rechaza() throws SQLException {
        String token = tokens.emitir(usuario);
        int posicion = token.lastIndexOf('.') + 1;
        char reemplazo = 'A';
        if (token.charAt(posicion) == reemplazo) {
            reemplazo = 'B';
        }
        String manipulado = token.substring(0, posicion) + reemplazo + token.substring(posicion + 1);
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(solicitud, AccionProtocolo.LOGOUT, manipulado));
        comprobarEvento(solicitud, CodigoRespuesta.UNAUTHENTICATED, "TOKEN_INVALIDO");
        assertFalse(estaRevocada(tokens.validar(token).obtenerValor().obtenerIdentificadorSesion()));
    }

    @Test
    public void procesar_tokenExpiradoFueraDeTolerancia_rechaza() throws SQLException {
        ServicioTokenSesion emisor = new ServicioTokenSesion(clave, Clock.offset(reloj, Duration.ofSeconds(-631)));
        String token = emisor.emitir(usuario);
        assertTrue(emisor.validar(token).esAceptado());
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(solicitud, AccionProtocolo.LOGOUT, token));
        comprobarEvento(solicitud, CodigoRespuesta.UNAUTHENTICATED, "TOKEN_INVALIDO");
    }

    @Test
    public void procesar_usuarioInexistente_rechazaAunqueJwtSeaValido() throws SQLException {
        String token = tokens.emitir(UUID.randomUUID());
        assertTrue(tokens.validar(token).esAceptado());
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(solicitud, AccionProtocolo.LOGOUT, token));
        comprobarEvento(solicitud, CodigoRespuesta.UNAUTHENTICATED, "CUENTA_NO_DISPONIBLE");
    }

    @Test
    public void procesar_logout_revocaSoloSesionActualYRechazaReutilizacion() throws SQLException {
        String token = tokens.emitir(usuario);
        String otraSesion = tokens.emitir(usuario);
        IdentidadSesion identidad = tokens.validar(token).obtenerValor();
        UUID solicitud = UUID.randomUUID();
        assertEquals(CodigoRespuesta.OK, procesar(solicitud, AccionProtocolo.LOGOUT, token));
        assertTrue(estaRevocada(identidad.obtenerIdentificadorSesion()));
        comprobarVencimiento(identidad);
        comprobarEvento(solicitud, CodigoRespuesta.OK, "SESION_REVOCADA");
        comprobarReutilizacion(token, otraSesion);
    }

    private void comprobarReutilizacion(String token, String otraSesion) throws SQLException {
        UUID repeticion = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(repeticion, AccionProtocolo.CREATE_ORDER, token));
        comprobarEvento(repeticion, CodigoRespuesta.UNAUTHENTICATED, "SESION_REVOCADA");
        assertEquals(CodigoRespuesta.UNAUTHENTICATED, procesar(UUID.randomUUID(), AccionProtocolo.LOGOUT, token));
        assertEquals(CodigoRespuesta.UNAVAILABLE,
                procesar(UUID.randomUUID(), AccionProtocolo.CREATE_ORDER, otraSesion));
        assertFalse(estaRevocada(tokens.validar(otraSesion).obtenerValor().obtenerIdentificadorSesion()));
    }

    @Test
    public void procesar_logoutConcurrente_confirmaExactamenteUnaRevocacion()
            throws SQLException, InterruptedException, ExecutionException, TimeoutException {
        String token = tokens.emitir(usuario);
        UUID primeraSolicitud = UUID.randomUUID();
        UUID segundaSolicitud = UUID.randomUUID();
        comprobarConcurrencia(token, primeraSolicitud, segundaSolicitud);
        comprobarVencimiento(tokens.validar(token).obtenerValor());
    }

    private void comprobarConcurrencia(String token, UUID primeraSolicitud, UUID segundaSolicitud)
            throws SQLException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        CountDownLatch salida = new CountDownLatch(1);
        try {
            Future<CodigoRespuesta> primera = ejecutor.submit(crearTarea(token, primeraSolicitud, salida));
            Future<CodigoRespuesta> segunda = ejecutor.submit(crearTarea(token, segundaSolicitud, salida));
            salida.countDown();
            CodigoRespuesta primerCodigo = primera.get(30, TimeUnit.SECONDS);
            CodigoRespuesta segundoCodigo = segunda.get(30, TimeUnit.SECONDS);
            if (primerCodigo == CodigoRespuesta.OK) {
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, segundoCodigo);
            } else {
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, primerCodigo);
                assertEquals(CodigoRespuesta.OK, segundoCodigo);
            }
            comprobarEvento(primeraSolicitud, primerCodigo, "SESION_REVOCADA");
            comprobarEvento(segundaSolicitud, segundoCodigo, "SESION_REVOCADA");
        } finally {
            salida.countDown();
            ejecutor.shutdownNow();
            assertTrue(ejecutor.awaitTermination(30, TimeUnit.SECONDS));
        }
    }

    private Callable<CodigoRespuesta> crearTarea(String token, UUID solicitud, CountDownLatch salida) {
        return new Callable<CodigoRespuesta>() {
            @Override
            public CodigoRespuesta call() throws InterruptedException {
                salida.await();
                return procesar(solicitud, AccionProtocolo.LOGOUT, token);
            }
        };
    }

    @Test
    public void procesarEnTransaccion_rollback_noConservaRevocacion() throws SQLException, GeneralSecurityException {
        String token = tokens.emitir(usuario);
        ResultadoOperacion<IdentidadSesion> identidad = tokens.validar(token);
        UUID solicitud = UUID.randomUUID();
        try (Connection conexion = conexiones.abrir();
                SolicitudSesion acceso = crearSolicitud(solicitud, AccionProtocolo.LOGOUT, token)) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            try {
                assertEquals(CodigoRespuesta.OK, servicio.procesarEnTransaccion(conexion,
                        acceso.obtenerTransporte(), identidad));
            } finally {
                conexion.rollback();
            }
        }
        assertFalse(estaRevocada(identidad.obtenerValor().obtenerIdentificadorSesion()));
        comprobarSinEvento(solicitud);
    }

    @Test
    public void procesar_bitacoraNoVerificable_noConfirmaRevocacion() throws SQLException {
        // Un evento legitimo garantiza que la cadena no sea vacia sin modificar registros anteriores.
        UUID control = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAVAILABLE,
                procesar(control, AccionProtocolo.CREATE_ORDER, tokens.emitir(usuario)));
        comprobarEvento(control, CodigoRespuesta.UNAVAILABLE, "OPERACION_NO_HABILITADA");
        ServicioAutorizacion servicioIncorrecto = new ServicioAutorizacion(
                conexiones, tokens, UUID.randomUUID(), reloj);
        String token = tokens.emitir(usuario);
        UUID solicitud = UUID.randomUUID();
        try (SolicitudSesion acceso = crearSolicitud(solicitud, AccionProtocolo.LOGOUT, token)) {
            assertEquals(CodigoRespuesta.UNAVAILABLE, servicioIncorrecto.procesar(acceso));
        }
        assertFalse(estaRevocada(tokens.validar(token).obtenerValor().obtenerIdentificadorSesion()));
        comprobarSinEvento(solicitud);
    }

    private CodigoRespuesta procesar(UUID solicitud, AccionProtocolo accion, String token) {
        CodigoRespuesta codigo;
        try (SolicitudSesion acceso = crearSolicitud(solicitud, accion, token)) {
            codigo = servicio.procesar(acceso);
        }
        return codigo;
    }

    static SolicitudSesion crearSolicitud(UUID solicitud, AccionProtocolo accion, String token) {
        byte[] cuerpo = ("{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"" + accion.name()
                + "\",\"token\":\"" + token + "\",\"payload\":{}}").getBytes(StandardCharsets.US_ASCII);
        SolicitudSesion acceso;
        try {
            ResultadoOperacion<SolicitudSesion> interpretada = SolicitudSesion.interpretar(cuerpo);
            assertTrue(interpretada.esAceptado());
            acceso = interpretada.obtenerValor();
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
        return acceso;
    }

    private boolean estaRevocada(UUID identificadorSesion) throws SQLException {
        boolean revocada;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT identificador_token FROM tokens_revocados WHERE identificador_token=?")) {
            consulta.setString(1, identificadorSesion.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                revocada = filas.next();
            }
        }
        return revocada;
    }

    private void comprobarVencimiento(IdentidadSesion identidad) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT vence_utc FROM tokens_revocados WHERE identificador_token=?")) {
            consulta.setString(1, identidad.obtenerIdentificadorSesion().toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                assertEquals(identidad.obtenerVenceUtc(), filas.getLong(1));
                assertFalse(filas.next());
            }
        }
    }

    private void comprobarEvento(UUID solicitud, CodigoRespuesta codigo, String motivo) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT resultado,motivo FROM bitacora_seguridad WHERE request_id=?")) {
            consulta.setString(1, solicitud.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Evento debe estar confirmado", filas.next());
                assertEquals(codigo.name(), filas.getString("resultado"));
                assertEquals(motivo, filas.getString("motivo"));
                assertFalse(filas.next());
            }
        }
    }

    private void comprobarSinEvento(UUID solicitud) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT request_id FROM bitacora_seguridad WHERE request_id=?")) {
            consulta.setString(1, solicitud.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertFalse(filas.next());
            }
        }
    }
}
