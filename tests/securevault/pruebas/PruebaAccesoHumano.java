package securevault.pruebas;

import java.io.Console;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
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
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.client.comunicacion.ConexionProxy;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.core.persistencia.ConexionesMysql;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.ServicioTokenSesion;

/** Orquestador de pruebas, no cliente operativo: verifica el JWT con la clave efimera del laboratorio. */
final class PruebaAccesoHumano {
    private final ConexionProxy cliente;
    private final ServicioTokenSesion tokensPrueba;

    PruebaAccesoHumano(ConexionProxy cliente, byte[] claveJwtPrueba) {
        this.cliente = cliente;
        tokensPrueba = new ServicioTokenSesion(claveJwtPrueba, Clock.systemUTC());
    }

    void comprobar(Console consola) throws InterruptedException, ExecutionException, TimeoutException, SQLException {
        UUID solicitudLogin = UUID.randomUUID();
        String verificacion = iniciarAcceso(consola, solicitudLogin);
        comprobarEvento(solicitudLogin, "MFA_PENDIENTE");
        System.out.println("OK LOGIN: verificacion pendiente confirmada en bitacora, sin JWT");
        UUID primeraSolicitud = UUID.randomUUID();
        UUID segundaSolicitud = UUID.randomUUID();
        comprobarMfaConcurrente(consola, verificacion, primeraSolicitud, segundaSolicitud);
        System.out.println("OK MFA concurrente: un JWT valido y un rechazo; eventos confirmados");
        System.out.println("OK RBAC: AUDIT denegado y CREATE_ORDER cerrado");
        System.out.println("OK LOGOUT persistido y JWT revocado rechazado");
        System.out.println("OK (6 comprobaciones de integracion interactiva)");
    }

    private String iniciarAcceso(Console consola, UUID solicitud) {
        char[] contrasena = consola.readPassword("Contrasena de operador_prueba (no visible): ");
        if (contrasena == null) {
            throw new IllegalStateException("Entrada de contrasena cancelada");
        }
        String verificacion;
        try (CredencialLecturaUnica credencial = new CredencialLecturaUnica(contrasena)) {
            byte[] cuerpo = SolicitudAutenticacion.crearLogin(solicitud, "operador_prueba", credencial).obtenerValor();
            try (RespuestaTransporte respuesta = enviar(cuerpo)) {
                assertEquals("LOGIN debe confirmar primer factor", CodigoRespuesta.OK, respuesta.obtenerCodigo());
                assertFalse(respuesta.consumirTokenSesion().esAceptado());
                verificacion = respuesta.obtenerIdentificadorVerificacion().obtenerValor();
            }
        } finally {
            Arrays.fill(contrasena, '\0');
        }
        return verificacion;
    }

    // Cuatro parametros de la prueba: consola, reto y dos identificadores independientes para auditar la concurrencia.
    private void comprobarMfaConcurrente(Console consola, String verificacion, UUID primeraSolicitud,
            UUID segundaSolicitud) throws InterruptedException, ExecutionException, TimeoutException, SQLException {
        char[] codigo = consola.readPassword("TOTP NUEVO de operador_prueba (6 digitos, no visible): ");
        if (codigo == null) {
            throw new IllegalStateException("Entrada de TOTP cancelada");
        }
        byte[] primeraTrama = new byte[0];
        byte[] segundaTrama = new byte[0];
        try (CredencialLecturaUnica primera = new CredencialLecturaUnica(codigo.clone());
                CredencialLecturaUnica segunda = new CredencialLecturaUnica(codigo)) {
            primeraTrama = SolicitudAutenticacion.crearMfa(primeraSolicitud, verificacion, primera).obtenerValor();
            segundaTrama = SolicitudAutenticacion.crearMfa(segundaSolicitud, verificacion, segunda).obtenerValor();
            boolean ganoPrimera = ejecutarConcurrentes(primeraTrama, segundaTrama);
            comprobarEventosMfa(primeraSolicitud, segundaSolicitud, ganoPrimera);
        } finally {
            Arrays.fill(codigo, '\0');
            Arrays.fill(primeraTrama, (byte) 0);
            Arrays.fill(segundaTrama, (byte) 0);
        }
    }

    private boolean ejecutarConcurrentes(byte[] primeraTrama, byte[] segundaTrama)
            throws InterruptedException, ExecutionException, TimeoutException {
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        CountDownLatch salida = new CountDownLatch(1);
        boolean ganoPrimera;
        try {
            Future<CodigoRespuesta> primera = ejecutor.submit(crearSolicitudMfa(primeraTrama, salida));
            Future<CodigoRespuesta> segunda = ejecutor.submit(crearSolicitudMfa(segundaTrama, salida));
            salida.countDown();
            CodigoRespuesta primerCodigo = primera.get(110, TimeUnit.SECONDS);
            CodigoRespuesta segundoCodigo = segunda.get(110, TimeUnit.SECONDS);
            ganoPrimera = primerCodigo == CodigoRespuesta.OK;
            if (ganoPrimera) {
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, segundoCodigo);
            } else {
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, primerCodigo);
                assertEquals(CodigoRespuesta.OK, segundoCodigo);
            }
        } finally {
            salida.countDown();
            ejecutor.shutdownNow();
            assertTrue("Hilos de prueba deben terminar", ejecutor.awaitTermination(25, TimeUnit.SECONDS));
        }
        return ganoPrimera;
    }

    private Callable<CodigoRespuesta> crearSolicitudMfa(byte[] cuerpo, CountDownLatch salida) {
        return new Callable<CodigoRespuesta>() {
            @Override
            public CodigoRespuesta call() throws InterruptedException, SQLException {
                salida.await();
                CodigoRespuesta codigo;
                try (RespuestaTransporte respuesta = enviar(cuerpo)) {
                    codigo = respuesta.obtenerCodigo();
                    if (codigo == CodigoRespuesta.OK) {
                        comprobarToken(respuesta);
                    } else {
                        assertFalse(respuesta.consumirTokenSesion().esAceptado());
                    }
                }
                return codigo;
            }
        };
    }

    private void comprobarToken(RespuestaTransporte respuesta) throws SQLException {
        char[] token = respuesta.consumirTokenSesion().obtenerValor();
        try {
            ResultadoOperacion<IdentidadSesion> identidad = tokensPrueba.validar(new String(token));
            assertTrue("JWT firmado por Core debe ser verificable", identidad.esAceptado());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
            comprobarAutorizacion(token, identidad.obtenerValor());
        } finally {
            Arrays.fill(token, '\0');
        }
    }

    private void comprobarAutorizacion(char[] token, IdentidadSesion identidad) throws SQLException {
        UUID auditoria = comprobarCodigoProtegido(token, AccionProtocolo.AUDIT, CodigoRespuesta.FORBIDDEN);
        comprobarEvento(auditoria, "ROL_NO_PERMITIDO");
        UUID orden = comprobarCodigoProtegido(token, AccionProtocolo.CREATE_ORDER, CodigoRespuesta.UNAVAILABLE);
        comprobarEvento(orden, "OPERACION_NO_HABILITADA");
        UUID logout = comprobarCodigoProtegido(token, AccionProtocolo.LOGOUT, CodigoRespuesta.OK);
        comprobarEvento(logout, "SESION_REVOCADA");
        comprobarRevocacion(identidad);
        UUID repeticion = comprobarCodigoProtegido(token, AccionProtocolo.CREATE_ORDER,
                CodigoRespuesta.UNAUTHENTICATED);
        comprobarEvento(repeticion, "SESION_REVOCADA");
    }

    private UUID comprobarCodigoProtegido(char[] token, AccionProtocolo accion, CodigoRespuesta esperado) {
        UUID solicitud = UUID.randomUUID();
        byte[] cuerpo;
        if (accion == AccionProtocolo.LOGOUT) {
            cuerpo = SolicitudSesion.crearLogout(solicitud, new CredencialLecturaUnica(token.clone())).obtenerValor();
        } else {
            cuerpo = crearTramaProtegida(token, accion, solicitud);
        }
        try (RespuestaTransporte respuesta = enviar(cuerpo)) {
            assertEquals(esperado, respuesta.obtenerCodigo());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
        }
        return solicitud;
    }

    private static byte[] crearTramaProtegida(char[] token, AccionProtocolo accion, UUID solicitud) {
        byte[] prefijo = ("{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"" + accion.name()
                + "\",\"token\":\"").getBytes(StandardCharsets.US_ASCII);
        byte[] sufijo = "\",\"payload\":{}}".getBytes(StandardCharsets.US_ASCII);
        byte[] cuerpo = new byte[prefijo.length + token.length + sufijo.length];
        System.arraycopy(prefijo, 0, cuerpo, 0, prefijo.length);
        for (int indice = 0; indice < token.length; indice++) {
            cuerpo[prefijo.length + indice] = (byte) token[indice];
        }
        System.arraycopy(sufijo, 0, cuerpo, prefijo.length + token.length, sufijo.length);
        return cuerpo;
    }

    private static void comprobarRevocacion(IdentidadSesion identidad) throws SQLException {
        try (Connection conexion = ConexionesMysql.cargar().abrir(); PreparedStatement consulta = conexion
                .prepareStatement("SELECT vence_utc FROM tokens_revocados WHERE identificador_token=?")) {
            consulta.setString(1, identidad.obtenerIdentificadorSesion().toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Revocacion persistida", filas.next());
                assertEquals(identidad.obtenerVenceUtc(), filas.getLong(1));
                assertFalse(filas.next());
            }
        }
    }

    private RespuestaTransporte enviar(byte[] cuerpo) {
        RespuestaTransporte respuesta;
        try {
            respuesta = cliente.enviarConRespuesta(cuerpo).obtenerValor();
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
        return respuesta;
    }

    private void comprobarEventosMfa(UUID primera, UUID segunda, boolean ganoPrimera) throws SQLException {
        if (ganoPrimera) {
            comprobarEvento(primera, "MFA_CONFIRMADA");
            comprobarEvento(segunda, "VERIFICACION_RECHAZADA");
        } else {
            comprobarEvento(segunda, "MFA_CONFIRMADA");
            comprobarEvento(primera, "VERIFICACION_RECHAZADA");
        }
    }

    private static void comprobarEvento(UUID solicitud, String motivo) throws SQLException {
        try (Connection conexion = ConexionesMysql.cargar().abrir(); PreparedStatement consulta = conexion
                .prepareStatement("SELECT motivo FROM bitacora_seguridad WHERE request_id=?")) {
            consulta.setString(1, solicitud.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Evento debe existir tras commit", filas.next());
                assertEquals(motivo, filas.getString(1));
                assertFalse("Un solo evento por solicitud de prueba", filas.next());
            }
        }
    }
}
