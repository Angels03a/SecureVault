package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.core.persistencia.ResultadoAutenticacion.Estado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroIv;

/** Pruebas sobre la cadena de laboratorio; no conserva sus propios cambios de eventos, fallos ni cabeza. */
public final class PruebasServicioAutenticacionJdbc {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final String USUARIO_PRUEBA = "operador_prueba";
    private ConexionesMysql conexiones;
    private ServicioAutenticacion servicio;
    private BitacoraSeguridadJdbc bitacora;
    private long instante;
    private long secuenciaInicial;

    @Before
    public void preparar() throws SQLException, GeneralSecurityException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        conexiones = ConexionesMysql.cargar();
        instante = Instant.now().getEpochSecond() + 600;
        Clock reloj = Clock.fixed(Instant.ofEpochSecond(instante), ZoneOffset.UTC);
        // Clave ficticia exclusiva de la prueba; no debe descifrar ninguna semilla real.
        CifradoReposo cifrado = new CifradoReposo("sv-prueba-servicio-ficticio", new byte[32], new RegistroIv() {
            @Override
            public ResultadoOperacion.Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes,
                    byte[] iv) {
                return ResultadoOperacion.Estado.RECHAZADO;
            }
        });
        servicio = new ServicioAutenticacion(conexiones, cifrado, INSTALACION, reloj);
        bitacora = new BitacoraSeguridadJdbc(INSTALACION);
        try (Connection conexion = conexiones.abrir()) {
            secuenciaInicial = consultarSecuencia(conexion);
            assertEquals("La secuencia inicial debe coincidir con los eventos; no borrar datos",
                    secuenciaInicial, contarEventos(conexion));
        }
    }

    @Test
    public void registrar_dosEventos_encadenaYRevierte() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                bitacora.registrar(conexion, crearEvento());
                bitacora.registrar(conexion, crearEvento());
                assertEquals(secuenciaInicial + 2, consultarSecuencia(conexion));
                assertEquals(secuenciaInicial + 2, contarEventos(conexion));
                assertEquals(1L, contarCoincidencias(conexion, "SELECT COUNT(*) FROM bitacora_seguridad segundo "
                        + "JOIN bitacora_seguridad primero ON segundo.hash_previo=primero.hash_evento "
                        + "WHERE segundo.secuencia=" + (secuenciaInicial + 2)
                        + " AND primero.secuencia=" + (secuenciaInicial + 1)));
            } finally {
                conexion.rollback();
            }
        }
        try (Connection conexion = conexiones.abrir()) {
            assertEquals(secuenciaInicial, consultarSecuencia(conexion));
            assertEquals(secuenciaInicial, contarEventos(conexion));
        }
    }

    @Test
    public void registrar_cabezaAlterada_rechazaAnexo() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                bitacora.registrar(conexion, crearEvento());
                try (PreparedStatement actualizacion = conexion.prepareStatement(
                        "UPDATE cabeza_bitacora SET hash_cabeza=UNHEX(REPEAT('ff',32)) WHERE id=1")) {
                    assertEquals(1, actualizacion.executeUpdate());
                }
                comprobarCadenaRechazada(conexion);
                assertEquals(secuenciaInicial + 1, contarEventos(conexion));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void registrar_eventoInsertadoSinHashValido_rechazaAnexo() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                try (PreparedStatement insercion = conexion.prepareStatement(
                        "INSERT INTO bitacora_seguridad(secuencia,instante_utc,accion,resultado,motivo,"
                        + "hash_previo,hash_evento) VALUES (?,1,'LOGIN','OK','MFA_CONFIRMADA',"
                        + "UNHEX(REPEAT('00',32)),UNHEX(REPEAT('00',32)))");
                        PreparedStatement actualizacion = conexion.prepareStatement(
                                "UPDATE cabeza_bitacora SET secuencia=? WHERE id=1")) {
                    insercion.setLong(1, secuenciaInicial + 1);
                    actualizacion.setLong(1, secuenciaInicial + 1);
                    assertEquals(1, insercion.executeUpdate());
                    assertEquals(1, actualizacion.executeUpdate());
                }
                comprobarCadenaRechazada(conexion);
                assertEquals(secuenciaInicial + 1, contarEventos(conexion));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void registrar_cabezaBloqueada_porSegundaConexionNoAnexa() throws SQLException, GeneralSecurityException {
        try (Connection primera = abrirTransaccion(); Connection segunda = abrirTransaccion()) {
            try {
                bitacora.registrar(primera, crearEvento());
                try {
                    bitacora.registrar(segunda, crearEvento());
                    fail("La segunda conexion no debe avanzar la cabeza bloqueada");
                } catch (SQLException excepcion) {
                    assertEquals(1205, excepcion.getErrorCode());
                }
            } finally {
                try {
                    segunda.rollback();
                } finally {
                    primera.rollback();
                }
            }
            try {
                bitacora.registrar(segunda, crearEvento());
                assertEquals(secuenciaInicial + 1, consultarSecuencia(segunda));
            } finally {
                segunda.rollback();
            }
        }
    }

    @Test
    public void procesar_usuarioDesconocido_rechazaYRegistraSinActor() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion(); SolicitudAutenticacion solicitud = crearSolicitud("LOGIN",
                "{\"usuario\":\"" + UUID.randomUUID() + "\",\"contrasena\":\"ficticia\"}")) {
            try {
                ResultadoAutenticacion acceso = servicio.procesarEnTransaccion(conexion, solicitud);
                assertEquals(Estado.CREDENCIALES_RECHAZADAS, acceso.obtenerEstado());
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, acceso.obtenerCodigo());
                assertFalse(acceso.obtenerVerificacion().esAceptado());
                assertFalse(acceso.obtenerUsuarioConfirmado().esAceptado());
                assertFalse(solicitud.obtenerCredencial().consumir().esAceptado());
                assertEquals(1L, contarCoincidencias(conexion, "SELECT COUNT(*) FROM bitacora_seguridad "
                        + "WHERE actor_id IS NULL AND motivo='CREDENCIALES_RECHAZADAS' AND secuencia>"
                        + secuenciaInicial));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void procesar_cincoFallosContrasena_bloqueaSextoYConservaEventosTentativos()
            throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                for (int intento = 0; intento < ControlIntentosAcceso.MAX_FALLOS_CONTRASENA; intento++) {
                    assertEquals(Estado.CREDENCIALES_RECHAZADAS, procesarFalloContrasena(conexion).obtenerEstado());
                }
                ResultadoAutenticacion acceso = procesarFalloContrasena(conexion);
                assertEquals(Estado.CUOTA_AGOTADA, acceso.obtenerEstado());
                assertEquals(CodigoRespuesta.UNAUTHENTICATED, acceso.obtenerCodigo());
                AccesoUsuarioJdbc cuenta = AccesoUsuarioJdbc.bloquearPorNombre(conexion, USUARIO_PRUEBA).obtenerValor();
                assertEquals(ControlIntentosAcceso.MAX_FALLOS_CONTRASENA,
                        cuenta.consultarControl(instante).obtenerFallosContrasena());
                assertEquals(secuenciaInicial + 6, contarEventos(conexion));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void procesar_verificacionDesconocida_rechazaSinIdentidad() throws SQLException, GeneralSecurityException {
        String identificador = UUID.randomUUID().toString().replace("-", "");
        try (Connection conexion = abrirTransaccion(); SolicitudAutenticacion solicitud = crearSolicitud("MFA_VERIFY",
                "{\"challengeId\":\"" + identificador + "\",\"totp\":\"123456\"}")) {
            try {
                ResultadoAutenticacion acceso = servicio.procesarEnTransaccion(conexion, solicitud);
                assertEquals(Estado.VERIFICACION_RECHAZADA, acceso.obtenerEstado());
                assertFalse(acceso.obtenerUsuarioConfirmado().esAceptado());
                assertEquals(secuenciaInicial + 1, contarEventos(conexion));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void procesar_semillaNoAutenticada_noConfirmaMfa() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                AccesoUsuarioJdbc cuenta = AccesoUsuarioJdbc.bloquearPorNombre(conexion, USUARIO_PRUEBA).obtenerValor();
                VerificacionMfaAcceso verificacion = cuenta.iniciarVerificacion(instante).obtenerValor();
                try (SolicitudAutenticacion solicitud = crearSolicitud("MFA_VERIFY", "{\"challengeId\":\""
                        + verificacion.obtenerIdentificador() + "\",\"totp\":\"123456\"}")) {
                    try {
                        servicio.procesarEnTransaccion(conexion, solicitud);
                        fail("No puede confirmar MFA con una clave AES incorrecta");
                    } catch (GeneralSecurityException excepcion) {
                        assertTrue(cuenta.consultarVerificacion(verificacion.obtenerIdentificador(), instante)
                                .esAceptado());
                        assertEquals(secuenciaInicial, contarEventos(conexion));
                    }
                }
            } finally {
                conexion.rollback();
            }
        }
    }

    private ResultadoAutenticacion procesarFalloContrasena(Connection conexion)
            throws SQLException, GeneralSecurityException {
        ResultadoAutenticacion acceso;
        String cargaJson = "{\"usuario\":\"" + USUARIO_PRUEBA + "\",\"contrasena\":\"ficticia-"
                + UUID.randomUUID() + "\"}";
        try (SolicitudAutenticacion solicitud = crearSolicitud("LOGIN", cargaJson)) {
            acceso = servicio.procesarEnTransaccion(conexion, solicitud);
        }
        return acceso;
    }

    private void comprobarCadenaRechazada(Connection conexion) throws SQLException {
        try {
            bitacora.registrar(conexion, crearEvento());
            fail("No debe extender una cadena alterada");
        } catch (GeneralSecurityException excepcion) {
            assertEquals(secuenciaInicial + 1, consultarSecuencia(conexion));
        }
    }

    private Connection abrirTransaccion() throws SQLException {
        Connection conexion = conexiones.abrir();
        try {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
        } catch (SQLException excepcion) {
            try {
                conexion.close();
            } catch (SQLException falloCierre) {
                excepcion.addSuppressed(falloCierre);
            }
            throw excepcion;
        }
        return conexion;
    }

    private EventoBitacora crearEvento() {
        return new EventoBitacora(instante, UUID.randomUUID().toString(), null, null, "LOGIN", null,
                "UNAUTHENTICATED", "CREDENCIALES_RECHAZADAS", null);
    }

    private static SolicitudAutenticacion crearSolicitud(String accion, String cargaJson) {
        String json = "{\"version\":1,\"requestId\":\"" + UUID.randomUUID() + "\",\"action\":\"" + accion
                + "\",\"payload\":" + cargaJson + "}";
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        SolicitudAutenticacion solicitud;
        try {
            solicitud = SolicitudAutenticacion.interpretar(bytes).obtenerValor();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return solicitud;
    }

    private static long consultarSecuencia(Connection conexion) throws SQLException {
        return contarCoincidencias(conexion, "SELECT secuencia FROM cabeza_bitacora WHERE id=1");
    }

    private static long contarEventos(Connection conexion) throws SQLException {
        return contarCoincidencias(conexion, "SELECT COUNT(*) FROM bitacora_seguridad");
    }

    private static long contarCoincidencias(Connection conexion, String consultaFija) throws SQLException {
        long cantidad;
        try (PreparedStatement consulta = conexion.prepareStatement(consultaFija);
                ResultSet filas = consulta.executeQuery()) {
            assertTrue(filas.next());
            cantidad = filas.getLong(1);
        }
        return cantidad;
    }
}
