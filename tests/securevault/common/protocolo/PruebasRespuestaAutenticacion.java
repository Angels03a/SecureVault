package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.seguridad.CredencialLecturaUnica;

public final class PruebasRespuestaAutenticacion {
    private static final String VERIFICACION = "1234567890abcdef1234567890abcdef";
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private final UUID solicitud = UUID.randomUUID();

    @Test
    public void crearLogin_credencialUnicodeEscapada_consumeYConservaValor() {
        char[] clave = {'a', '"', '\\', '\u00e9', '\uD83D', '\uDD12'};
        char[] esperada = clave.clone();
        byte[] cuerpo = SolicitudAutenticacion.crearLogin(solicitud, "operador_prueba",
                new CredencialLecturaUnica(clave)).obtenerValor();
        try (SolicitudAutenticacion acceso = SolicitudAutenticacion.interpretar(cuerpo).obtenerValor()) {
            assertArrayEquals(new char[clave.length], clave);
            char[] recibida = acceso.obtenerCredencial().consumir().obtenerValor();
            try {
                assertArrayEquals(esperada, recibida);
                assertEquals(solicitud, acceso.obtenerIdentificadorSolicitud());
            } finally {
                Arrays.fill(recibida, '\0');
            }
        } finally {
            Arrays.fill(esperada, '\0');
            Arrays.fill(cuerpo, (byte) 0);
        }
    }

    @Test
    public void crearLogin_referenciaInvalida_borraCredencial() {
        char[] clave = {'a', 'b'};
        assertFalse(SolicitudAutenticacion.crearLogin(solicitud, "invalido\"", new CredencialLecturaUnica(clave))
                .esAceptado());
        assertArrayEquals(new char[2], clave);
    }

    @Test
    public void crearMfa_codigoInvalido_rechazaYBorra() {
        char[] codigo = {'1', '2', 'a', '4', '5', '6'};
        assertFalse(SolicitudAutenticacion.crearMfa(solicitud, VERIFICACION, new CredencialLecturaUnica(codigo))
                .esAceptado());
        assertArrayEquals(new char[6], codigo);
    }

    @Test
    public void crearMfa_codigoValido_consumeYConservaValor() {
        char[] codigo = {'1', '2', '3', '4', '5', '6'};
        byte[] cuerpo = SolicitudAutenticacion.crearMfa(solicitud, VERIFICACION,
                new CredencialLecturaUnica(codigo)).obtenerValor();
        try (SolicitudAutenticacion acceso = SolicitudAutenticacion.interpretar(cuerpo).obtenerValor()) {
            assertEquals(VERIFICACION, acceso.obtenerIdentificadorVerificacion());
            assertArrayEquals(new char[6], codigo);
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }

    @Test
    public void interpretar_loginValido_soloDevuelveVerificacion() {
        SolicitudTransporte login = new SolicitudTransporte(solicitud, AccionProtocolo.LOGIN);
        byte[] trama = RespuestaTransporte.crearVerificacion(login, VERIFICACION, 1800000090L);
        try (RespuestaTransporte respuesta = RespuestaTransporte.interpretar(trama, login).obtenerValor()) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertEquals(VERIFICACION, respuesta.obtenerIdentificadorVerificacion().obtenerValor());
            assertEquals(Long.valueOf(1800000090L), respuesta.obtenerVenceVerificacionUtc().obtenerValor());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
        }
    }

    @Test
    public void interpretar_mfaValido_transfiereTokenUnaVez() {
        SolicitudTransporte mfa = new SolicitudTransporte(solicitud, AccionProtocolo.MFA_VERIFY);
        byte[] trama = RespuestaTransporte.crearSesion(mfa, TOKEN);
        try (RespuestaTransporte respuesta = RespuestaTransporte.interpretar(trama, mfa).obtenerValor()) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            char[] token = respuesta.consumirTokenSesion().obtenerValor();
            try {
                assertArrayEquals(TOKEN.toCharArray(), token);
                assertFalse(respuesta.consumirTokenSesion().esAceptado());
                assertFalse(respuesta.obtenerIdentificadorVerificacion().esAceptado());
            } finally {
                Arrays.fill(token, '\0');
            }
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    @Test
    public void interpretar_correlacionOAccionIncorrecta_rechaza() {
        SolicitudTransporte login = new SolicitudTransporte(solicitud, AccionProtocolo.LOGIN);
        byte[] trama = RespuestaTransporte.crearVerificacion(login, VERIFICACION, 1800000090L);
        assertFalse(RespuestaTransporte.interpretar(trama,
                new SolicitudTransporte(UUID.randomUUID(), AccionProtocolo.LOGIN)).esAceptado());
        assertFalse(RespuestaTransporte.interpretar(trama,
                new SolicitudTransporte(solicitud, AccionProtocolo.MFA_VERIFY)).esAceptado());
    }

    @Test
    public void interpretar_payloadExtraODuplicado_rechaza() {
        SolicitudTransporte login = new SolicitudTransporte(solicitud, AccionProtocolo.LOGIN);
        String trama = new String(RespuestaTransporte.crearVerificacion(login, VERIFICACION, 1800000090L),
                StandardCharsets.US_ASCII);
        String extra = trama.replace("\"expiresAt\":", "\"extra\":1,\"expiresAt\":");
        String duplicada = trama.replace("\"expiresAt\":", "\"expiresAt\":1,\"expiresAt\":");
        assertFalse(RespuestaTransporte.interpretar(extra.getBytes(StandardCharsets.US_ASCII), login).esAceptado());
        assertFalse(RespuestaTransporte.interpretar(duplicada.getBytes(StandardCharsets.US_ASCII), login).esAceptado());
    }

    @Test
    public void interpretar_rechazoSinPayload_conservaCodigo() {
        SolicitudTransporte login = new SolicitudTransporte(solicitud, AccionProtocolo.LOGIN);
        try (RespuestaTransporte respuesta = RespuestaTransporte.interpretar(
                login.crearRespuestaRechazo(CodigoRespuesta.RATE_LIMITED), login).obtenerValor()) {
            assertEquals(CodigoRespuesta.RATE_LIMITED, respuesta.obtenerCodigo());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
        }
    }

    @Test
    public void interpretar_operacionProtegidaSoloNoDisponible_rechazaExito() {
        SolicitudTransporte protegida = new SolicitudTransporte(solicitud, AccionProtocolo.AUDIT);
        SolicitudTransporte mfa = new SolicitudTransporte(solicitud, AccionProtocolo.MFA_VERIFY);
        byte[] trama = RespuestaTransporte.crearSesion(mfa, TOKEN);
        try {
            assertFalse(RespuestaTransporte.interpretar(trama, protegida).esAceptado());
            assertTrue(RespuestaTransporte.interpretar(protegida.crearRespuestaNoDisponible(), protegida).esAceptado());
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }
}
