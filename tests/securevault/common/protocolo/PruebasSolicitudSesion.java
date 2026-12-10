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

public final class PruebasSolicitudSesion {
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private final UUID solicitud = UUID.randomUUID();

    @Test
    public void crearLogout_tokenValido_transfiereYBorra() {
        char[] caracteres = TOKEN.toCharArray();
        ResultadoOperacion<byte[]> creada = SolicitudSesion.crearLogout(solicitud,
                new CredencialLecturaUnica(caracteres));
        assertTrue(creada.esAceptado());
        assertArrayEquals(new char[caracteres.length], caracteres);
        byte[] cuerpo = creada.obtenerValor();
        try {
            ResultadoOperacion<SolicitudSesion> interpretada = SolicitudSesion.interpretar(cuerpo);
            assertTrue(interpretada.esAceptado());
            try (SolicitudSesion acceso = interpretada.obtenerValor()) {
                assertEquals(solicitud, acceso.obtenerTransporte().obtenerIdentificadorSolicitud());
                assertEquals(AccionProtocolo.LOGOUT, acceso.obtenerTransporte().obtenerAccion());
                ResultadoOperacion<char[]> lectura = acceso.consumirToken();
                assertTrue(lectura.esAceptado());
                char[] recibido = lectura.obtenerValor();
                try {
                    assertArrayEquals(TOKEN.toCharArray(), recibido);
                    assertFalse(acceso.consumirToken().esAceptado());
                } finally {
                    Arrays.fill(recibido, '\0');
                }
            }
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }

    @Test
    public void crearLogout_tokenConInyeccion_rechazaYBorra() {
        char[] caracteres = "invalido\"".toCharArray();
        assertFalse(SolicitudSesion.crearLogout(solicitud, new CredencialLecturaUnica(caracteres)).esAceptado());
        assertArrayEquals(new char[caracteres.length], caracteres);
    }

    @Test
    public void interpretar_logoutConJtiAjeno_rechaza() {
        comprobarRechazo("\"token\":\"" + TOKEN + "\",\"payload\":{\"jti\":\"" + UUID.randomUUID() + "\"}");
    }

    @Test
    public void interpretar_tokenDuplicado_rechaza() {
        comprobarRechazo("\"token\":\"" + TOKEN + "\",\"token\":\"" + TOKEN + "\",\"payload\":{}");
    }

    @Test
    public void interpretar_tokenAusente_rechaza() {
        comprobarRechazo("\"payload\":{}");
    }

    @Test
    public void interpretar_tokenVacio_rechaza() {
        comprobarRechazo("\"token\":\"\",\"payload\":{}");
    }

    @Test
    public void interpretar_tokenNoTextual_rechaza() {
        comprobarRechazo("\"token\":42,\"payload\":{}");
    }

    @Test
    public void interpretar_tokenDemasiadoLargo_rechaza() {
        char[] caracteres = new char[LimitesProtocolo.MAX_CARACTERES_TOKEN_SESION + 1];
        Arrays.fill(caracteres, 'a');
        comprobarRechazo("\"token\":\"" + new String(caracteres) + "\",\"payload\":{}");
    }

    @Test
    public void interpretar_cargaAntesDeAccion_reconoceLogout() {
        byte[] cuerpo = ("{\"payload\":{},\"token\":\"" + TOKEN + "\",\"action\":\"LOGOUT\",\"requestId\":\""
                + solicitud + "\",\"version\":1}").getBytes(StandardCharsets.US_ASCII);
        try {
            ResultadoOperacion<SolicitudSesion> interpretada = SolicitudSesion.interpretar(cuerpo);
            assertTrue(interpretada.esAceptado());
            try (SolicitudSesion acceso = interpretada.obtenerValor()) {
                assertEquals(AccionProtocolo.LOGOUT, acceso.obtenerTransporte().obtenerAccion());
            }
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }

    @Test
    public void interpretar_loginNoEsSolicitudProtegida_rechaza() {
        byte[] cuerpo = ("{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"LOGIN\",\"payload\":{}}")
                .getBytes(StandardCharsets.US_ASCII);
        assertFalse(SolicitudSesion.interpretar(cuerpo).esAceptado());
    }

    @Test
    public void interpretar_logoutConfirmado_aceptaSinToken() {
        SolicitudTransporte logout = new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT);
        ResultadoOperacion<RespuestaTransporte> interpretada = RespuestaTransporte.interpretar(
                RespuestaTransporte.crearCierreSesion(logout), logout);
        assertTrue(interpretada.esAceptado());
        try (RespuestaTransporte respuesta = interpretada.obtenerValor()) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
        }
    }

    @Test
    public void interpretar_okDeLogoutParaOtraAccion_rechaza() {
        SolicitudTransporte logout = new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT);
        byte[] respuesta = RespuestaTransporte.crearCierreSesion(logout);
        for (AccionProtocolo accion : AccionProtocolo.values()) {
            if (accion != AccionProtocolo.LOGOUT) {
                assertFalse(RespuestaTransporte.interpretar(respuesta, new SolicitudTransporte(solicitud, accion))
                        .esAceptado());
            }
        }
    }

    @Test
    public void interpretar_logoutConIdentificadorSolicitudAjeno_rechaza() {
        SolicitudTransporte logout = new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT);
        assertFalse(RespuestaTransporte.interpretar(RespuestaTransporte.crearCierreSesion(logout),
                new SolicitudTransporte(UUID.randomUUID(), AccionProtocolo.LOGOUT)).esAceptado());
    }

    @Test
    public void interpretar_logoutConCargaExtra_rechaza() {
        SolicitudTransporte logout = new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT);
        byte[] respuesta = ("{\"version\":1,\"requestId\":\"" + solicitud + "\",\"code\":\"OK\",\"payload\":{}}")
                .getBytes(StandardCharsets.US_ASCII);
        assertFalse(RespuestaTransporte.interpretar(respuesta, logout).esAceptado());
    }

    @Test
    public void interpretar_rechazosProtegidos_conservaCodigos() {
        SolicitudTransporte protegida = new SolicitudTransporte(solicitud, AccionProtocolo.AUDIT);
        CodigoRespuesta[] codigos = {CodigoRespuesta.UNAVAILABLE, CodigoRespuesta.INVALID_REQUEST,
            CodigoRespuesta.UNAUTHENTICATED, CodigoRespuesta.FORBIDDEN};
        for (CodigoRespuesta codigo : codigos) {
            ResultadoOperacion<RespuestaTransporte> interpretada = RespuestaTransporte.interpretar(
                    protegida.crearRespuestaRechazo(codigo), protegida);
            assertTrue(interpretada.esAceptado());
            try (RespuestaTransporte respuesta = interpretada.obtenerValor()) {
                assertEquals(codigo, respuesta.obtenerCodigo());
                assertFalse(respuesta.consumirTokenSesion().esAceptado());
            }
        }
    }

    private void comprobarRechazo(String campos) {
        byte[] cuerpo = ("{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"LOGOUT\"," + campos + "}")
                .getBytes(StandardCharsets.US_ASCII);
        try {
            assertFalse(SolicitudSesion.interpretar(cuerpo).esAceptado());
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }
}
