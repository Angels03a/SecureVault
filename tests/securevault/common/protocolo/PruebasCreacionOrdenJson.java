package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasCreacionOrdenJson {
    private static final String ORDEN = "00000000-0000-4000-8000-000000000004";
    private static final String ACTOR = "00000000-0000-4000-8000-000000000002";
    private static final String ANEXO = "00000000-0000-4000-8000-000000000005";
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private final UUID solicitud = UUID.randomUUID();

    private String respaldo() {
        return "{\"attachmentId\":\"" + ANEXO + "\",\"mime\":\"application/pdf\",\"displayName\":\"archivo.pdf\","
                + "\"content\":\"JVBERi0xLjQK\"}";
    }

    private String trama() {
        return "{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"CREATE_ORDER\",\"token\":\"" + TOKEN
                + "\",\"payload\":{\"orderId\":\"" + ORDEN + "\",\"operatorId\":\"" + ACTOR
                + "\",\"operatorKeyId\":\"operador-1\",\"amount\":\"12.34\",\"currency\":\"MXN\","
                + "\"beneficiary\":\"Beneficiario ficticio\",\"description\":\"Prueba\",\"attachments\":[" + respaldo()
                + "],\"signature\":\"" + Base64.getEncoder().encodeToString(new byte[256]) + "\"}}";
    }

    private ResultadoOperacion<SolicitudSesion> interpretar(String json) throws NoSuchAlgorithmException {
        byte[] contenido = json.getBytes(StandardCharsets.UTF_8);
        try {
            return SolicitudSesion.interpretarCreacionOrden(contenido);
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private void comprobarRechazo(String json) throws NoSuchAlgorithmException {
        assertFalse(interpretar(json).esAceptado());
    }

    @Test
    public void interpretar_ordenCompleta_conservaEvidencia() throws NoSuchAlgorithmException {
        ResultadoOperacion<SolicitudSesion> resultado = interpretar(trama());
        assertTrue(resultado.esAceptado());
        try (SolicitudSesion acceso = resultado.obtenerValor()) {
            assertEquals(solicitud, acceso.obtenerTransporte().obtenerIdentificadorSolicitud());
            assertTrue(acceso.obtenerOrdenFirmada().esAceptado());
            assertEquals(ORDEN, acceso.obtenerOrdenFirmada().obtenerValor().obtenerOrden().obtenerIdentificadorOrden());
            assertArrayEquals("%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII),
                    acceso.obtenerOrdenFirmada().obtenerValor().copiarContenidoRespaldo(0).obtenerValor());
        }
    }

    @Test
    public void interpretar_campoDesconocido_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("\"amount\":", "\"role\":\"OPERADOR\",\"amount\":"));
    }

    @Test
    public void interpretar_campoDuplicado_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("\"amount\":", "\"amount\":\"12.34\",\"amount\":"));
    }

    @Test
    public void interpretar_descriptorDuplicado_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("\"mime\":", "\"mime\":\"application/pdf\",\"mime\":"));
    }

    @Test
    public void interpretar_hashDeclarado_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("\"content\":", "\"hash\":\"inventado\",\"content\":"));
    }

    @Test
    public void interpretar_montoNumerico_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("\"12.34\"", "12.34"));
    }

    @Test
    public void interpretar_sinRespaldos_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace(respaldo(), ""));
    }

    @Test
    public void interpretar_cuatroRespaldos_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace(respaldo(), respaldo() + "," + respaldo() + "," + respaldo()
                + "," + respaldo()));
    }

    @Test
    public void interpretar_base64Invalido_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("JVBERi0xLjQK", "JVBERi0xLjQ!"));
    }

    @Test
    public void interpretar_firmaSinPadding_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("==\"", "\""));
    }

    @Test
    public void interpretar_nombreConRuta_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("archivo.pdf", "../archivo.pdf"));
    }

    @Test
    public void interpretar_accionAjena_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace("CREATE_ORDER", "GET_ORDER"));
    }

    @Test
    public void interpretar_sinFirma_rechaza() throws NoSuchAlgorithmException {
        comprobarRechazo(trama().replace(",\"signature\":\"" + Base64.getEncoder().encodeToString(new byte[256])
                + "\"", ""));
    }

    @Test
    public void interpretar_utf8Invalido_rechaza() throws NoSuchAlgorithmException {
        assertFalse(SolicitudSesion.interpretarCreacionOrden(new byte[] {(byte) 0xc0, (byte) 0x80}).esAceptado());
    }

    @Test
    public void cerrar_solicitudConOrden_inhabilitaEvidencia() throws NoSuchAlgorithmException {
        ResultadoOperacion<SolicitudSesion> resultado = interpretar(trama());
        assertTrue(resultado.esAceptado());
        SolicitudSesion acceso = resultado.obtenerValor();
        acceso.close();
        assertFalse(acceso.obtenerOrdenFirmada().esAceptado());
        assertFalse(acceso.consumirToken().esAceptado());
    }

    @Test
    public void interpretar_respuestaConfirmada_correlacionaOrden() {
        SolicitudTransporte transporte = new SolicitudTransporte(solicitud, AccionProtocolo.CREATE_ORDER);
        UUID orden = UUID.fromString(ORDEN);
        ResultadoOperacion<RespuestaTransporte> resultado = RespuestaTransporte.interpretar(
                RespuestaTransporte.crearOrdenConfirmada(transporte, orden), transporte);
        assertTrue(resultado.esAceptado());
        try (RespuestaTransporte respuesta = resultado.obtenerValor()) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertEquals(orden, respuesta.obtenerIdentificadorOrden().obtenerValor());
        }
    }

    @Test
    public void interpretar_respuestaDeOtraSolicitud_rechaza() {
        SolicitudTransporte transporte = new SolicitudTransporte(solicitud, AccionProtocolo.CREATE_ORDER);
        SolicitudTransporte ajena = new SolicitudTransporte(UUID.randomUUID(), AccionProtocolo.CREATE_ORDER);
        assertFalse(RespuestaTransporte.interpretar(RespuestaTransporte.crearOrdenConfirmada(transporte,
                UUID.fromString(ORDEN)), ajena).esAceptado());
    }

    @Test
    public void interpretar_conflictoFinanciero_conservaCodigo() {
        SolicitudTransporte transporte = new SolicitudTransporte(solicitud, AccionProtocolo.CREATE_ORDER);
        ResultadoOperacion<RespuestaTransporte> resultado = RespuestaTransporte.interpretar(
                transporte.crearRespuestaRechazo(CodigoRespuesta.CONFLICT), transporte);
        assertTrue(resultado.esAceptado());
        try (RespuestaTransporte respuesta = resultado.obtenerValor()) {
            assertEquals(CodigoRespuesta.CONFLICT, respuesta.obtenerCodigo());
        }
    }
}
