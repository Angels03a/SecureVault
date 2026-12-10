package securevault.common.protocolo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.seguridad.CredencialLecturaUnica;

public final class PruebasConsultaOrdenJson {
    private static final UUID SOLICITUD = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID ORDEN = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final UUID RESPALDO = UUID.fromString("00000000-0000-4000-8000-000000000003");
    private static final UUID OPERADOR = UUID.fromString("00000000-0000-4000-8000-000000000004");
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    @Test
    public void crearConsulta_listado_transfiereTokenUnaVez() {
        char[] caracteres = TOKEN.toCharArray();
        try (CredencialLecturaUnica credencial = new CredencialLecturaUnica(caracteres)) {
            ConsultaOrden consulta = obtener(ConsultaOrden.crearListado(""));
            byte[] trama = obtener(SolicitudSesion.crearConsulta(SOLICITUD, consulta, credencial));
            try (SolicitudSesion sesion = obtener(SolicitudSesion.interpretar(trama))) {
                assertEquals("", obtener(obtener(sesion.obtenerTransporte().obtenerConsultaOrden()).obtenerCursor()));
                assertArrayEquals(TOKEN.toCharArray(), obtener(sesion.consumirToken()));
                assertFalse(sesion.consumirToken().esAceptado());
                assertArrayEquals(new char[caracteres.length], caracteres);
            } finally {
                Arrays.fill(trama, (byte) 0);
            }
        }
    }

    @Test
    public void interpretar_detalleConPayloadAntesDeAccion_acepta() {
        String cuerpo = "{\"payload\":{\"orderId\":\"" + ORDEN + "\"},\"version\":1,\"requestId\":\""
                + SOLICITUD + "\",\"action\":\"GET_ORDER\",\"token\":\"" + TOKEN + "\"}";
        SolicitudTransporte solicitud = obtener(SolicitudTransporte.interpretar(bytes(cuerpo)));
        assertEquals(ORDEN, obtener(obtener(solicitud.obtenerConsultaOrden()).obtenerOrden()));
    }

    @Test
    public void interpretar_listadoConCursorInvalido_rechaza() {
        rechazarSolicitud(AccionProtocolo.LIST_PENDING, "{\"cursor\":\"invalid\"}");
    }

    @Test
    public void interpretar_detalleSinOrden_rechaza() {
        rechazarSolicitud(AccionProtocolo.GET_ORDER, "{}");
    }

    @Test
    public void interpretar_detalleConCampoAjeno_rechaza() {
        rechazarSolicitud(AccionProtocolo.GET_ORDER, "{\"orderId\":\"" + ORDEN + "\",\"rol\":\"SUPERVISOR\"}");
    }

    @Test
    public void interpretar_detalleConDuplicado_rechaza() {
        rechazarSolicitud(AccionProtocolo.GET_ORDER, "{\"orderId\":\"" + ORDEN + "\",\"orderId\":\"" + ORDEN + "\"}");
    }

    @Test
    public void interpretar_descargaSinOrden_rechaza() {
        rechazarSolicitud(AccionProtocolo.GET_ORDER, "{\"attachmentId\":\"" + RESPALDO + "\"}");
    }

    @Test
    public void interpretar_detalleConTipoIncorrecto_rechaza() {
        rechazarSolicitud(AccionProtocolo.GET_ORDER, "{\"orderId\":42}");
    }

    @Test
    public void interpretar_descarga_limiteMayorSoloParaRespaldo() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
        assertEquals(LimitesProtocolo.MAX_BYTES_RESPUESTA_RESPALDO, solicitud.obtenerLimiteRespuesta());
        assertEquals(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL,
                crearSolicitud(obtener(ConsultaOrden.crearDetalle(ORDEN))).obtenerLimiteRespuesta());
    }

    @Test
    public void interpretar_paginaVacia_acepta() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        byte[] trama = RespuestaConsultaOrden.codificarPagina(solicitud, Collections.<UUID>emptyList());
        try (RespuestaConsultaOrden respuesta = obtener(RespuestaConsultaOrden.interpretar(trama, solicitud))) {
            assertTrue(obtener(respuesta.obtenerPagina()).isEmpty());
        }
    }

    @Test
    public void interpretar_paginaDuplicada_rechaza() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        assertFalse(RespuestaConsultaOrden.interpretar(respuestaPagina("\"" + ORDEN + "\",\"" + ORDEN + "\""),
                solicitud).esAceptado());
    }

    @Test
    public void interpretar_paginaAnteriorAlCursor_rechaza() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado(ORDEN.toString())));
        assertFalse(RespuestaConsultaOrden.interpretar(respuestaPagina("\"" + SOLICITUD + "\""), solicitud)
                .esAceptado());
    }

    @Test
    public void interpretar_paginaConVeintiseisOrdenes_rechaza() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        StringBuilder identificadores = new StringBuilder();
        for (int indice = 1; indice <= 26; indice++) {
            if (indice > 1) {
                identificadores.append(',');
            }
            identificadores.append('"').append(new UUID(0, indice)).append('"');
        }
        assertFalse(RespuestaConsultaOrden.interpretar(respuestaPagina(identificadores.toString()), solicitud)
                .esAceptado());
    }

    @Test
    public void interpretar_detalle_reproduceOrdenCanonica() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDetalle(ORDEN)));
            byte[] trama = RespuestaConsultaOrden.codificarDetalle(solicitud, evidencia,
                    EstadoFirmaConsultada.INDETERMINADA);
            try (RespuestaConsultaOrden respuesta = obtener(RespuestaConsultaOrden.interpretar(trama, solicitud))) {
                assertEquals(EstadoFirmaConsultada.INDETERMINADA, obtener(respuesta.obtenerEstadoFirma()));
                assertArrayEquals(evidencia.obtenerOrden().obtenerBytesCanonicos(),
                        obtener(respuesta.obtenerDetalle()).obtenerBytesCanonicos());
            }
        }
    }

    @Test
    public void interpretar_canonicaConBytesExtra_rechaza() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            byte[] canonica = evidencia.obtenerOrden().obtenerBytesCanonicos();
            assertFalse(OrdenCanonica.interpretar(Arrays.copyOf(canonica, canonica.length + 1)).esAceptado());
        }
    }

    @Test
    public void interpretar_canonicaConLongitudManipulada_rechaza() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            byte[] canonica = evidencia.obtenerOrden().obtenerBytesCanonicos();
            ByteBuffer.wrap(canonica).putInt(Integer.MAX_VALUE);
            assertFalse(OrdenCanonica.interpretar(canonica).esAceptado());
        }
    }

    @Test
    public void interpretar_descargaMaxima_cotejaDescriptorFirmado() throws GeneralSecurityException {
        byte[] contenido = Arrays.copyOf(bytes("%PDF-1.4\n"), RespaldoCanonico.MAX_BYTES);
        try (OrdenFirmada evidencia = crearEvidencia(contenido)) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
            byte[] trama = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                    EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
            try (RespuestaConsultaOrden respuesta = obtener(RespuestaConsultaOrden.interpretar(trama, solicitud))) {
                assertTrue(trama.length > LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);
                assertTrue(respuesta.coincideConDetalle(evidencia.obtenerOrden()));
                assertArrayEquals(contenido, obtener(respuesta.copiarContenido()));
            }
        }
    }

    @Test
    public void interpretar_descargaDeOtroRespaldo_rechaza() throws GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
            byte[] trama = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                    EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
            SolicitudTransporte otra = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, OPERADOR)));
            assertFalse(RespuestaConsultaOrden.interpretar(trama, otra).esAceptado());
        }
    }

    @Test
    public void interpretar_descargaConContenidoAlterado_rechaza() throws GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
            byte[] trama = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                    EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
            String alterada = new String(trama, StandardCharsets.US_ASCII).replace("JVBERi0xLjQK", "JVBERi0xLjUK");
            assertFalse(RespuestaConsultaOrden.interpretar(bytes(alterada), solicitud).esAceptado());
        }
    }

    @Test
    public void interpretar_respuestaConSolicitudAjena_rechaza() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        String trama = new String(respuestaPagina(""), StandardCharsets.US_ASCII).replace(SOLICITUD.toString(),
                ORDEN.toString());
        assertFalse(RespuestaConsultaOrden.interpretar(bytes(trama), solicitud).esAceptado());
    }

    @Test
    public void coincideCon_mismaSolicitudDistintoRespaldo_rechaza() {
        SolicitudTransporte original = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
        SolicitudTransporte otro = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, OPERADOR)));
        assertFalse(original.coincideCon(otro));
    }

    @Test
    public void coincideCon_mismaConsultaTipada_acepta() {
        SolicitudTransporte original = crearSolicitud(obtener(ConsultaOrden.crearListado(ORDEN.toString())));
        SolicitudTransporte otra = crearSolicitud(obtener(ConsultaOrden.crearListado(ORDEN.toString())));
        assertTrue(original.coincideCon(otra));
    }

    @Test
    public void interpretarTransporte_paginaValida_conservaPayload() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        byte[] trama = RespuestaConsultaOrden.codificarPagina(solicitud, Collections.singletonList(ORDEN));
        try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(trama, solicitud))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertEquals(Collections.singletonList(ORDEN), obtener(obtener(respuesta.obtenerConsultaOrden())
                    .obtenerPagina()));
        }
    }

    @Test
    public void interpretarTransporte_rechazoConsulta_noIncluyePayload() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDetalle(ORDEN)));
        byte[] trama = solicitud.crearRespuestaRechazo(CodigoRespuesta.FORBIDDEN);
        try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(trama, solicitud))) {
            assertEquals(CodigoRespuesta.FORBIDDEN, respuesta.obtenerCodigo());
            assertFalse(respuesta.obtenerConsultaOrden().esAceptado());
        }
    }

    @Test
    public void interpretarTransporte_paginaParaOtraAccion_rechaza() {
        SolicitudTransporte listado = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        SolicitudTransporte detalle = crearSolicitud(obtener(ConsultaOrden.crearDetalle(ORDEN)));
        byte[] trama = RespuestaConsultaOrden.codificarPagina(listado, Collections.singletonList(ORDEN));
        assertFalse(RespuestaTransporte.interpretar(trama, detalle).esAceptado());
    }

    @Test
    public void interpretarTransporte_rechazoConPayloadManipulado_rechaza() {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearListado("")));
        byte[] trama = bytes("{\"version\":1,\"requestId\":\"" + SOLICITUD
                + "\",\"code\":\"FORBIDDEN\",\"payload\":{\"orderIds\":[]}}");
        assertFalse(RespuestaTransporte.interpretar(trama, solicitud).esAceptado());
    }

    @Test
    public void interpretarTransporte_descargaMaxima_aceptaTramaAcotada()
            throws IOException, GeneralSecurityException {
        byte[] contenido = Arrays.copyOf(bytes("%PDF-1.4\n"), RespaldoCanonico.MAX_BYTES);
        try (OrdenFirmada evidencia = crearEvidencia(contenido)) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
            byte[] cuerpo = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                    EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
            try {
                comprobarTramaDescarga(solicitud, cuerpo, evidencia.obtenerOrden());
            } finally {
                Arrays.fill(cuerpo, (byte) 0);
            }
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private static void comprobarTramaDescarga(SolicitudTransporte solicitud, byte[] cuerpo, OrdenCanonica canonica)
            throws IOException, GeneralSecurityException {
        CodificadorTramas codificador = new CodificadorTramas(solicitud.obtenerLimiteRespuesta());
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        assertTrue(codificador.escribirTrama(salida, cuerpo));
        byte[] bytesTrama = salida.toByteArray();
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(bytesTrama))) {
            byte[] recibido = obtener(trama.extraerContenido());
            try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(recibido, solicitud))) {
                assertTrue(obtener(respuesta.obtenerConsultaOrden()).coincideConDetalle(canonica));
            } finally {
                Arrays.fill(recibido, (byte) 0);
            }
        } finally {
            Arrays.fill(bytesTrama, (byte) 0);
        }
    }

    @Test
    public void leerTrama_descargaParaDetalle_rechazaLongitudAntesDelCuerpo() throws IOException {
        SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDetalle(ORDEN)));
        CodificadorTramas codificador = new CodificadorTramas(solicitud.obtenerLimiteRespuesta());
        byte[] cabecera = ByteBuffer.allocate(4).putInt(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL + 1).array();
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(cabecera))) {
            assertEquals(ResultadoLecturaTrama.Estado.LONGITUD_INVALIDA, trama.obtenerEstado());
            assertFalse(trama.extraerContenido().esAceptado());
        }
    }

    @Test
    public void cerrarTransporte_descarga_invalidaContenidoPrestado() throws GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia(bytes("%PDF-1.4\n"))) {
            SolicitudTransporte solicitud = crearSolicitud(obtener(ConsultaOrden.crearDescarga(ORDEN, RESPALDO)));
            byte[] trama = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                    EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
            try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(trama, solicitud))) {
                RespuestaConsultaOrden consulta = obtener(respuesta.obtenerConsultaOrden());
                respuesta.close();
                assertFalse(respuesta.obtenerConsultaOrden().esAceptado());
                assertFalse(consulta.copiarContenido().esAceptado());
            } finally {
                Arrays.fill(trama, (byte) 0);
            }
        }
    }

    private static SolicitudTransporte crearSolicitud(ConsultaOrden consulta) {
        return new SolicitudTransporte(SOLICITUD, consulta.obtenerAccion(), consulta);
    }

    private static void rechazarSolicitud(AccionProtocolo accion, String payload) {
        String trama = "{\"version\":1,\"requestId\":\"" + SOLICITUD + "\",\"action\":\"" + accion.name()
                + "\",\"token\":\"" + TOKEN + "\",\"payload\":" + payload + "}";
        assertFalse(SolicitudTransporte.interpretar(bytes(trama)).esAceptado());
    }

    private static byte[] respuestaPagina(String identificadores) {
        return bytes("{\"version\":1,\"requestId\":\"" + SOLICITUD
                + "\",\"code\":\"OK\",\"payload\":{\"orderIds\":[" + identificadores + "]}}");
    }

    private static OrdenFirmada crearEvidencia(byte[] contenido) throws GeneralSecurityException {
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(RESPALDO.toString(), "application/pdf",
                "prueba.pdf", contenido));
        OrdenCanonica orden = obtener(OrdenCanonica.crear(ORDEN.toString(), OPERADOR.toString(), "operador-1",
                obtener(Monto.crear("12.34")), "MXN", "Beneficiario", "Prueba", Collections.singletonList(descriptor)));
        return obtener(OrdenFirmada.crear(orden, Collections.singletonList(contenido), new byte[256]));
    }

    private static byte[] bytes(String texto) {
        return texto.getBytes(StandardCharsets.UTF_8);
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
