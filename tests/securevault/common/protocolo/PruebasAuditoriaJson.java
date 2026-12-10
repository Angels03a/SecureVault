package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasAuditoriaJson {
    private static final UUID SOLICITUD = UUID.fromString("12345678-1234-1234-1234-123456789abc");
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    @Test
    public void interpretar_auditoriaInicial_acepta() {
        assertTrue(solicitud("{}").esAceptado());
    }

    @Test
    public void interpretar_cursorDuplicado_rechaza() {
        assertFalse(solicitud("{\"cursor\":\"\",\"cursor\":\"\"}").esAceptado());
    }

    @Test
    public void interpretar_limiteArbitrario_rechaza() {
        assertFalse(solicitud("{\"limit\":10000}").esAceptado());
    }

    @Test
    public void interpretar_cursorMalformado_rechaza() {
        assertFalse(solicitud("{\"cursor\":\"a\"}").esAceptado());
    }

    @Test
    public void interpretar_cursorSinProgreso_rechaza() {
        String cursor = ConsultaAuditoria.construirCursor(
                ConsultaAuditoria.construirContenidoCursor(25, 25, new byte[32]), new byte[32]);
        assertFalse(ConsultaAuditoria.interpretar(cursor).esAceptado());
    }

    @Test
    public void interpretar_paginaVacia_acepta() {
        SolicitudTransporte transporte = solicitud("{}").obtenerValor();
        PaginaAuditoria pagina = new PaginaAuditoria(0, 0, "", Collections.<String>emptyList(),
                "VERIFIED_MATHEMATICALLY", "NOT_CONFIGURED", 0, 0);
        assertTrue(PaginaAuditoria.interpretar(pagina.codificar(transporte), transporte).esAceptado());
    }

    @Test
    public void interpretar_secuenciaExportadaImposible_rechaza() {
        SolicitudTransporte transporte = solicitud("{}").obtenerValor();
        PaginaAuditoria pagina = new PaginaAuditoria(0, 0, "", Collections.<String>emptyList(),
                "INDETERMINATE", "VALID", 0, 1);
        assertFalse(PaginaAuditoria.interpretar(pagina.codificar(transporte), transporte).esAceptado());
    }

    @Test
    public void interpretar_estadoAnclajeValidoSinCobertura_rechaza() {
        SolicitudTransporte transporte = solicitud("{}").obtenerValor();
        String evento = "{\"sequence\":1,\"time\":1,\"requestId\":null,\"actorId\":null,\"role\":null,"
                + "\"action\":\"AUDIT\",\"orderId\":null,\"result\":\"OK\",\"reason\":\"PRUEBA\"}";
        PaginaAuditoria pagina = new PaginaAuditoria(1, 1, "", Collections.singletonList(evento),
                "VERIFIED_MATHEMATICALLY", "VALID", 0, 0);

        assertFalse(PaginaAuditoria.interpretar(pagina.codificar(transporte), transporte).esAceptado());
    }

    @Test
    public void interpretar_respuestaDeOtraSolicitud_rechaza() {
        SolicitudTransporte transporte = solicitud("{}").obtenerValor();
        PaginaAuditoria pagina = new PaginaAuditoria(0, 0, "", Collections.<String>emptyList(),
                "VERIFIED_MATHEMATICALLY", "NOT_CONFIGURED", 0, 0);
        SolicitudTransporte otra = new SolicitudTransporte(UUID.randomUUID(),
                ConsultaAuditoria.interpretar("").obtenerValor());

        assertFalse(PaginaAuditoria.interpretar(pagina.codificar(transporte), otra).esAceptado());
    }

    private static ResultadoOperacion<SolicitudTransporte> solicitud(String cargaJson) {
        String cuerpo = "{\"version\":1,\"requestId\":\"" + SOLICITUD + "\",\"action\":\"AUDIT\",\"token\":\""
                + TOKEN + "\",\"payload\":" + cargaJson + "}";
        return SolicitudTransporte.interpretar(cuerpo.getBytes(StandardCharsets.US_ASCII));
    }
}
