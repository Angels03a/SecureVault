package securevault.common.protocolo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.seguridad.FirmaDigital;

public final class PruebasDecisionProtocolo {
    private static final UUID ORDEN = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID SUPERVISOR = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final UUID SESION = UUID.fromString("00000000-0000-4000-8000-000000000003");
    private static final UUID PETICION = UUID.fromString("00000000-0000-4000-8000-000000000004");
    private static final String DESAFIO = "0123456789abcdef0123456789abcdef";
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    @Test
    public void interpretar_canonicaExacta_conservaBytes() throws IOException, GeneralSecurityException {
        byte[] bytes = decision(DecisionCanonica.Decision.AUTORIZADA).obtenerBytesCanonicos();
        assertArrayEquals(bytes, obtener(DecisionCanonica.interpretar(bytes)).obtenerBytesCanonicos());
    }

    @Test
    public void interpretar_canonicaTruncada_rechaza() throws IOException, GeneralSecurityException {
        byte[] bytes = decision(DecisionCanonica.Decision.AUTORIZADA).obtenerBytesCanonicos();
        assertFalse(DecisionCanonica.interpretar(Arrays.copyOf(bytes, bytes.length - 1)).esAceptado());
    }

    @Test
    public void interpretar_canonicaConBytesAdicionales_rechaza() throws IOException, GeneralSecurityException {
        byte[] bytes = decision(DecisionCanonica.Decision.AUTORIZADA).obtenerBytesCanonicos();
        assertFalse(DecisionCanonica.interpretar(Arrays.copyOf(bytes, bytes.length + 1)).esAceptado());
    }

    @Test
    public void interpretar_versionCero_rechaza() throws IOException, GeneralSecurityException {
        byte[] bytes = decision(DecisionCanonica.Decision.AUTORIZADA).obtenerBytesCanonicos();
        bytes[bytes.length - 1] = 0;
        assertFalse(DecisionCanonica.interpretar(bytes).esAceptado());
    }

    @Test
    public void coincideEvidencia_firmaOriginalAlterada_rechaza() throws GeneralSecurityException {
        DecisionCanonica canonica = decision(DecisionCanonica.Decision.AUTORIZADA);
        byte[] firma = new byte[256];
        assertTrue(canonica.coincideEvidencia(new byte[32], firma));
        firma[0] = 1;
        assertFalse(canonica.coincideEvidencia(new byte[32], firma));
    }

    @Test
    public void verificar_decisionAlterada_rechazaFirmaRsa() throws IOException, GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair claves = generador.generateKeyPair();
        byte[] original = decision(DecisionCanonica.Decision.AUTORIZADA).obtenerBytesCanonicos();
        byte[] firma = obtener(FirmaDigital.firmar(claves.getPrivate(), original));
        assertTrue(FirmaDigital.verificar(claves.getPublic(), original, firma));
        byte[] modificada = decision(DecisionCanonica.Decision.RECHAZADA).obtenerBytesCanonicos();
        assertFalse(FirmaDigital.verificar(claves.getPublic(), modificada, firma));
    }

    @Test
    public void calcularDigest_mismaEvidencia_conservaIntencion() throws IOException, GeneralSecurityException {
        DecisionFirmada firmada = evidencia();
        assertArrayEquals(firmada.calcularDigestIntencion(), evidencia().calcularDigestIntencion());
    }

    @Test
    public void calcularDigest_firmaDistinta_cambiaIntencion() throws IOException, GeneralSecurityException {
        byte[] firma = new byte[256];
        firma[0] = 1;
        DecisionFirmada alterada = obtener(DecisionFirmada.crear(evidencia().obtenerDecision(), firma));
        assertFalse(Arrays.equals(evidencia().calcularDigestIntencion(), alterada.calcularDigestIntencion()));
    }

    @Test
    public void crearResolucion_tramaValida_transfiereOtpUnaVez() throws IOException, GeneralSecurityException {
        char[] codigo = {'1','2','3','4','5','6'};
        byte[] trama = obtener(SolicitudSesion.crearResolucion(PETICION, evidencia(), credencial(),
                new CredencialLecturaUnica(codigo)));
        try (SolicitudSesion solicitud = obtener(SolicitudSesion.interpretar(trama))) {
            assertEquals(AccionProtocolo.RESOLVE_ORDER, solicitud.obtenerTransporte().obtenerAccion());
            assertTrue(obtener(SolicitudTransporte.interpretar(trama)).coincideCon(solicitud.obtenerTransporte()));
            assertArrayEquals(new char[6], codigo);
            CredencialLecturaUnica otp = obtener(solicitud.obtenerCodigoDecision());
            char[] recibido = obtener(otp.consumir());
            try {
                assertArrayEquals(new char[]{'1','2','3','4','5','6'}, recibido);
                assertFalse(otp.consumir().esAceptado());
            } finally {
                Arrays.fill(recibido, '\0');
            }
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    @Test
    public void crearResolucion_otpNoNumerico_rechaza() throws IOException, GeneralSecurityException {
        assertFalse(SolicitudSesion.crearResolucion(PETICION, evidencia(), credencial(),
                new CredencialLecturaUnica("12a456".toCharArray())).esAceptado());
    }

    @Test
    public void interpretar_desafioConCampoAjeno_rechaza() {
        rechazarDesafio("\"rol\":\"SUPERVISOR\",");
    }

    @Test
    public void interpretar_desafioConDuplicado_rechaza() {
        rechazarDesafio("\"orderId\":\"" + ORDEN + "\",");
    }

    @Test
    public void interpretar_desafioSinHash_rechaza() {
        String cuerpo = prefijo() + "{\"orderId\":\"" + ORDEN + "\",\"decision\":\"AUTORIZADA\"}}";
        assertFalse(SolicitudTransporte.interpretar(cuerpo.getBytes(StandardCharsets.US_ASCII)).esAceptado());
    }

    @Test
    public void interpretar_desafioCorrelacionado_acepta() {
        SolicitudTransporte transporte = transporteDesafio();
        DesafioDecision desafio = obtener(DesafioDecision.crear(DESAFIO, SESION, 1, 1234567890L));
        byte[] respuesta = RespuestaTransporte.crearDesafioDecision(transporte, desafio);
        try (RespuestaTransporte recibida = obtener(RespuestaTransporte.interpretar(respuesta, transporte))) {
            assertEquals(CodigoRespuesta.OK, recibida.obtenerCodigo());
            assertEquals(DESAFIO, obtener(recibida.obtenerDesafioDecision()).obtenerIdentificador());
        }
    }

    @Test
    public void interpretar_desafioConOtraSolicitud_rechaza() {
        SolicitudTransporte transporte = transporteDesafio();
        DesafioDecision desafio = obtener(DesafioDecision.crear(DESAFIO, SESION, 1, 1234567890L));
        String respuesta = new String(RespuestaTransporte.crearDesafioDecision(transporte, desafio),
                StandardCharsets.US_ASCII).replace(PETICION.toString(), UUID.randomUUID().toString());
        assertFalse(RespuestaTransporte.interpretar(respuesta.getBytes(StandardCharsets.US_ASCII), transporte)
                .esAceptado());
    }

    @Test
    public void interpretar_confirmacionResolucion_correlacionaEstado() throws IOException, GeneralSecurityException {
        byte[] trama = obtener(SolicitudSesion.crearResolucion(PETICION, evidencia(), credencial(),
                new CredencialLecturaUnica("123456".toCharArray())));
        try {
            SolicitudTransporte solicitud = obtener(SolicitudTransporte.interpretar(trama));
            byte[] confirmada = RespuestaTransporte.crearResolucionConfirmada(solicitud);
            try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(confirmada, solicitud))) {
                assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            }
            String alterada = new String(confirmada, StandardCharsets.US_ASCII).replace("AUTORIZADA", "RECHAZADA");
            assertFalse(RespuestaTransporte.interpretar(alterada.getBytes(StandardCharsets.US_ASCII), solicitud)
                    .esAceptado());
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    @Test
    public void interpretar_limiteDesafio_aceptaRechazoExplicito() {
        SolicitudTransporte solicitud = transporteDesafio();
        try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(
                solicitud.crearRespuestaRechazo(CodigoRespuesta.RATE_LIMITED), solicitud))) {
            assertEquals(CodigoRespuesta.RATE_LIMITED, respuesta.obtenerCodigo());
        }
    }

    private static DecisionCanonica decision(DecisionCanonica.Decision estado) throws GeneralSecurityException {
        return obtener(DecisionCanonica.crear(ORDEN.toString(), new byte[32], new byte[256],
                SUPERVISOR.toString(), "supervisor-1", estado, SESION.toString(), DESAFIO, 1));
    }

    private static DecisionFirmada evidencia() throws GeneralSecurityException {
        return obtener(DecisionFirmada.crear(decision(DecisionCanonica.Decision.AUTORIZADA), new byte[256]));
    }

    private static CredencialLecturaUnica credencial() {
        return new CredencialLecturaUnica(TOKEN.toCharArray());
    }

    private static SolicitudTransporte transporteDesafio() {
        SolicitudDecision contexto = obtener(SolicitudDecision.crearDesafio(ORDEN, new byte[32],
                DecisionCanonica.Decision.AUTORIZADA));
        byte[] trama = obtener(SolicitudSesion.crearDesafio(PETICION, contexto, credencial()));
        try {
            return obtener(SolicitudTransporte.interpretar(trama));
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    private static String prefijo() {
        return "{\"version\":1,\"requestId\":\"" + PETICION + "\",\"action\":\"DECISION_CHALLENGE\",\"token\":\""
                + TOKEN + "\",\"payload\":";
    }

    private static void rechazarDesafio(String adicional) {
        String cuerpo = prefijo() + "{" + adicional + "\"orderId\":\"" + ORDEN + "\",\"orderHash\":\""
                + java.util.Base64.getEncoder().encodeToString(new byte[32]) + "\",\"decision\":\"AUTORIZADA\"}}";
        assertFalse(SolicitudTransporte.interpretar(cuerpo.getBytes(StandardCharsets.US_ASCII)).esAceptado());
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
