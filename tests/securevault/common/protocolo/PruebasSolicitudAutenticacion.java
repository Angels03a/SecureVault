package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasSolicitudAutenticacion {
    private static final String IDENTIFICADOR_SOLICITUD = "00000000-0000-4000-8000-000000000001";
    private static final String IDENTIFICADOR_VERIFICACION = "0123456789abcdef0123456789abcdef";

    @Test
    public void interpretar_loginPayloadAntesDeAccion_conservaCredencial() {
        String payload = "{\"contrasena\":\"prueba\\u00f1\\uD83D\\uDD12\\\\\\\"\",\"usuario\":\"operador_prueba\"}";
        try (SolicitudAutenticacion solicitud = interpretar("LOGIN", payload).obtenerValor()) {
            assertEquals(AccionProtocolo.LOGIN, solicitud.obtenerAccion());
            assertEquals(UUID.fromString(IDENTIFICADOR_SOLICITUD), solicitud.obtenerIdentificadorSolicitud());
            assertEquals("operador_prueba", solicitud.obtenerNombreUsuario());
            char[] caracteres = solicitud.obtenerCredencial().consumir().obtenerValor();
            try {
                assertArrayEquals(new char[]{'p', 'r', 'u', 'e', 'b', 'a', '\u00f1', '\uD83D', '\uDD12', '\\', '"'},
                        caracteres);
                assertFalse(solicitud.obtenerCredencial().consumir().esAceptado());
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
    }

    @Test
    public void interpretar_mfaConCerosIniciales_conservaSeisDigitos() {
        try (SolicitudAutenticacion solicitud = interpretar("MFA_VERIFY", payloadMfa("\"001234\""))
                .obtenerValor()) {
            assertEquals(IDENTIFICADOR_VERIFICACION, solicitud.obtenerIdentificadorVerificacion());
            char[] codigo = solicitud.obtenerCredencial().consumir().obtenerValor();
            try {
                assertArrayEquals(new char[]{'0', '0', '1', '2', '3', '4'}, codigo);
            } finally {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    @Test
    public void interpretar_payloadDuplicadoODesconocido_rechaza() {
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"usuario\":\"def\",\"contrasena\":\"x\"}")
                .esAceptado());
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":\"x\",\"contrase\\u006ea\":\"y\"}")
                .esAceptado());
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":\"x\",\"rol\":\"AUDITOR\"}")
                .esAceptado());
    }

    @Test
    public void interpretar_credencialesConTiposIncorrectos_rechaza() {
        for (String valor : new String[]{"null", "123456", "true", "{}", "[]", "\"\""}) {
            assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":" + valor + "}").esAceptado());
            assertFalse(interpretar("MFA_VERIFY", payloadMfa(valor)).esAceptado());
        }
    }

    @Test
    public void interpretar_mfaConFormatoIncorrecto_rechaza() {
        for (String valor : new String[]{"\"12345\"", "\"1234567\"", "\"12345a\"", "\"１２３４５６\""}) {
            assertFalse(interpretar("MFA_VERIFY", payloadMfa(valor)).esAceptado());
        }
        assertFalse(interpretar("MFA_VERIFY", "{\"challengeId\":\"xyz\",\"totp\":\"123456\"}").esAceptado());
    }

    @Test
    public void interpretar_camposDeOtraAccion_rechaza() {
        assertFalse(interpretar("LOGIN", payloadMfa("\"123456\"")).esAceptado());
        assertFalse(interpretar("MFA_VERIFY", "{\"usuario\":\"abc\",\"contrasena\":\"x\"}").esAceptado());
        assertFalse(interpretar("LOGOUT", "{}").esAceptado());
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\"}").esAceptado());
    }

    @Test
    public void interpretar_credencialExcesivaOUnicodeInvalido_rechaza() {
        char[] excesiva = new char[129];
        Arrays.fill(excesiva, 'x');
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":\"" + new String(excesiva) + "\"}")
                .esAceptado());
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":\"\\uD800\"}").esAceptado());
        assertFalse(interpretar("LOGIN", "{\"usuario\":\"a b\",\"contrasena\":\"x\"}").esAceptado());
    }

    @Test
    public void interpretar_raizDuplicadaOToken_rechaza() {
        String cuerpo = construirCuerpo("LOGIN", "{\"usuario\":\"abc\",\"contrasena\":\"x\"}");
        assertFalse(interpretarCuerpo(cuerpo.substring(0, cuerpo.length() - 1) + ",\"version\":1}").esAceptado());
        assertFalse(interpretarCuerpo(cuerpo.substring(0, cuerpo.length() - 1) + ",\"token\":\"x\"}").esAceptado());
        assertFalse(interpretarCuerpo(cuerpo + "{}").esAceptado());
    }

    @Test
    public void interpretar_tramaExcesivaOUtf8Invalido_rechaza() {
        assertFalse(SolicitudAutenticacion.interpretar(new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL + 1])
                .esAceptado());
        assertFalse(SolicitudAutenticacion.interpretar(new byte[]{(byte) 0xC0, (byte) 0xAF}).esAceptado());
        assertFalse(SolicitudAutenticacion.interpretar(null).esAceptado());
    }

    @Test
    public void interpretarSolicitudTransporte_payloadGenerico_conservaContratoAnterior() {
        byte[] cuerpo = construirCuerpo("LOGIN", "{\"otro\":{\"anidado\":[1,\"x\",true]}}")
                .getBytes(StandardCharsets.UTF_8);
        assertTrue(SolicitudTransporte.interpretar(cuerpo).esAceptado());
        assertFalse(SolicitudAutenticacion.interpretar(cuerpo).esAceptado());
        assertFalse(SolicitudTransporte.interpretar(construirCuerpo("LOGIN", "{\"otro\":{\"x\":1,\"x\":2}}")
                .getBytes(StandardCharsets.UTF_8)).esAceptado());
    }

    private static String payloadMfa(String codigoJson) {
        return "{\"challengeId\":\"" + IDENTIFICADOR_VERIFICACION + "\",\"totp\":" + codigoJson + "}";
    }

    private static String construirCuerpo(String accion, String payload) {
        return "{\"payload\":" + payload + ",\"requestId\":\"" + IDENTIFICADOR_SOLICITUD
                + "\",\"version\":1,\"action\":\"" + accion + "\"}";
    }

    private static ResultadoOperacion<SolicitudAutenticacion> interpretar(String accion, String payload) {
        return interpretarCuerpo(construirCuerpo(accion, payload));
    }

    private static ResultadoOperacion<SolicitudAutenticacion> interpretarCuerpo(String cuerpo) {
        byte[] bytes = cuerpo.getBytes(StandardCharsets.UTF_8);
        ResultadoOperacion<SolicitudAutenticacion> solicitud;
        try {
            solicitud = SolicitudAutenticacion.interpretar(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return solicitud;
    }
}
