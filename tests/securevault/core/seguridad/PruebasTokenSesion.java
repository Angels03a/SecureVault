package securevault.core.seguridad;

import com.auth0.jwt.algorithms.Algorithm;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import org.junit.After;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public final class PruebasTokenSesion {
    private static final long INSTANTE = 1800000000L;
    private static final String ENCABEZADO = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    private final UUID usuario = UUID.randomUUID();
    private final UUID sesion = UUID.randomUUID();
    private final byte[] clave = generarClave();
    private final ServicioTokenSesion servicio = crearServicio(clave, INSTANTE);

    @After
    public void limpiar() {
        Arrays.fill(clave, (byte) 0);
    }

    @Test
    public void emitir_usuarioConfirmado_identidadYVigencia() {
        String token = servicio.emitir(usuario);
        IdentidadSesion identidad = servicio.validar(token).obtenerValor();
        assertEquals(usuario, identidad.obtenerIdentificadorUsuario());
        assertEquals(INSTANTE + 600, identidad.obtenerVenceUtc());
        assertNotEquals(identidad.obtenerIdentificadorSesion(), servicio.validar(servicio.emitir(usuario))
                .obtenerValor().obtenerIdentificadorSesion());
    }

    @Test
    public void validar_otraClave_rechaza() {
        byte[] diferente = generarClave();
        try {
            assertFalse(crearServicio(diferente, INSTANTE).validar(servicio.emitir(usuario)).esAceptado());
        } finally {
            Arrays.fill(diferente, (byte) 0);
        }
    }

    @Test
    public void validar_macAlterado_rechaza() {
        String token = servicio.emitir(usuario);
        int posicion = token.lastIndexOf('.') + 1;
        char reemplazo = 'A';
        if (token.charAt(posicion) == reemplazo) {
            reemplazo = 'B';
        }
        assertFalse(servicio.validar(token.substring(0, posicion) + reemplazo + token.substring(posicion + 1))
                .esAceptado());
    }

    @Test
    public void validar_algoritmoYEncabezadoNoPermitidos_rechaza() {
        String contenido = crearContenido();
        rechazar("{\"alg\":\"HS384\",\"typ\":\"JWT\"}", contenido);
        rechazar("{\"alg\":\"none\",\"typ\":\"JWT\"}", contenido);
        rechazar("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"externo\"}", contenido);
        rechazar("{\"alg\":\"HS256\",\"alg\":\"HS256\",\"typ\":\"JWT\"}", contenido);
    }

    @Test
    public void validar_claimDuplicado_rechazaAunConMacValido() {
        rechazar(ENCABEZADO, crearContenido().replace("\"iss\":", "\"iss\":\"otro\",\"iss\":"));
        rechazar(ENCABEZADO, crearContenido().replace("\"sub\":", "\"sub\":\"otro\",\"sub\":"));
    }

    @Test
    public void validar_emisorAudienciaYUuidIncorrectos_rechaza() {
        rechazar(ENCABEZADO, crearContenido().replace("securevault-core", "otro"));
        rechazar(ENCABEZADO, crearContenido().replace("securevault-client", "otro"));
        rechazar(ENCABEZADO, crearContenido().replace(usuario.toString(), "usuario"));
        rechazar(ENCABEZADO, crearContenido().replace(sesion.toString(), "sesion"));
    }

    @Test
    public void validar_claimAusenteExtraOTipoIncorrecto_rechaza() {
        String contenido = crearContenido();
        rechazar(ENCABEZADO, contenido.replace(",\"exp\":" + (INSTANTE + 600), ""));
        rechazar(ENCABEZADO, contenido.substring(0, contenido.length() - 1) + ",\"rol\":\"AUDITOR\"}");
        rechazar(ENCABEZADO, contenido.replace("\"iat\":" + INSTANTE, "\"iat\":\"" + INSTANTE + "\""));
        rechazar(ENCABEZADO, contenido.replace("\"aud\":\"securevault-client\"",
                "\"aud\":[\"securevault-client\"]"));
    }

    @Test
    public void validar_fechasDesbordadasOIncoherentes_rechaza() {
        String contenido = crearContenido();
        rechazar(ENCABEZADO, contenido.replace("\"exp\":" + (INSTANTE + 600), "\"exp\":9223372036854775808"));
        rechazar(ENCABEZADO, contenido.replace("\"exp\":" + (INSTANTE + 600), "\"exp\":-1"));
        rechazar(ENCABEZADO, contenido.replace("\"nbf\":" + INSTANTE, "\"nbf\":" + (INSTANTE + 1)));
        rechazar(ENCABEZADO, contenido.replace("\"exp\":" + (INSTANTE + 600), "\"exp\":" + (INSTANTE + 601)));
    }

    @Test
    public void validar_expiracionYTolerancia_respetaPolitica() {
        String token = servicio.emitir(usuario);
        assertTrue(crearServicio(clave, INSTANTE + 629).validar(token).esAceptado());
        assertFalse(crearServicio(clave, INSTANTE + 631).validar(token).esAceptado());
    }

    @Test
    public void validar_vigenciaFutura_respetaTolerancia() {
        String token = servicio.emitir(usuario);
        assertTrue(crearServicio(clave, INSTANTE - 29).validar(token).esAceptado());
        assertFalse(crearServicio(clave, INSTANTE - 31).validar(token).esAceptado());
    }

    @Test
    public void validar_formatoInvalidoOJsonSobrante_rechaza() {
        String token = servicio.emitir(usuario);
        assertFalse(servicio.validar(null).esAceptado());
        assertFalse(servicio.validar(token + "=").esAceptado());
        assertFalse(servicio.validar(token + ".extra").esAceptado());
        rechazar(ENCABEZADO, crearContenido() + "{}");
    }

    @Test
    public void validar_vectorCanonicoFirmado_acepta() {
        assertTrue(servicio.validar(firmar(ENCABEZADO, crearContenido())).esAceptado());
    }

    private static ServicioTokenSesion crearServicio(byte[] clave, long instante) {
        return new ServicioTokenSesion(clave, Clock.fixed(Instant.ofEpochSecond(instante), ZoneOffset.UTC));
    }

    private static byte[] generarClave() {
        byte[] clave = new byte[32];
        new SecureRandom().nextBytes(clave);
        return clave;
    }

    private String crearContenido() {
        return "{\"iss\":\"securevault-core\",\"aud\":\"securevault-client\",\"sub\":\"" + usuario
                + "\",\"jti\":\"" + sesion + "\",\"iat\":" + INSTANTE + ",\"nbf\":" + INSTANTE
                + ",\"exp\":" + (INSTANTE + 600) + "}";
    }

    private void rechazar(String encabezado, String contenido) {
        assertFalse(servicio.validar(firmar(encabezado, contenido)).esAceptado());
    }

    /** Vectores de prueba firmados mediante la biblioteca, incluidos JSON duplicados sin normalizarlos. */
    private String firmar(String encabezado, String contenido) {
        Base64.Encoder codificador = Base64.getUrlEncoder().withoutPadding();
        String prefijo = codificador.encodeToString(encabezado.getBytes(StandardCharsets.US_ASCII)) + "."
                + codificador.encodeToString(contenido.getBytes(StandardCharsets.US_ASCII));
        byte[] firma = Algorithm.HMAC256(clave).sign(prefijo.getBytes(StandardCharsets.US_ASCII));
        String token;
        try {
            token = prefijo + "." + codificador.encodeToString(firma);
        } finally {
            Arrays.fill(firma, (byte) 0);
        }
        return token;
    }
}
