package securevault.core.seguridad;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.regex.Pattern;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoOperacion;

/** Emision y verificacion JWT HS256 en Core. La autorizacion requiere consulta independiente a MySQL. */
public final class ServicioTokenSesion {
    private static final String EMISOR = "securevault-core";
    private static final String AUDIENCIA = "securevault-client";
    private static final long VIGENCIA_SEGUNDOS = 600;
    private static final long TOLERANCIA_SEGUNDOS = 30;
    private static final long ULTIMO_SEGUNDO_ADMITIDO = 253402300799L;
    private static final Pattern FORMATO_TOKEN = Pattern.compile(LimitesProtocolo.FORMATO_TOKEN_SESION);
    private static final Pattern FORMATO_UUID = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private final Algorithm algoritmo;
    private final JWTVerifier verificador;
    private final Clock reloj;
    private final ObjectMapper lector;

    public ServicioTokenSesion(byte[] clave, Clock reloj) {
        if (clave == null || clave.length < 32 || clave.length > 64 || reloj == null) {
            throw new IllegalArgumentException("Configuracion de clave JWT invalida");
        }
        this.reloj = reloj;
        algoritmo = Algorithm.HMAC256(clave);
        JWTVerifier.BaseVerification politica = (JWTVerifier.BaseVerification) JWT.require(algoritmo);
        politica.withIssuer(EMISOR).withAudience(AUDIENCIA).withClaimPresence("sub").withClaimPresence("jti")
                .withClaimPresence("iat").withClaimPresence("nbf").withClaimPresence("exp")
                .acceptLeeway(TOLERANCIA_SEGUNDOS);
        verificador = politica.build(reloj);
        JsonFactory fabrica = JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(4).maxStringLength(512)
                        .maxNumberLength(20).build()).build();
        lector = new ObjectMapper(fabrica).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    }

    public static ServicioTokenSesion cargar(Clock reloj) {
        byte[] clave = cargarClaveConfigurada();
        ServicioTokenSesion servicio;
        try {
            servicio = new ServicioTokenSesion(clave, reloj);
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
        return servicio;
    }

    /** No cambia los claims JWT. La version del registro determina la clave usada por el Core financiero. */
    public static ServicioTokenSesion cargarParaRegistro(Clock reloj, RegistroClavesFirma registro)
            throws IOException, GeneralSecurityException {
        byte[] secreto = cargarClaveConfigurada();
        ServicioTokenSesion servicio;
        try {
            byte[] clave = registro.derivarClaveSesion(secreto);
            try {
                servicio = new ServicioTokenSesion(clave, reloj);
            } finally {
                Arrays.fill(clave, (byte) 0);
            }
        } finally {
            Arrays.fill(secreto, (byte) 0);
        }
        return servicio;
    }

    private static byte[] cargarClaveConfigurada() {
        byte[] clave;
        try {
            String valor = ConfiguracionEntorno.obtenerValorObligatorio("SV_JWT_KEY_BASE64");
            if (valor.length() > 88) {
                throw new ExcepcionConfiguracionInvalida("Longitud de clave JWT invalida");
            }
            clave = Base64.getDecoder().decode(valor);
        } catch (IllegalArgumentException excepcion) {
            ExcepcionConfiguracionInvalida fallo = new ExcepcionConfiguracionInvalida("Clave JWT Base64 invalida");
            fallo.initCause(excepcion);
            throw fallo;
        }
        if (clave.length < 32 || clave.length > 64) {
            Arrays.fill(clave, (byte) 0);
            throw new ExcepcionConfiguracionInvalida("Longitud de clave JWT invalida");
        }
        return clave;
    }

    /** Solo invocar despues del commit de autenticacion humana. La API JWT requiere String. */
    public String emitir(UUID identificadorUsuario) {
        long ahora = reloj.instant().getEpochSecond();
        if (identificadorUsuario == null || ahora < 0 || ahora > ULTIMO_SEGUNDO_ADMITIDO - VIGENCIA_SEGUNDOS) {
            throw new IllegalArgumentException("Identidad o reloj de sesion invalido");
        }
        Instant instante = Instant.ofEpochSecond(ahora);
        return JWT.create().withIssuer(EMISOR).withAudience(AUDIENCIA).withSubject(identificadorUsuario.toString())
                .withJWTId(UUID.randomUUID().toString()).withIssuedAt(instante).withNotBefore(instante)
                .withExpiresAt(instante.plusSeconds(VIGENCIA_SEGUNDOS)).sign(algoritmo);
    }

    public ResultadoOperacion<IdentidadSesion> validar(String tokenSesion) {
        ResultadoOperacion<IdentidadSesion> identidad = ResultadoOperacion.rechazado();
        if (tokenSesion != null && tokenSesion.length() <= LimitesProtocolo.MAX_CARACTERES_TOKEN_SESION
                && FORMATO_TOKEN.matcher(tokenSesion).matches()) {
            try {
                String[] segmentos = tokenSesion.split("\\.", -1);
                JsonNode encabezado = leerJson(segmentos[0]);
                JsonNode contenido = leerJson(segmentos[1]);
                if (esEncabezadoValido(encabezado) && esContenidoValido(contenido)
                        && esFirmaCanonica(segmentos[2])) {
                    verificador.verify(tokenSesion);
                    identidad = ResultadoOperacion.aceptado(new IdentidadSesion(
                            UUID.fromString(contenido.get("sub").textValue()),
                            UUID.fromString(contenido.get("jti").textValue()), contenido.get("exp").longValue()));
                }
            } catch (JWTVerificationException | IllegalArgumentException | IOException excepcion) {
                // Entrada hostil o invalida: rechazo normal, sin registrar token ni mensajes de la biblioteca.
                identidad = ResultadoOperacion.rechazado();
            }
        }
        return identidad;
    }

    /** Revalida el vencimiento de una identidad ya autenticada con la misma tolerancia del JWT. */
    public boolean estaVigente(IdentidadSesion identidad) {
        long ahora = reloj.instant().getEpochSecond();
        return identidad != null && ahora >= 0 && ahora < identidad.obtenerVenceUtc() + TOLERANCIA_SEGUNDOS;
    }

    private JsonNode leerJson(String segmento) throws IOException {
        byte[] contenido = Base64.getUrlDecoder().decode(segmento);
        JsonNode documento = null;
        try {
            boolean esAscii = true;
            for (byte caracter : contenido) {
                esAscii = esAscii && caracter > 0;
            }
            if (esAscii && Base64.getUrlEncoder().withoutPadding().encodeToString(contenido).equals(segmento)) {
                documento = lector.readTree(contenido);
            }
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
        return documento;
    }

    private static boolean esFirmaCanonica(String segmento) {
        byte[] firma = Base64.getUrlDecoder().decode(segmento);
        boolean esCanonica;
        try {
            esCanonica = firma.length == 32
                    && Base64.getUrlEncoder().withoutPadding().encodeToString(firma).equals(segmento);
        } finally {
            Arrays.fill(firma, (byte) 0);
        }
        return esCanonica;
    }

    private static boolean esEncabezadoValido(JsonNode encabezado) {
        return encabezado != null && encabezado.isObject() && encabezado.size() == 2
                && "HS256".equals(encabezado.path("alg").textValue())
                && "JWT".equals(encabezado.path("typ").textValue());
    }

    private static boolean esContenidoValido(JsonNode contenido) {
        return contenido != null && contenido.isObject() && contenido.size() == 7
                && EMISOR.equals(contenido.path("iss").textValue())
                && AUDIENCIA.equals(contenido.path("aud").textValue())
                && esUuidValido(contenido.path("sub")) && esUuidValido(contenido.path("jti"))
                && sonFechasValidas(contenido);
    }

    private static boolean esUuidValido(JsonNode valor) {
        return valor.isTextual() && FORMATO_UUID.matcher(valor.textValue()).matches();
    }

    private static boolean esFechaValida(JsonNode valor) {
        return valor.isIntegralNumber() && valor.canConvertToLong() && valor.longValue() >= 0
                && valor.longValue() <= ULTIMO_SEGUNDO_ADMITIDO;
    }

    private static boolean sonFechasValidas(JsonNode contenido) {
        JsonNode emision = contenido.path("iat");
        JsonNode inicio = contenido.path("nbf");
        JsonNode vencimiento = contenido.path("exp");
        return esFechaValida(emision) && esFechaValida(inicio) && esFechaValida(vencimiento)
                && emision.longValue() == inicio.longValue()
                && vencimiento.longValue() - emision.longValue() == VIGENCIA_SEGUNDOS;
    }
}
