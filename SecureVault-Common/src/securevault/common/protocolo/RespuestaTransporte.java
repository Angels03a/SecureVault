package securevault.common.protocolo;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Respuesta canonica correlacionada. El Proxy valida forma, no autenticidad criptografica de JWT. */
public final class RespuestaTransporte implements AutoCloseable {
    private static final String UUID_CANONICO = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final String INICIO_OK = "\\{\"version\":1,\"requestId\":\"(" + UUID_CANONICO
            + ")\",\"code\":\"OK\",\"payload\":\\{";
    private static final Pattern RESPUESTA_LOGIN = Pattern.compile(INICIO_OK
            + "\"challengeId\":\"([0-9a-f]{32})\",\"expiresAt\":([1-9][0-9]{0,11})\\}\\}");
    private static final String FORMATO_JWT = LimitesProtocolo.FORMATO_TOKEN_SESION;
    private static final Pattern TOKEN = Pattern.compile(FORMATO_JWT);
    private static final Pattern RESPUESTA_MFA = Pattern.compile(INICIO_OK
            + "\"token\":\"(" + FORMATO_JWT + ")\"\\}\\}");
    private static final Pattern RESPUESTA_ORDEN = Pattern.compile(INICIO_OK
            + "\"orderId\":\"(" + UUID_CANONICO + ")\"\\}\\}");
    private final CodigoRespuesta codigo;
    private final UUID identificadorOrden;
    private final String identificadorVerificacion;
    private final long venceUtc;
    private final CredencialLecturaUnica tokenSesion;
    private RespuestaConsultaOrden consultaOrden;

    private RespuestaTransporte(CodigoRespuesta codigo, String identificadorVerificacion, long venceUtc,
            char[] token) {
        this(codigo, identificadorVerificacion, venceUtc, token, null);
    }

    private RespuestaTransporte(CodigoRespuesta codigo, String identificadorVerificacion, long venceUtc,
            char[] token, UUID identificadorOrden) {
        this(codigo, identificadorVerificacion, venceUtc, token, identificadorOrden, null);
    }

    private RespuestaTransporte(CodigoRespuesta codigo, String identificadorVerificacion, long venceUtc,
            char[] token, UUID identificadorOrden, RespuestaConsultaOrden consultaOrden) {
        this.codigo = codigo;
        this.consultaOrden = consultaOrden;
        this.identificadorOrden = identificadorOrden;
        this.identificadorVerificacion = identificadorVerificacion;
        this.venceUtc = venceUtc;
        if (token != null) {
            tokenSesion = new CredencialLecturaUnica(token);
        } else {
            tokenSesion = null;
        }
    }

    public CodigoRespuesta obtenerCodigo() {
        return codigo;
    }

    /** La respuesta conserva la propiedad del contenido consultado hasta close. */
    public ResultadoOperacion<RespuestaConsultaOrden> obtenerConsultaOrden() {
        ResultadoOperacion<RespuestaConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (consultaOrden != null) {
            consulta = ResultadoOperacion.aceptado(consultaOrden);
        }
        return consulta;
    }

    public ResultadoOperacion<UUID> obtenerIdentificadorOrden() {
        ResultadoOperacion<UUID> orden = ResultadoOperacion.rechazado();
        if (identificadorOrden != null) {
            orden = ResultadoOperacion.aceptado(identificadorOrden);
        }
        return orden;
    }

    public ResultadoOperacion<String> obtenerIdentificadorVerificacion() {
        ResultadoOperacion<String> verificacion = ResultadoOperacion.rechazado();
        if (identificadorVerificacion != null) {
            verificacion = ResultadoOperacion.aceptado(identificadorVerificacion);
        }
        return verificacion;
    }

    public ResultadoOperacion<Long> obtenerVenceVerificacionUtc() {
        ResultadoOperacion<Long> vigencia = ResultadoOperacion.rechazado();
        if (identificadorVerificacion != null) {
            vigencia = ResultadoOperacion.aceptado(venceUtc);
        }
        return vigencia;
    }

    /** El consumidor debe borrar los caracteres transferidos; el codigo OK por si solo no acredita una sesion. */
    public ResultadoOperacion<char[]> consumirTokenSesion() {
        ResultadoOperacion<char[]> token = ResultadoOperacion.rechazado();
        if (tokenSesion != null) {
            token = tokenSesion.consumir();
        }
        return token;
    }

    @Override
    public void close() {
        if (tokenSesion != null) {
            tokenSesion.close();
        }
        if (consultaOrden != null) {
            consultaOrden.close();
            consultaOrden = null;
        }
    }

    public static byte[] crearVerificacion(SolicitudTransporte solicitud, String identificador, long venceUtc) {
        if (solicitud.obtenerAccion() != AccionProtocolo.LOGIN || identificador == null
                || !identificador.matches("[0-9a-f]{32}") || venceUtc <= 0 || venceUtc > 253402300799L) {
            throw new IllegalArgumentException("Verificacion de acceso invalida");
        }
        return (crearInicio(solicitud) + "\"challengeId\":\"" + identificador + "\",\"expiresAt\":"
                + venceUtc + "}}").getBytes(StandardCharsets.US_ASCII);
    }

    public static byte[] crearSesion(SolicitudTransporte solicitud, String token) {
        if (solicitud.obtenerAccion() != AccionProtocolo.MFA_VERIFY || token == null
                || !TOKEN.matcher(token).matches()) {
            throw new IllegalArgumentException("Token de sesion invalido");
        }
        byte[] prefijo = (crearInicio(solicitud) + "\"token\":\"").getBytes(StandardCharsets.US_ASCII);
        byte[] contenido = new byte[prefijo.length + token.length() + 3];
        System.arraycopy(prefijo, 0, contenido, 0, prefijo.length);
        for (int indice = 0; indice < token.length(); indice++) {
            contenido[prefijo.length + indice] = (byte) token.charAt(indice);
        }
        contenido[contenido.length - 3] = '"';
        contenido[contenido.length - 2] = '}';
        contenido[contenido.length - 1] = '}';
        return contenido;
    }

    /** Solo Core debe confirmar el cierre despues del commit de revocacion. */
    public static byte[] crearCierreSesion(SolicitudTransporte solicitud) {
        if (solicitud.obtenerAccion() != AccionProtocolo.LOGOUT) {
            throw new IllegalArgumentException("Accion de cierre de sesion requerida");
        }
        return ("{\"version\":1,\"requestId\":\"" + solicitud.obtenerIdentificadorSolicitud()
                + "\",\"code\":\"OK\"}").getBytes(StandardCharsets.US_ASCII);
    }

    /** Confirmacion minima, solo despues del commit financiero. */
    public static byte[] crearOrdenConfirmada(SolicitudTransporte solicitud, UUID orden) {
        if (solicitud.obtenerAccion() != AccionProtocolo.CREATE_ORDER || orden == null) {
            throw new IllegalArgumentException("Confirmacion de orden invalida");
        }
        return (crearInicio(solicitud) + "\"orderId\":\"" + orden + "\"}}").getBytes(StandardCharsets.US_ASCII);
    }

    static String crearInicio(SolicitudTransporte solicitud) {
        return "{\"version\":1,\"requestId\":\"" + solicitud.obtenerIdentificadorSolicitud()
                + "\",\"code\":\"OK\",\"payload\":{";
    }

    /** Formato cerrado y correlacionado; solo una descarga validada permite un cuerpo mayor. */
    public static ResultadoOperacion<RespuestaTransporte> interpretar(byte[] respuesta, SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        if (solicitud != null && respuesta != null && respuesta.length <= solicitud.obtenerLimiteRespuesta()) {
            interpretada = interpretarRechazo(respuesta, solicitud);
            if (!interpretada.esAceptado()) {
                interpretada = interpretarAceptacion(respuesta, solicitud);
            }
        }
        return interpretada;
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarAceptacion(byte[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        if (solicitud.obtenerAccion() == AccionProtocolo.LOGOUT
                && Arrays.equals(respuesta, crearCierreSesion(solicitud))) {
            interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK, null, 0, null));
        } else if (solicitud.obtenerAccion().esConsultaOrden()) {
            ResultadoOperacion<RespuestaConsultaOrden> consulta = RespuestaConsultaOrden.interpretar(respuesta,
                    solicitud);
            if (consulta.esAceptado()) {
                interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK, null, 0,
                        null, null, consulta.obtenerValor()));
            }
        } else if (permiteRespuestaConPayload(solicitud.obtenerAccion())) {
            ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(respuesta);
            if (lectura.esAceptado()) {
                char[] caracteres = lectura.obtenerValor();
                try {
                    interpretada = interpretarExito(caracteres, solicitud);
                } finally {
                    Arrays.fill(caracteres, '\0');
                }
            }
        }
        return interpretada;
    }

    private static boolean permiteRespuestaConPayload(AccionProtocolo accion) {
        return !accion.requiereToken() || accion == AccionProtocolo.CREATE_ORDER;
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarRechazo(byte[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        for (CodigoRespuesta codigo : CodigoRespuesta.values()) {
            if (esRechazoPermitido(codigo, solicitud)
                    && Arrays.equals(respuesta, solicitud.crearRespuestaRechazo(codigo))) {
                interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(codigo, null, 0, null));
            }
        }
        return interpretada;
    }

    private static boolean esRechazoPermitido(CodigoRespuesta codigo, SolicitudTransporte solicitud) {
        boolean permitido = codigo == CodigoRespuesta.UNAVAILABLE || codigo == CodigoRespuesta.INVALID_REQUEST
                || codigo == CodigoRespuesta.UNAUTHENTICATED;
        if (solicitud.obtenerAccion().requiereToken()) {
            permitido = permitido || codigo == CodigoRespuesta.FORBIDDEN;
            if (solicitud.obtenerAccion() == AccionProtocolo.CREATE_ORDER) {
                permitido = permitido || codigo == CodigoRespuesta.CONFLICT;
            }
        } else {
            permitido = permitido || codigo == CodigoRespuesta.RATE_LIMITED;
        }
        return permitido;
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarExito(char[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        if (solicitud.obtenerAccion() == AccionProtocolo.LOGIN) {
            Matcher verificacion = RESPUESTA_LOGIN.matcher(CharBuffer.wrap(respuesta));
            if (coincideSolicitud(verificacion, solicitud)) {
                long vence = Long.parseLong(verificacion.group(3));
                if (vence <= 253402300799L) {
                    interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK,
                            verificacion.group(2), vence, null));
                }
            }
        } else if (solicitud.obtenerAccion() == AccionProtocolo.CREATE_ORDER) {
            Matcher orden = RESPUESTA_ORDEN.matcher(CharBuffer.wrap(respuesta));
            if (coincideSolicitud(orden, solicitud)) {
                interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK, null, 0,
                        null, UUID.fromString(orden.group(2))));
            }
        } else if (solicitud.obtenerAccion() == AccionProtocolo.MFA_VERIFY) {
            Matcher sesion = RESPUESTA_MFA.matcher(CharBuffer.wrap(respuesta));
            if (coincideSolicitud(sesion, solicitud)) {
                char[] token = Arrays.copyOfRange(respuesta, sesion.start(2), sesion.end(2));
                interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK, null, 0, token));
            }
        }
        return interpretada;
    }

    private static boolean coincideSolicitud(Matcher respuesta, SolicitudTransporte solicitud) {
        return respuesta.matches() && solicitud.obtenerIdentificadorSolicitud().toString().equals(respuesta.group(1));
    }
}
