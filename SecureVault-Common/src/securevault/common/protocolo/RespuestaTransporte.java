package securevault.common.protocolo;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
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
            + "\"token\":\"(" + FORMATO_JWT + ")\""
            + "(?:,\"userId\":\"(" + UUID_CANONICO + ")\",\"role\":\"(OPERADOR|SUPERVISOR|AUDITOR)\","
            + "\"expiresAt\":([1-9][0-9]{0,11}))?\\}\\}");
    private static final Pattern RESPUESTA_ORDEN = Pattern.compile(INICIO_OK
            + "\"orderId\":\"(" + UUID_CANONICO + ")\"\\}\\}");
    private static final Pattern RESPUESTA_DESAFIO = Pattern.compile(INICIO_OK
            + "\"orderId\":\"(" + UUID_CANONICO + ")\",\"orderHash\":\"([A-Za-z0-9+/]{43}=)\","
            + "\"decision\":\"(AUTORIZADA|RECHAZADA)\",\"orderVersion\":([1-9][0-9]{0,9}),"
            + "\"sessionId\":\"(" + UUID_CANONICO + ")\",\"challengeId\":\"([0-9a-f]{32})\","
            + "\"expiresAt\":([1-9][0-9]{0,11})\\}\\}");
    private final CodigoRespuesta codigo;
    private final UUID identificadorOrden;
    private final String identificadorVerificacion;
    private final long venceUtc;
    private final CredencialLecturaUnica tokenSesion;
    private RespuestaConsultaOrden consultaOrden;
    private DesafioDecision desafioDecision;
    private PaginaAuditoria paginaAuditoria;
    private PerfilSesion perfilSesion;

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

    public ResultadoOperacion<PaginaAuditoria> obtenerPaginaAuditoria() {
        return ResultadoOperacion.desdeTransferencia(paginaAuditoria);
    }

    public ResultadoOperacion<DesafioDecision> obtenerDesafioDecision() {
        return ResultadoOperacion.desdeTransferencia(desafioDecision);
    }

    public ResultadoOperacion<PerfilSesion> obtenerPerfilSesion() {
        return ResultadoOperacion.desdeTransferencia(perfilSesion);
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
        return crearSesion(solicitud, token, null);
    }

    /** Perfil informativo: el JWT y la comprobacion RBAC no cambian. */
    public static byte[] crearSesion(SolicitudTransporte solicitud, String token, PerfilSesion perfil) {
        if (solicitud.obtenerAccion() != AccionProtocolo.MFA_VERIFY || token == null
                || !TOKEN.matcher(token).matches()) {
            throw new IllegalArgumentException("Token de sesion invalido");
        }
        byte[] prefijo = (crearInicio(solicitud) + "\"token\":\"").getBytes(StandardCharsets.US_ASCII);
        byte[] sufijo = crearSufijoSesion(perfil);
        byte[] contenido = new byte[prefijo.length + token.length() + sufijo.length];
        System.arraycopy(prefijo, 0, contenido, 0, prefijo.length);
        for (int indice = 0; indice < token.length(); indice++) {
            contenido[prefijo.length + indice] = (byte) token.charAt(indice);
        }
        System.arraycopy(sufijo, 0, contenido, prefijo.length + token.length(), sufijo.length);
        return contenido;
    }

    private static byte[] crearSufijoSesion(PerfilSesion perfil) {
        String sufijo = "\"}}";
        if (perfil != null) {
            sufijo = "\",\"userId\":\"" + perfil.obtenerUsuario() + "\",\"role\":\""
                    + perfil.obtenerRol().name() + "\",\"expiresAt\":" + perfil.obtenerVenceUtc() + "}}";
        }
        return sufijo.getBytes(StandardCharsets.US_ASCII);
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

    /** El reto solo se entrega despues de confirmar su almacenamiento y evento. */
    public static byte[] crearDesafioDecision(SolicitudTransporte solicitud, DesafioDecision desafio) {
        if (solicitud.obtenerAccion() != AccionProtocolo.DECISION_CHALLENGE || desafio == null
                || !solicitud.obtenerSolicitudDecision().esAceptado()) {
            throw new IllegalArgumentException("Desafio financiero invalido");
        }
        SolicitudDecision contexto = solicitud.obtenerSolicitudDecision().obtenerValor();
        return (crearInicio(solicitud) + "\"orderId\":\"" + contexto.obtenerOrden()
                + "\",\"orderHash\":\"" + Base64.getEncoder().encodeToString(contexto.obtenerHashOrden())
                + "\",\"decision\":\"" + contexto.obtenerDecision().name() + "\",\"orderVersion\":"
                + desafio.obtenerVersion() + ",\"sessionId\":\"" + desafio.obtenerSesion()
                + "\",\"challengeId\":\"" + desafio.obtenerIdentificador() + "\",\"expiresAt\":"
                + desafio.obtenerVenceUtc() + "}}").getBytes(StandardCharsets.US_ASCII);
    }

    /** El Core confirma el resultado minimo despues del commit; no devuelve OTP ni evidencia sensible. */
    public static byte[] crearResolucionConfirmada(SolicitudTransporte solicitud) {
        if (solicitud.obtenerAccion() != AccionProtocolo.RESOLVE_ORDER
                || !solicitud.obtenerSolicitudDecision().esAceptado()) {
            throw new IllegalArgumentException("Resolucion financiera requerida");
        }
        SolicitudDecision contexto = solicitud.obtenerSolicitudDecision().obtenerValor();
        return (crearInicio(solicitud) + "\"orderId\":\"" + contexto.obtenerOrden()
                + "\",\"state\":\"" + contexto.obtenerDecision().name() + "\"}}").getBytes(StandardCharsets.US_ASCII);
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
        } else if (esResolucionConfirmada(respuesta, solicitud)) {
            UUID orden = solicitud.obtenerSolicitudDecision().obtenerValor().obtenerOrden();
            interpretada = ResultadoOperacion.aceptado(new RespuestaTransporte(CodigoRespuesta.OK, null, 0,
                    null, orden));
        } else if (solicitud.obtenerAccion() == AccionProtocolo.AUDIT) {
            interpretada = interpretarAuditoria(respuesta, solicitud);
        } else if (permiteRespuestaConCarga(solicitud.obtenerAccion())) {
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

    private static boolean esResolucionConfirmada(byte[] respuesta, SolicitudTransporte solicitud) {
        return solicitud.obtenerAccion() == AccionProtocolo.RESOLVE_ORDER
                && solicitud.obtenerSolicitudDecision().esAceptado()
                && Arrays.equals(respuesta, crearResolucionConfirmada(solicitud));
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarAuditoria(byte[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        ResultadoOperacion<PaginaAuditoria> lectura = PaginaAuditoria.interpretar(respuesta, solicitud);
        if (lectura.esAceptado()) {
            RespuestaTransporte transporte = new RespuestaTransporte(CodigoRespuesta.OK, null, 0, null);
            transporte.paginaAuditoria = lectura.obtenerValor();
            interpretada = ResultadoOperacion.aceptado(transporte);
        }
        return interpretada;
    }

    private static boolean permiteRespuestaConCarga(AccionProtocolo accion) {
        return !accion.requiereToken() || accion == AccionProtocolo.CREATE_ORDER
                || accion == AccionProtocolo.DECISION_CHALLENGE;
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
        boolean permitido = esRechazoGeneral(codigo);
        AccionProtocolo accion = solicitud.obtenerAccion();
        if (accion.requiereToken()) {
            permitido = permitido || codigo == CodigoRespuesta.FORBIDDEN;
            if (accion == AccionProtocolo.CREATE_ORDER || accion.esDecisionOrden()) {
                permitido = permitido || codigo == CodigoRespuesta.CONFLICT;
            }
        }
        if (codigo == CodigoRespuesta.RATE_LIMITED) {
            permitido = !accion.requiereToken() || accion.esDecisionOrden();
        }
        if (codigo == CodigoRespuesta.INTEGRITY_FAILURE) {
            permitido = accion == AccionProtocolo.AUDIT;
        }
        return permitido;
    }

    private static boolean esRechazoGeneral(CodigoRespuesta codigo) {
        return codigo == CodigoRespuesta.UNAVAILABLE || codigo == CodigoRespuesta.INVALID_REQUEST
                || codigo == CodigoRespuesta.UNAUTHENTICATED;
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
        } else if (solicitud.obtenerAccion() == AccionProtocolo.DECISION_CHALLENGE) {
            interpretada = interpretarDesafio(respuesta, solicitud);
        } else if (solicitud.obtenerAccion() == AccionProtocolo.MFA_VERIFY) {
            interpretada = interpretarSesion(respuesta, solicitud);
        }
        return interpretada;
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarSesion(char[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        Matcher sesion = RESPUESTA_MFA.matcher(CharBuffer.wrap(respuesta));
        if (coincideSolicitud(sesion, solicitud)) {
            PerfilSesion perfil = null;
            if (sesion.group(3) != null) {
                ResultadoOperacion<PerfilSesion> lectura = PerfilSesion.crear(UUID.fromString(sesion.group(3)),
                        PerfilSesion.Rol.valueOf(sesion.group(4)), Long.parseLong(sesion.group(5)));
                if (lectura.esAceptado()) {
                    perfil = lectura.obtenerValor();
                }
            }
            if (sesion.group(3) == null || perfil != null) {
                char[] token = Arrays.copyOfRange(respuesta, sesion.start(2), sesion.end(2));
                RespuestaTransporte confirmada = new RespuestaTransporte(CodigoRespuesta.OK, null, 0, token);
                confirmada.perfilSesion = perfil;
                interpretada = ResultadoOperacion.aceptado(confirmada);
            }
        }
        return interpretada;
    }

    private static ResultadoOperacion<RespuestaTransporte> interpretarDesafio(char[] respuesta,
            SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaTransporte> interpretada = ResultadoOperacion.rechazado();
        Matcher campos = RESPUESTA_DESAFIO.matcher(CharBuffer.wrap(respuesta));
        if (coincideSolicitud(campos, solicitud) && solicitud.obtenerSolicitudDecision().esAceptado()) {
            SolicitudDecision contexto = solicitud.obtenerSolicitudDecision().obtenerValor();
            if (coincideContextoDesafio(campos, contexto)) {
                ResultadoOperacion<DesafioDecision> desafio = DesafioDecision.crear(campos.group(7),
                        UUID.fromString(campos.group(6)), Long.parseLong(campos.group(5)),
                        Long.parseLong(campos.group(8)));
                if (desafio.esAceptado()) {
                    RespuestaTransporte confirmada = new RespuestaTransporte(CodigoRespuesta.OK,
                            null, 0, null, contexto.obtenerOrden());
                    confirmada.desafioDecision = desafio.obtenerValor();
                    interpretada = ResultadoOperacion.aceptado(confirmada);
                }
            }
        }
        return interpretada;
    }

    private static boolean coincideContextoDesafio(Matcher campos, SolicitudDecision contexto) {
        return contexto.obtenerOrden().toString().equals(campos.group(2))
                && Base64.getEncoder().encodeToString(contexto.obtenerHashOrden()).equals(campos.group(3))
                && contexto.obtenerDecision().name().equals(campos.group(4));
    }

    private static boolean coincideSolicitud(Matcher respuesta, SolicitudTransporte solicitud) {
        return respuesta.matches() && solicitud.obtenerIdentificadorSolicitud().toString().equals(respuesta.group(1));
    }
}
