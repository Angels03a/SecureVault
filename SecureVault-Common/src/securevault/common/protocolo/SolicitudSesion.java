package securevault.common.protocolo;

import java.nio.CharBuffer;
import java.io.IOException;
import java.util.Base64;
import securevault.common.dominio.DecisionFirmada;
import java.security.NoSuchAlgorithmException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import java.util.regex.Pattern;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.dominio.OrdenFirmada;

/** Token de lectura unica; la evidencia tipada no acredita identidad ni permiso. */
public final class SolicitudSesion implements AutoCloseable {
    private static final Pattern FORMATO_TOKEN = Pattern.compile(LimitesProtocolo.FORMATO_TOKEN_SESION);
    private final SolicitudTransporte transporte;
    private final CredencialLecturaUnica tokenSesion;
    private final OrdenFirmada ordenFirmada;
    private final CredencialLecturaUnica codigoDecision;

    SolicitudSesion(SolicitudTransporte transporte, char[] token) {
        this(transporte, token, null);
    }

    SolicitudSesion(SolicitudTransporte transporte, char[] token, OrdenFirmada ordenFirmada) {
        this(transporte, token, ordenFirmada, null);
    }

    SolicitudSesion(SolicitudTransporte transporte, char[] token, OrdenFirmada ordenFirmada, char[] totp) {
        this.transporte = transporte;
        tokenSesion = new CredencialLecturaUnica(token);
        this.ordenFirmada = ordenFirmada;
        if (totp != null) {
            codigoDecision = new CredencialLecturaUnica(totp);
        } else {
            codigoDecision = null;
        }
    }

    /** LOGOUT exige una carga JSON vacia. */
    public static ResultadoOperacion<SolicitudSesion> interpretar(byte[] cuerpo) {
        ResultadoOperacion<SolicitudSesion> solicitud = ResultadoOperacion.rechazado();
        if (cuerpo != null && cuerpo.length <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE) {
            ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(cuerpo);
            if (lectura.esAceptado()) {
                char[] caracteres = lectura.obtenerValor();
                try {
                    solicitud = new AnalizadorJson(caracteres).interpretarSesion();
                    if (solicitud.esAceptado() && cuerpo.length > LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL
                            && solicitud.obtenerValor().transporte.obtenerAccion() != AccionProtocolo.CREATE_ORDER) {
                        solicitud.obtenerValor().close();
                        solicitud = ResultadoOperacion.rechazado();
                    }
                } finally {
                    Arrays.fill(caracteres, '\0');
                }
            }
        }
        return solicitud;
    }

    /** Esquema cerrado CREATE_ORDER; la firma y el permiso se verifican en Core. */
    public static ResultadoOperacion<SolicitudSesion> interpretarCreacionOrden(byte[] cuerpo)
            throws NoSuchAlgorithmException {
        ResultadoOperacion<SolicitudSesion> solicitud = ResultadoOperacion.rechazado();
        ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(cuerpo);
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                solicitud = new AnalizadorJson(caracteres).interpretarCreacionOrden();
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return solicitud;
    }

    /** La solicitud conserva la propiedad de la orden hasta close. */
    public ResultadoOperacion<OrdenFirmada> obtenerOrdenFirmada() {
        ResultadoOperacion<OrdenFirmada> orden = ResultadoOperacion.rechazado();
        if (ordenFirmada != null && ordenFirmada.estaAbierta()) {
            orden = ResultadoOperacion.aceptado(ordenFirmada);
        }
        return orden;
    }

    /** Transfiere el TOTP para una unica comprobacion autoritativa. */
    public ResultadoOperacion<CredencialLecturaUnica> obtenerCodigoDecision() {
        return ResultadoOperacion.desdeTransferencia(codigoDecision);
    }

    /** Consume el token transferido; el llamador conserva la responsabilidad de limpiar la trama. */
    public static ResultadoOperacion<byte[]> crearLogout(UUID solicitud, CredencialLecturaUnica token) {
        return crearSolicitudProtegida(new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT), token);
    }

    /** Consume el token y serializa la orden firmada; el llamador conserva la orden para reconciliacion. */
    public static ResultadoOperacion<byte[]> crearOrden(UUID solicitud, OrdenFirmada orden,
            CredencialLecturaUnica token) {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        if (token != null) {
            try (CredencialLecturaUnica lectura = token) {
                ResultadoOperacion<char[]> caracteres = lectura.consumir();
                if (caracteres.esAceptado()) {
                    char[] secreto = caracteres.obtenerValor();
                    try {
                        trama = codificarOrden(solicitud, orden, secreto);
                    } finally {
                        Arrays.fill(secreto, '\0');
                    }
                }
            }
        }
        return trama;
    }

    private static ResultadoOperacion<byte[]> codificarOrden(UUID solicitud, OrdenFirmada orden, char[] token) {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        if (solicitud != null && orden != null && orden.estaAbierta() && esTokenValido(token)) {
            byte[] carga = new CodificadorOrdenJson().codificar(orden);
            try {
                SolicitudTransporte transporte = new SolicitudTransporte(solicitud, AccionProtocolo.CREATE_ORDER);
                byte[] bytes = construirTrama(transporte, token, carga);
                if (bytes.length <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE) {
                    trama = ResultadoOperacion.aceptado(bytes);
                } else {
                    Arrays.fill(bytes, (byte) 0);
                }
            } finally {
                Arrays.fill(carga, (byte) 0);
            }
        }
        return trama;
    }

    public static ResultadoOperacion<byte[]> crearConsulta(UUID solicitud, ConsultaOrden consulta,
            CredencialLecturaUnica token) {
        SolicitudTransporte transporte = null;
        if (consulta != null) {
            transporte = new SolicitudTransporte(solicitud, consulta.obtenerAccion(), consulta);
        }
        return crearSolicitudProtegida(transporte, token);
    }

    public static ResultadoOperacion<byte[]> crearAuditoria(UUID solicitud, ConsultaAuditoria consulta,
            CredencialLecturaUnica token) {
        SolicitudTransporte transporte = null;
        if (consulta != null) {
            transporte = new SolicitudTransporte(solicitud, consulta);
        }
        return crearSolicitudProtegida(transporte, token);
    }

    public static ResultadoOperacion<byte[]> crearDesafio(UUID solicitud, SolicitudDecision decision,
            CredencialLecturaUnica token) {
        SolicitudTransporte transporte = null;
        if (decision != null && !decision.obtenerEvidencia().esAceptado()) {
            transporte = new SolicitudTransporte(solicitud, AccionProtocolo.DECISION_CHALLENGE, null, decision);
        }
        return crearSolicitudProtegida(transporte, token);
    }

    // Cuatro parametros independientes: requestId, evidencia y dos credenciales de lectura unica.
    public static ResultadoOperacion<byte[]> crearResolucion(UUID solicitud, DecisionFirmada decision,
            CredencialLecturaUnica token, CredencialLecturaUnica totp) throws IOException {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        try (CredencialLecturaUnica lecturaToken = token; CredencialLecturaUnica lecturaTotp = totp) {
            if (solicitud != null && decision != null && lecturaToken != null && lecturaTotp != null) {
                ResultadoOperacion<char[]> caracteres = lecturaTotp.consumir();
                if (caracteres.esAceptado()) {
                    char[] codigo = caracteres.obtenerValor();
                    try {
                        trama = codificarResolucion(solicitud, decision, lecturaToken, codigo);
                    } finally {
                        Arrays.fill(codigo, '\0');
                    }
                }
            }
        }
        return trama;
    }

    // Cuatro parametros: el codigo nunca se conserva en el contexto ni se convierte a String.
    private static ResultadoOperacion<byte[]> codificarResolucion(UUID solicitud, DecisionFirmada decision,
            CredencialLecturaUnica token, char[] codigo) throws IOException {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        ResultadoOperacion<char[]> lectura = token.consumir();
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                if (esTokenValido(caracteres) && codigo.length == 6 && sonDigitos(codigo)) {
                    trama = ResultadoOperacion.aceptado(construirResolucion(solicitud, decision, caracteres, codigo));
                }
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return trama;
    }

    private static boolean sonDigitos(char[] codigo) {
        boolean valido = true;
        for (char digito : codigo) {
            valido = valido && digito >= '0' && digito <= '9';
        }
        return valido;
    }

    private static boolean esTokenValido(char[] caracteres) {
        return caracteres.length <= LimitesProtocolo.MAX_CARACTERES_TOKEN_SESION
                && FORMATO_TOKEN.matcher(CharBuffer.wrap(caracteres)).matches();
    }

    // Cuatro parametros: las dos credenciales permanecen en arreglos de vida acotada.
    private static byte[] construirResolucion(UUID solicitud, DecisionFirmada decision, char[] token, char[] codigo)
            throws IOException {
        String camposPublicos = "{\"decisionCanonical\":\""
                + Base64.getEncoder().encodeToString(decision.obtenerDecision().obtenerBytesCanonicos())
                + "\",\"signature\":\"" + Base64.getEncoder().encodeToString(decision.copiarFirma())
                + "\",\"totp\":\"";
        SolicitudTransporte transporte = new SolicitudTransporte(solicitud, AccionProtocolo.RESOLVE_ORDER);
        byte[] prefijo = camposPublicos.getBytes(StandardCharsets.US_ASCII);
        byte[] cargaJson = Arrays.copyOf(prefijo, prefijo.length + codigo.length + 2);
        for (int indice = 0; indice < codigo.length; indice++) {
            cargaJson[prefijo.length + indice] = (byte) codigo[indice];
        }
        cargaJson[cargaJson.length - 2] = '"';
        cargaJson[cargaJson.length - 1] = '}';
        byte[] trama;
        try {
            trama = construirTrama(transporte, token, cargaJson);
        } finally {
            Arrays.fill(cargaJson, (byte) 0);
        }
        return trama;
    }

    private static ResultadoOperacion<byte[]> crearSolicitudProtegida(SolicitudTransporte solicitud,
            CredencialLecturaUnica token) {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        if (token != null) {
            try (CredencialLecturaUnica lecturaUnica = token) {
                ResultadoOperacion<char[]> lectura = lecturaUnica.consumir();
                if (lectura.esAceptado()) {
                    char[] caracteres = lectura.obtenerValor();
                    try {
                        if (solicitud != null && solicitud.obtenerIdentificadorSolicitud() != null
                                && esTokenValido(caracteres)) {
                            trama = ResultadoOperacion.aceptado(codificarProtegida(solicitud, caracteres));
                        }
                    } finally {
                        Arrays.fill(caracteres, '\0');
                    }
                }
            }
        }
        return trama;
    }

    private static byte[] codificarProtegida(SolicitudTransporte solicitud, char[] token) {
        String cargaJson = "{}";
        ResultadoOperacion<ConsultaOrden> consulta = solicitud.obtenerConsultaOrden();
        if (consulta.esAceptado()) {
            cargaJson = consulta.obtenerValor().codificarCarga();
        }
        ResultadoOperacion<SolicitudDecision> decision = solicitud.obtenerSolicitudDecision();
        if (decision.esAceptado()) {
            cargaJson = decision.obtenerValor().codificarDesafio();
        }
        ResultadoOperacion<ConsultaAuditoria> auditoria = solicitud.obtenerConsultaAuditoria();
        if (auditoria.esAceptado()) {
            cargaJson = auditoria.obtenerValor().codificarCarga();
        }
        return construirTrama(solicitud, token, cargaJson.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] construirTrama(SolicitudTransporte solicitud, char[] token, byte[] cargaJson) {
        byte[] prefijo = ("{\"version\":1,\"requestId\":\"" + solicitud.obtenerIdentificadorSolicitud()
                + "\",\"action\":\"" + solicitud.obtenerAccion().name() + "\",\"token\":\"")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] sufijo = "\",\"payload\":".getBytes(StandardCharsets.US_ASCII);
        byte[] trama = new byte[prefijo.length + token.length + sufijo.length + cargaJson.length + 1];
        System.arraycopy(prefijo, 0, trama, 0, prefijo.length);
        for (int indice = 0; indice < token.length; indice++) {
            trama[prefijo.length + indice] = (byte) token[indice];
        }
        System.arraycopy(sufijo, 0, trama, prefijo.length + token.length, sufijo.length);
        System.arraycopy(cargaJson, 0, trama, prefijo.length + token.length + sufijo.length, cargaJson.length);
        trama[trama.length - 1] = '}';
        return trama;
    }

    public SolicitudTransporte obtenerTransporte() {
        return transporte;
    }

    public ResultadoOperacion<char[]> consumirToken() {
        return tokenSesion.consumir();
    }

    @Override
    public void close() {
        tokenSesion.close();
        if (codigoDecision != null) {
            codigoDecision.close();
        }
        if (ordenFirmada != null) {
            ordenFirmada.close();
        }
    }
}
