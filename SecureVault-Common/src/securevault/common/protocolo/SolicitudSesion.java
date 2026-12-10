package securevault.common.protocolo;

import java.nio.CharBuffer;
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

    SolicitudSesion(SolicitudTransporte transporte, char[] token) {
        this(transporte, token, null);
    }

    SolicitudSesion(SolicitudTransporte transporte, char[] token, OrdenFirmada ordenFirmada) {
        this.transporte = transporte;
        tokenSesion = new CredencialLecturaUnica(token);
        this.ordenFirmada = ordenFirmada;
    }

    /** LOGOUT exige payload vacio; la lectura generica no habilita negocio financiero. */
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

    /** Consume el token transferido; el llamador conserva la responsabilidad de limpiar la trama. */
    public static ResultadoOperacion<byte[]> crearLogout(UUID solicitud, CredencialLecturaUnica token) {
        return crearSolicitudProtegida(new SolicitudTransporte(solicitud, AccionProtocolo.LOGOUT), token);
    }

    public static ResultadoOperacion<byte[]> crearConsulta(UUID solicitud, ConsultaOrden consulta,
            CredencialLecturaUnica token) {
        SolicitudTransporte transporte = null;
        if (consulta != null) {
            transporte = new SolicitudTransporte(solicitud, consulta.obtenerAccion(), consulta);
        }
        return crearSolicitudProtegida(transporte, token);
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
                                && caracteres.length <= LimitesProtocolo.MAX_CARACTERES_TOKEN_SESION
                                && FORMATO_TOKEN.matcher(CharBuffer.wrap(caracteres)).matches()) {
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
        byte[] prefijo = ("{\"version\":1,\"requestId\":\"" + solicitud.obtenerIdentificadorSolicitud()
                + "\",\"action\":\"" + solicitud.obtenerAccion().name() + "\",\"token\":\"")
                .getBytes(StandardCharsets.US_ASCII);
        String payload = "{}";
        ResultadoOperacion<ConsultaOrden> consulta = solicitud.obtenerConsultaOrden();
        if (consulta.esAceptado()) {
            payload = consulta.obtenerValor().codificarPayload();
        }
        byte[] sufijo = ("\",\"payload\":" + payload + "}").getBytes(StandardCharsets.US_ASCII);
        byte[] trama = new byte[prefijo.length + token.length + sufijo.length];
        System.arraycopy(prefijo, 0, trama, 0, prefijo.length);
        for (int indice = 0; indice < token.length; indice++) {
            trama[prefijo.length + indice] = (byte) token[indice];
        }
        System.arraycopy(sufijo, 0, trama, prefijo.length + token.length, sufijo.length);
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
        if (ordenFirmada != null) {
            ordenFirmada.close();
        }
    }
}
