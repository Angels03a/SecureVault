package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pagina de cadena; OK confirma la consulta, no acredita evidencia financiera ni anclaje externo. */
public final class PaginaAuditoria {
    private static final String ENTERO = "(0|[1-9][0-9]{0,18})";
    private static final String UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final String OPCIONAL = "(?:null|\"" + UUID + "\")";
    private static final Pattern EVENTO = Pattern.compile("\\{\"sequence\":" + ENTERO + ",\"time\":" + ENTERO
            + ",\"requestId\":" + OPCIONAL + ",\"actorId\":" + OPCIONAL
            + ",\"role\":(?:null|\"OPERADOR\"|\"SUPERVISOR\"|\"AUDITOR\")"
            + ",\"action\":\"[A-Z0-9_]{1,32}\",\"orderId\":" + OPCIONAL
            + ",\"result\":\"[A-Z0-9_]{1,32}\",\"reason\":\"[A-Z0-9_]{1,64}\"\\}");
    private static final Pattern CABECERA = Pattern.compile("\"snapshotSequence\":" + ENTERO
            + ",\"verifiedThrough\":" + ENTERO + ",\"chainStatus\":\"VERIFIED\","
            + "\"financialStatus\":\"(VERIFIED_MATHEMATICALLY|INDETERMINATE|NOT_VERIFIED)\","
            + "\"anchorStatus\":\"(NOT_CONFIGURED|VALID|TAIL_UNANCHORED|MISSING|INVALID|WRITE_FAILED|READ_FAILED)\","
            + "\"anchorSequence\":" + ENTERO + ",\"exportedThrough\":" + ENTERO + ","
            + "\"nextCursor\":\"([A-Za-z0-9_-]{0,107})\",\"events\":\\[");
    private final long secuenciaCorte;
    private final long secuenciaVerificada;
    private final String siguienteCursor;
    private final String estadoFinanciero;
    private final List<String> eventos;
    private final String estadoAnclaje;
    private final long secuenciaAnclada;
    private final long secuenciaExportada;

    public PaginaAuditoria(long secuenciaCorte, long secuenciaVerificada, String siguienteCursor, List<String> eventos,
            String estadoFinanciero, String estadoAnclaje, long secuenciaAnclada, long secuenciaExportada) {
        this.estadoFinanciero = estadoFinanciero;
        this.estadoAnclaje = estadoAnclaje;
        this.secuenciaAnclada = secuenciaAnclada;
        this.secuenciaExportada = secuenciaExportada;
        this.secuenciaCorte = secuenciaCorte;
        this.secuenciaVerificada = secuenciaVerificada;
        this.siguienteCursor = siguienteCursor;
        this.eventos = Collections.unmodifiableList(new ArrayList<String>(eventos));
    }

    public long obtenerSecuenciaCorte() {
        return secuenciaCorte;
    }

    public long obtenerSecuenciaVerificada() {
        return secuenciaVerificada;
    }

    public String obtenerEstadoFinanciero() {
        return estadoFinanciero;
    }

    public String obtenerEstadoAnclaje() {
        return estadoAnclaje;
    }

    public String obtenerSiguienteCursor() {
        return siguienteCursor;
    }

    /** Objetos JSON canonicos de metadatos; nunca incluyen cargas JSON, respaldos ni credenciales. */
    public List<String> obtenerEventos() {
        return eventos;
    }

    public byte[] codificar(SolicitudTransporte solicitud) {
        StringBuilder respuesta = new StringBuilder(RespuestaTransporte.crearInicio(solicitud));
        respuesta.append("\"snapshotSequence\":").append(secuenciaCorte).append(",\"verifiedThrough\":")
                .append(secuenciaVerificada).append(",\"chainStatus\":\"VERIFIED\",")
                .append("\"financialStatus\":\"").append(estadoFinanciero)
                .append("\",\"anchorStatus\":\"").append(estadoAnclaje)
                .append("\",\"anchorSequence\":").append(secuenciaAnclada)
                .append(",\"exportedThrough\":").append(secuenciaExportada).append(',')
                .append("\"nextCursor\":\"").append(siguienteCursor).append("\",\"events\":[");
        for (int indice = 0; indice < eventos.size(); indice++) {
            if (indice > 0) {
                respuesta.append(',');
            }
            respuesta.append(eventos.get(indice));
        }
        return respuesta.append("]}}").toString().getBytes(StandardCharsets.US_ASCII);
    }

    static ResultadoOperacion<PaginaAuditoria> interpretar(byte[] respuesta, SolicitudTransporte solicitud) {
        ResultadoOperacion<PaginaAuditoria> lectura = ResultadoOperacion.rechazado();
        String texto = new String(respuesta, StandardCharsets.US_ASCII);
        String inicio = RespuestaTransporte.crearInicio(solicitud);
        if (texto.startsWith(inicio) && texto.endsWith("]}}") && solicitud.obtenerConsultaAuditoria().esAceptado()) {
            Matcher cabecera = CABECERA.matcher(texto);
            cabecera.region(inicio.length(), texto.length() - 3);
            if (cabecera.lookingAt()) {
                lectura = interpretarContenido(cabecera, texto, solicitud.obtenerConsultaAuditoria().obtenerValor());
            }
        }
        return lectura;
    }

    private static ResultadoOperacion<PaginaAuditoria> interpretarContenido(Matcher cabecera, String texto,
            ConsultaAuditoria consulta) {
        ResultadoOperacion<PaginaAuditoria> lectura = ResultadoOperacion.rechazado();
        try {
            long secuenciaCorte = Long.parseLong(cabecera.group(1));
            long verificada = Long.parseLong(cabecera.group(2));
            String estado = cabecera.group(3);
            String estadoAnclaje = cabecera.group(4);
            long anclada = Long.parseLong(cabecera.group(5));
            long exportada = Long.parseLong(cabecera.group(6));
            String cursor = cabecera.group(7);
            List<String> eventos = leerEventos(texto, cabecera.end(), consulta.obtenerUltimaSecuencia());
            if (eventos != null && secuenciaCorte <= verificada
                    && coincideCorte(consulta, secuenciaCorte, verificada)
                    && anclada <= exportada && exportada <= verificada) {
                PaginaAuditoria pagina = new PaginaAuditoria(secuenciaCorte, verificada, cursor, eventos, estado,
                        estadoAnclaje, anclada, exportada);
                if (pagina.coincideCon(consulta)) {
                    lectura = ResultadoOperacion.aceptado(pagina);
                }
            }
        } catch (NumberFormatException excepcion) {
            // El numero no cabe en el rango de secuencias soportado.
            lectura = ResultadoOperacion.rechazado();
        }
        return lectura;
    }

    private static boolean coincideCorte(ConsultaAuditoria consulta, long secuenciaCorte, long verificada) {
        boolean coincide = secuenciaCorte == verificada;
        if (!consulta.esPrimeraPagina()) {
            coincide = consulta.obtenerSecuenciaCorte() == secuenciaCorte;
        }
        return coincide;
    }

    private static List<String> leerEventos(String texto, int posicion, long anterior) {
        List<String> eventos = new ArrayList<String>();
        int fin = texto.length() - 3;
        boolean esValida = true;
        Matcher evento = EVENTO.matcher(texto);
        while (esValida && posicion < fin && eventos.size() < ConsultaAuditoria.EVENTOS_POR_PAGINA) {
            evento.region(posicion, fin);
            esValida = coincideEvento(evento, anterior);
            if (esValida) {
                Long.parseLong(evento.group(2));
                eventos.add(evento.group());
                anterior++;
                posicion = evento.end();
                if (posicion < fin) {
                    esValida = texto.charAt(posicion) == ',' && posicion + 1 < fin;
                    posicion++;
                }
            }
        }
        if (!esValida || posicion != fin) {
            eventos = null;
        }
        return eventos;
    }

    private static boolean coincideEvento(Matcher evento, long anterior) {
        return evento.lookingAt() && anterior < Long.MAX_VALUE
                && Long.parseLong(evento.group(1)) == anterior + 1;
    }

    private boolean coincideCon(ConsultaAuditoria consulta) {
        long anterior = consulta.obtenerUltimaSecuencia();
        boolean coincide = secuenciaCorte >= anterior && eventos.size() == Math.min(secuenciaCorte - anterior,
                ConsultaAuditoria.EVENTOS_POR_PAGINA);
        if (coincide) {
            long ultima = anterior + eventos.size();
            if (ultima == secuenciaCorte) {
                coincide = siguienteCursor.isEmpty();
            } else {
                ResultadoOperacion<ConsultaAuditoria> cursor = ConsultaAuditoria.interpretar(siguienteCursor);
                coincide = cursor.esAceptado() && cursor.obtenerValor().obtenerSecuenciaCorte() == secuenciaCorte
                        && cursor.obtenerValor().obtenerUltimaSecuencia() == ultima;
                if (coincide && !consulta.esPrimeraPagina()) {
                    coincide = java.security.MessageDigest.isEqual(consulta.copiarHashCorte(),
                            cursor.obtenerValor().copiarHashCorte());
                }
            }
        }
        return coincide && coincideAnclaje();
    }

    private boolean coincideAnclaje() {
        boolean coincide;
        switch (estadoAnclaje) {
            case "VALID":
                coincide = secuenciaAnclada == secuenciaVerificada && secuenciaExportada == secuenciaAnclada;
                break;
            case "TAIL_UNANCHORED":
                coincide = secuenciaAnclada < secuenciaVerificada
                        && (secuenciaExportada == secuenciaAnclada || secuenciaExportada == secuenciaVerificada);
                break;
            case "WRITE_FAILED":
                coincide = secuenciaAnclada < secuenciaVerificada && secuenciaExportada == secuenciaAnclada;
                break;
            default:
                coincide = secuenciaAnclada == 0 && secuenciaExportada == 0;
                break;
        }
        return coincide;
    }
}
