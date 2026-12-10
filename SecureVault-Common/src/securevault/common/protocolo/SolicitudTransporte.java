package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;

/** Metadatos de transporte; no acredita identidad, autorizacion ni validez de la carga JSON de negocio. */
public final class SolicitudTransporte {
    private final UUID identificadorSolicitud;
    private final AccionProtocolo accion;
    private final ConsultaOrden consultaOrden;
    private final SolicitudDecision solicitudDecision;
    private final ConsultaAuditoria consultaAuditoria;

    SolicitudTransporte(UUID identificadorSolicitud, AccionProtocolo accion) {
        this(identificadorSolicitud, accion, null);
    }

    SolicitudTransporte(UUID identificadorSolicitud, AccionProtocolo accion, ConsultaOrden consultaOrden) {
        this(identificadorSolicitud, accion, consultaOrden, null);
    }

    SolicitudTransporte(UUID identificadorSolicitud, AccionProtocolo accion, ConsultaOrden consultaOrden,
            SolicitudDecision solicitudDecision) {
        this(identificadorSolicitud, accion, consultaOrden, solicitudDecision, null);
    }

    SolicitudTransporte(UUID identificadorSolicitud, ConsultaAuditoria consultaAuditoria) {
        this(identificadorSolicitud, AccionProtocolo.AUDIT, null, null, consultaAuditoria);
    }

    private SolicitudTransporte(UUID identificadorSolicitud, AccionProtocolo accion, ConsultaOrden consultaOrden,
            SolicitudDecision solicitudDecision, ConsultaAuditoria consultaAuditoria) {
        this.consultaAuditoria = consultaAuditoria;
        this.solicitudDecision = solicitudDecision;
        this.identificadorSolicitud = identificadorSolicitud;
        this.accion = accion;
        this.consultaOrden = consultaOrden;
    }

    public static ResultadoOperacion<SolicitudTransporte> interpretar(byte[] cuerpoJson) {
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        ResultadoOperacion<char[]> caracteres = DecodificadorUtf8.decodificar(cuerpoJson);
        if (caracteres.esAceptado()) {
            char[] contenido = caracteres.obtenerValor();
            try {
                solicitud = new AnalizadorJson(contenido).interpretarSolicitud();
                if (solicitud.esAceptado() && solicitud.obtenerValor().accion != AccionProtocolo.CREATE_ORDER
                        && cuerpoJson.length > LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL) {
                    solicitud = ResultadoOperacion.rechazado();
                }
            } finally {
                Arrays.fill(contenido, '\0');
            }
        }
        return solicitud;
    }

    public UUID obtenerIdentificadorSolicitud() {
        return identificadorSolicitud;
    }

    public AccionProtocolo obtenerAccion() {
        return accion;
    }

    public ResultadoOperacion<ConsultaOrden> obtenerConsultaOrden() {
        ResultadoOperacion<ConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (consultaOrden != null) {
            consulta = ResultadoOperacion.aceptado(consultaOrden);
        }
        return consulta;
    }

    public ResultadoOperacion<SolicitudDecision> obtenerSolicitudDecision() {
        return ResultadoOperacion.desdeTransferencia(solicitudDecision);
    }

    public ResultadoOperacion<ConsultaAuditoria> obtenerConsultaAuditoria() {
        return ResultadoOperacion.desdeTransferencia(consultaAuditoria);
    }

    /** Correlaciona metadatos y recurso tipado antes de despachar al servicio de autorizacion. */
    public boolean coincideCon(SolicitudTransporte otra) {
        boolean coincide = otra != null && identificadorSolicitud != null && accion != null
                && identificadorSolicitud.equals(otra.identificadorSolicitud) && accion == otra.accion;
        if (coincide) {
            coincide = coincideCarga(otra);
        }
        return coincide;
    }

    private boolean coincideCarga(SolicitudTransporte otra) {
        boolean coincide = true;
        if (accion.esConsultaOrden()) {
            coincide = consultaOrden != null && consultaOrden.coincideCon(otra.consultaOrden);
        } else if (accion.esDecisionOrden()) {
            coincide = solicitudDecision != null && solicitudDecision.coincideCon(otra.solicitudDecision);
        } else if (accion == AccionProtocolo.AUDIT) {
            coincide = consultaAuditoria != null && consultaAuditoria.coincideCon(otra.consultaAuditoria);
        }
        return coincide;
    }

    /** Solo una descarga individual validada permite una trama de respuesta mayor. */
    public int obtenerLimiteRespuesta() {
        int limite = LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL;
        if (consultaOrden != null && consultaOrden.esDescarga()) {
            limite = LimitesProtocolo.MAX_BYTES_RESPUESTA_RESPALDO;
        }
        return limite;
    }

    /** Denegacion por defecto para operaciones que aun no estan habilitadas. */
    public byte[] crearRespuestaNoDisponible() {
        return crearRespuestaRechazo(CodigoRespuesta.UNAVAILABLE);
    }

    public byte[] crearRespuestaRechazo(CodigoRespuesta codigo) {
        if (codigo == null || codigo.esExitoso()) {
            throw new IllegalArgumentException("Codigo de rechazo requerido");
        }
        return ("{\"version\":1,\"requestId\":\"" + identificadorSolicitud
                + "\",\"code\":\"" + codigo.name() + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    public boolean esRespuestaNoDisponible(byte[] respuesta) {
        return Arrays.equals(crearRespuestaNoDisponible(), respuesta);
    }
}
