package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;

/** Metadatos de transporte; no acredita identidad, autorizacion ni validez del payload de negocio. */
public final class SolicitudTransporte {
    private final UUID identificadorSolicitud;
    private final AccionProtocolo accion;

    SolicitudTransporte(UUID identificadorSolicitud, AccionProtocolo accion) {
        this.identificadorSolicitud = identificadorSolicitud;
        this.accion = accion;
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

    /** Respuesta temporal de denegacion: aun no hay autenticacion ni operaciones de negocio. */
    public byte[] crearRespuestaNoDisponible() {
        String respuesta = "{\"version\":1,\"requestId\":\"" + identificadorSolicitud
                + "\",\"code\":\"" + CodigoRespuesta.UNAVAILABLE.name() + "\"}";
        return respuesta.getBytes(StandardCharsets.UTF_8);
    }

    public boolean esRespuestaNoDisponible(byte[] respuesta) {
        return Arrays.equals(crearRespuestaNoDisponible(), respuesta);
    }
}
