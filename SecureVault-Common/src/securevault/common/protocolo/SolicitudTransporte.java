package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

/** Metadatos de transporte; no acredita identidad, autorizacion ni validez del payload de negocio. */
public final class SolicitudTransporte {
    private final UUID identificador;
    private final AccionProtocolo accion;

    SolicitudTransporte(UUID identificador, AccionProtocolo accion) {
        this.identificador = identificador;
        this.accion = accion;
    }

    public static Optional<SolicitudTransporte> interpretar(byte[] cuerpo) {
        Optional<SolicitudTransporte> solicitud = Optional.empty();
        Optional<char[]> caracteres = DecodificadorUtf8.decodificar(cuerpo);
        if (caracteres.isPresent()) {
            char[] contenido = caracteres.get();
            try {
                solicitud = new AnalizadorJson(contenido).interpretarSolicitud();
                if (solicitud.isPresent() && solicitud.get().accion != AccionProtocolo.CREATE_ORDER
                        && cuerpo.length > LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL) {
                    solicitud = Optional.empty();
                }
            } finally {
                Arrays.fill(contenido, '\0');
            }
        }
        return solicitud;
    }

    /** Respuesta temporal de denegacion: aun no hay autenticacion ni operaciones de negocio. */
    public byte[] crearRespuestaNoDisponible() {
        String respuesta = "{\"version\":1,\"requestId\":\"" + identificador
                + "\",\"code\":\"" + CodigoRespuesta.UNAVAILABLE.name() + "\"}";
        return respuesta.getBytes(StandardCharsets.UTF_8);
    }

    public boolean esRespuestaNoDisponible(byte[] respuesta) {
        return Arrays.equals(crearRespuestaNoDisponible(), respuesta);
    }
}
