package securevault.common.protocolo;

import java.util.Arrays;
import java.util.UUID;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Payload cerrado para LOGIN y MFA_VERIFY, sin materializar la credencial como String. */
public final class SolicitudAutenticacion implements AutoCloseable {
    private final UUID identificadorSolicitud;
    private final AccionProtocolo accion;
    private final String referenciaAcceso;
    private final CredencialLecturaUnica credencial;

    SolicitudAutenticacion(UUID identificadorSolicitud, AccionProtocolo accion, String referenciaAcceso,
            char[] caracteres) {
        this.identificadorSolicitud = identificadorSolicitud;
        this.accion = accion;
        this.referenciaAcceso = referenciaAcceso;
        credencial = new CredencialLecturaUnica(caracteres);
    }

    /** El llamador conserva la responsabilidad de limpiar los bytes de la trama. */
    public static ResultadoOperacion<SolicitudAutenticacion> interpretar(byte[] cuerpoJson) {
        ResultadoOperacion<SolicitudAutenticacion> solicitud = ResultadoOperacion.rechazado();
        if (cuerpoJson != null && cuerpoJson.length <= LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL) {
            ResultadoOperacion<char[]> caracteres = DecodificadorUtf8.decodificar(cuerpoJson);
            if (caracteres.esAceptado()) {
                char[] contenido = caracteres.obtenerValor();
                try {
                    solicitud = new AnalizadorJson(contenido).interpretarAutenticacion();
                } finally {
                    Arrays.fill(contenido, '\0');
                }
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

    public String obtenerNombreUsuario() {
        if (accion != AccionProtocolo.LOGIN) {
            throw new IllegalStateException("La solicitud no corresponde a LOGIN");
        }
        return referenciaAcceso;
    }

    public String obtenerIdentificadorVerificacion() {
        if (accion != AccionProtocolo.MFA_VERIFY) {
            throw new IllegalStateException("La solicitud no corresponde a MFA_VERIFY");
        }
        return referenciaAcceso;
    }

    public CredencialLecturaUnica obtenerCredencial() {
        return credencial;
    }

    @Override
    public void close() {
        credencial.close();
    }
}
