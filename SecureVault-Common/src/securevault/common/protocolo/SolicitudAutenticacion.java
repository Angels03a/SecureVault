package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Carga JSON cerrado para LOGIN y MFA_VERIFY, sin materializar la credencial como String. */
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

    /** Consume la credencial y devuelve una trama que el llamador debe limpiar despues de enviarla. */
    public static ResultadoOperacion<byte[]> crearLogin(UUID solicitud, String usuario, CredencialLecturaUnica clave) {
        return crearSolicitud(new SolicitudTransporte(solicitud, AccionProtocolo.LOGIN), usuario, clave);
    }

    /** El codigo TOTP se transfiere una sola vez; no se crea un String con sus caracteres. */
    public static ResultadoOperacion<byte[]> crearMfa(UUID solicitud, String verificacion,
            CredencialLecturaUnica codigo) {
        return crearSolicitud(new SolicitudTransporte(solicitud, AccionProtocolo.MFA_VERIFY), verificacion, codigo);
    }

    private static ResultadoOperacion<byte[]> crearSolicitud(SolicitudTransporte solicitud, String referencia,
            CredencialLecturaUnica credencial) {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        if (credencial != null) {
            try (CredencialLecturaUnica lecturaUnica = credencial) {
                ResultadoOperacion<char[]> lectura = lecturaUnica.consumir();
                if (lectura.esAceptado()) {
                    char[] caracteres = lectura.obtenerValor();
                    try {
                        trama = codificarSolicitud(solicitud, referencia, caracteres);
                    } finally {
                        Arrays.fill(caracteres, '\0');
                    }
                }
            }
        }
        return trama;
    }

    private static ResultadoOperacion<byte[]> codificarSolicitud(SolicitudTransporte solicitud, String referencia,
            char[] caracteres) {
        ResultadoOperacion<byte[]> trama = ResultadoOperacion.rechazado();
        if (solicitud.obtenerIdentificadorSolicitud() != null && referencia != null && caracteres.length > 0
                && caracteres.length <= 128) {
            ResultadoOperacion<String> campos = crearCampos(solicitud.obtenerAccion(), referencia);
            if (campos.esAceptado()) {
                byte[] prefijo = ("{\"version\":1,\"requestId\":\"" + solicitud.obtenerIdentificadorSolicitud()
                        + "\",\"action\":\"" + solicitud.obtenerAccion().name() + "\",\"payload\":{"
                        + campos.obtenerValor())
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] contenido = new byte[prefijo.length + caracteres.length * 6 + 3];
                try {
                    System.arraycopy(prefijo, 0, contenido, 0, prefijo.length);
                    escribirCredencial(contenido, prefijo.length, caracteres);
                    ResultadoOperacion<SolicitudAutenticacion> validada = interpretar(contenido);
                    if (validada.esAceptado()) {
                        try (SolicitudAutenticacion comprobada = validada.obtenerValor()) {
                            trama = ResultadoOperacion.aceptado(contenido.clone());
                        }
                    }
                } finally {
                    Arrays.fill(contenido, (byte) 0);
                }
            }
        }
        return trama;
    }

    private static ResultadoOperacion<String> crearCampos(AccionProtocolo accion, String referencia) {
        ResultadoOperacion<String> campos = ResultadoOperacion.rechazado();
        if (accion == AccionProtocolo.LOGIN && referencia.matches("[A-Za-z0-9._-]{3,64}")) {
            campos = ResultadoOperacion.aceptado("\"usuario\":\"" + referencia + "\",\"contrasena\":\"");
        } else if (accion == AccionProtocolo.MFA_VERIFY && referencia.matches("[0-9a-f]{32}")) {
            campos = ResultadoOperacion.aceptado("\"challengeId\":\"" + referencia + "\",\"totp\":\"");
        }
        return campos;
    }

    private static void escribirCredencial(byte[] contenido, int posicion, char[] caracteres) {
        // Escapar cada unidad UTF-16 evita copias String y cualquier inyeccion JSON.
        String hexadecimal = "0123456789abcdef";
        int desplazamiento = posicion;
        for (char caracter : caracteres) {
            contenido[desplazamiento++] = '\\';
            contenido[desplazamiento++] = 'u';
            for (int bits = 12; bits >= 0; bits -= 4) {
                contenido[desplazamiento++] = (byte) hexadecimal.charAt((caracter >>> bits) & 0x0f);
            }
        }
        contenido[desplazamiento++] = '"';
        contenido[desplazamiento++] = '}';
        contenido[desplazamiento] = '}';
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
