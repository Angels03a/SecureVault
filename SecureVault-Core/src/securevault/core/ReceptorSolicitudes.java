package securevault.core;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.RegistroNonces;
import securevault.common.seguridad.ResultadoM2m;

final class ReceptorSolicitudes {
    private final AutenticadorM2m autenticador;
    private final RegistroNonces registroNonces;
    private final CodificadorTramas codificadorSolicitudesM2m =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private final CodificadorTramas codificadorRespuestas =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);

    ReceptorSolicitudes(AutenticadorM2m autenticador, RegistroNonces registroNonces) {
        this.autenticador = autenticador;
        this.registroNonces = registroNonces;
    }

    boolean procesar(SSLSocket conexion) throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (ResultadoLecturaTrama trama = codificadorSolicitudesM2m.leerTrama(conexion.getInputStream())) {
            ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
            if (contenido.esAceptado()) {
                byte[] sobreM2m = contenido.obtenerValor();
                try (ResultadoM2m verificacion = autenticador.verificar(sobreM2m, registroNonces)) {
                    if (verificacion.obtenerEstado() == ResultadoM2m.Estado.ACEPTADO) {
                        esProcesada = responder(conexion, verificacion.extraerCuerpo().obtenerValor());
                    }
                } finally {
                    Arrays.fill(sobreM2m, (byte) 0);
                }
            }
        }
        return esProcesada;
    }

    private boolean responder(SSLSocket conexion, byte[] cuerpoJson) throws IOException {
        boolean esProcesada = false;
        try {
            ResultadoOperacion<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpoJson);
            if (solicitud.esAceptado()) {
                // Denegacion por defecto: un MAC valido no concede permisos de usuario.
                esProcesada = codificadorRespuestas.escribirTrama(conexion.getOutputStream(),
                        solicitud.obtenerValor().crearRespuestaNoDisponible());
            }
        } finally {
            Arrays.fill(cuerpoJson, (byte) 0);
        }
        return esProcesada;
    }
}
