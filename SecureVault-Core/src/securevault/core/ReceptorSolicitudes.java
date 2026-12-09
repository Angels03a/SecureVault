package securevault.core;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.RegistroNonces;
import securevault.common.seguridad.ResultadoM2m;

final class ReceptorSolicitudes {
    private final AutenticadorM2m autenticador;
    private final RegistroNonces nonces;
    private final CodificadorTramas entrada = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private final CodificadorTramas salida = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);

    ReceptorSolicitudes(AutenticadorM2m autenticador, RegistroNonces nonces) {
        this.autenticador = autenticador;
        this.nonces = nonces;
    }

    boolean procesar(SSLSocket conexion) throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (ResultadoLecturaTrama trama = entrada.leerTrama(conexion.getInputStream())) {
            Optional<byte[]> contenido = trama.extraerContenido();
            if (contenido.isPresent()) {
                byte[] sobre = contenido.get();
                try (ResultadoM2m verificacion = autenticador.verificar(sobre, nonces)) {
                    if (verificacion.obtenerEstado() == ResultadoM2m.Estado.ACEPTADO) {
                        esProcesada = responder(conexion, verificacion.extraerCuerpo().get());
                    }
                } finally {
                    Arrays.fill(sobre, (byte) 0);
                }
            }
        }
        return esProcesada;
    }

    private boolean responder(SSLSocket conexion, byte[] cuerpo) throws IOException {
        boolean esProcesada = false;
        try {
            Optional<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpo);
            if (solicitud.isPresent()) {
                // Denegacion por defecto: un MAC valido no concede permisos de usuario.
                esProcesada = salida.escribirTrama(conexion.getOutputStream(),
                        solicitud.get().crearRespuestaNoDisponible());
            }
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
        return esProcesada;
    }
}
