package securevault.proxy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transport.PlazoConexion;
import securevault.common.transport.TlsTransport;

final class ReenviadorSolicitudes {
    private final TlsTransport transporte;
    private final InetSocketAddress destino;
    private final AutenticadorM2m autenticador;
    private final CodificadorTramas cliente = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
    private final CodificadorTramas m2m = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private final CodificadorTramas respuestas = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);

    ReenviadorSolicitudes(TlsTransport transporte, InetSocketAddress destino, AutenticadorM2m autenticador) {
        this.transporte = transporte;
        this.destino = destino;
        this.autenticador = autenticador;
    }

    boolean procesar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador)
            throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (ResultadoLecturaTrama trama = cliente.leerTrama(conexion.getInputStream())) {
            Optional<byte[]> contenido = trama.extraerContenido();
            if (contenido.isPresent()) {
                byte[] cuerpo = contenido.get();
                try {
                    Optional<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpo);
                    if (solicitud.isPresent() && plazo.estaVigente()) {
                        byte[] sobre = autenticador.firmar(cuerpo);
                        try {
                            esProcesada = reenviar(conexion, plazo, temporizador, sobre, solicitud.get());
                        } finally {
                            Arrays.fill(sobre, (byte) 0);
                        }
                    }
                } finally {
                    Arrays.fill(cuerpo, (byte) 0);
                }
            }
        }
        return esProcesada;
    }

    // Cinco parametros: conserva el socket, plazo, bytes exactos y correlacion sin duplicar estado.
    private boolean reenviar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador,
            byte[] sobre, SolicitudTransporte solicitud) throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (Socket tcp = new Socket()) {
            if (plazo.asociarSalida(tcp)) {
                try (SSLSocket core = transporte.connect(destino, tcp, temporizador)) {
                    if (m2m.escribirTrama(core.getOutputStream(), sobre)) {
                        esProcesada = entregarRespuesta(core, conexion, solicitud);
                    }
                }
            }
        }
        return esProcesada;
    }

    private boolean entregarRespuesta(SSLSocket core, SSLSocket conexion, SolicitudTransporte solicitud)
            throws IOException {
        boolean esProcesada = false;
        try (ResultadoLecturaTrama trama = respuestas.leerTrama(core.getInputStream())) {
            Optional<byte[]> contenido = trama.extraerContenido();
            if (contenido.isPresent()) {
                byte[] respuesta = contenido.get();
                try {
                    if (solicitud.esRespuestaNoDisponible(respuesta)) {
                        esProcesada = respuestas.escribirTrama(conexion.getOutputStream(), respuesta);
                    }
                } finally {
                    Arrays.fill(respuesta, (byte) 0);
                }
            }
        }
        return esProcesada;
    }
}
