package securevault.client.comunicacion;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transport.ConfiguracionTls;
import securevault.common.transport.DiagnosticoFallo;
import securevault.common.transport.PlazoConexion;
import securevault.common.transport.TlsTransport;

/** Transporte inicial para la futura interfaz JavaFX; no realiza autenticacion local. */
public final class ConexionProxy {
    private static final Logger REGISTRO = Logger.getLogger(ConexionProxy.class.getName());
    private final TlsTransport transporte;
    private final InetSocketAddress destino;
    private final CodificadorTramas solicitudes = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
    private final CodificadorTramas respuestas = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);

    public ConexionProxy(TlsTransport transporte, InetSocketAddress destino) {
        this.transporte = transporte;
        this.destino = destino;
    }

    public static ConexionProxy cargar() throws IOException, GeneralSecurityException {
        TlsTransport transporte = TlsTransport.client(ConfiguracionTls.ruta("SV_PROXY_TLS_CERT"));
        InetSocketAddress destino = new InetSocketAddress(ConfiguracionEntorno.obtenerValorObligatorio("SV_PROXY_HOST"),
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_PROXY_PORT"));
        return new ConexionProxy(transporte, destino);
    }

    /** El consumidor conserva la propiedad del cuerpo y debe borrarlo tras el uso. */
    public ResultadoOperacion<CodigoRespuesta> enviar(byte[] cuerpo) {
        ResultadoOperacion<CodigoRespuesta> codigo = ResultadoOperacion.rechazado();
        try {
            ResultadoOperacion<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpo);
            if (solicitud.esAceptado()) {
                codigo = intercambiar(cuerpo, solicitud.obtenerValor());
            }
        } catch (SocketTimeoutException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Tiempo de espera del Proxy agotado", excepcion);
            codigo = ResultadoOperacion.fallido(Estado.TIEMPO_AGOTADO);
        } catch (SSLException | GeneralSecurityException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Fallo de seguridad en conexion al Proxy", excepcion);
            codigo = ResultadoOperacion.fallido(Estado.FALLO_SEGURIDAD);
        } catch (IOException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Fallo de transporte hacia el Proxy", excepcion);
            codigo = ResultadoOperacion.fallido(Estado.FALLO_TRANSPORTE);
        } catch (RuntimeException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado del transporte", excepcion);
            codigo = ResultadoOperacion.fallido(Estado.FALLO_TECNICO);
        }
        return codigo;
    }

    private ResultadoOperacion<CodigoRespuesta> intercambiar(byte[] cuerpo, SolicitudTransporte solicitud)
            throws IOException, GeneralSecurityException {
        ScheduledThreadPoolExecutor temporizador = new ScheduledThreadPoolExecutor(1);
        temporizador.setRemoveOnCancelPolicy(true);
        ResultadoOperacion<CodigoRespuesta> codigo = ResultadoOperacion.rechazado();
        try (Socket tcp = new Socket(); PlazoConexion plazo = new PlazoConexion(tcp, temporizador)) {
            try (SSLSocket proxy = transporte.connect(destino, tcp, temporizador)) {
                if (plazo.estaVigente() && solicitudes.escribirTrama(proxy.getOutputStream(), cuerpo)) {
                    codigo = leerRespuesta(proxy, solicitud);
                }
            }
        } finally {
            temporizador.shutdownNow();
        }
        return codigo;
    }

    private ResultadoOperacion<CodigoRespuesta> leerRespuesta(SSLSocket proxy, SolicitudTransporte solicitud)
            throws IOException {
        ResultadoOperacion<CodigoRespuesta> codigo = ResultadoOperacion.rechazado();
        try (ResultadoLecturaTrama trama = respuestas.leerTrama(proxy.getInputStream())) {
            ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
            if (contenido.esAceptado()) {
                byte[] respuesta = contenido.obtenerValor();
                try {
                    if (solicitud.esRespuestaNoDisponible(respuesta)) {
                        codigo = ResultadoOperacion.aceptado(CodigoRespuesta.UNAVAILABLE);
                    }
                } finally {
                    Arrays.fill(respuesta, (byte) 0);
                }
            }
        }
        return codigo;
    }
}
