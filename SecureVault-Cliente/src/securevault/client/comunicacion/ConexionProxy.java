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
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transporte.ConfiguracionTls;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.common.transporte.PlazoConexion;
import securevault.common.transporte.TransporteTls;

/** Transporte inicial para la futura interfaz JavaFX; no realiza autenticacion local. */
public final class ConexionProxy {
    private static final Logger REGISTRO = Logger.getLogger(ConexionProxy.class.getName());
    private final TransporteTls transporte;
    private final InetSocketAddress destino;
    private final CodificadorTramas solicitudes = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);

    public ConexionProxy(TransporteTls transporte, InetSocketAddress destino) {
        this.transporte = transporte;
        this.destino = destino;
    }

    public static ConexionProxy cargar() throws IOException, GeneralSecurityException {
        TransporteTls transporte = TransporteTls.crearCliente(ConfiguracionTls.ruta("SV_PROXY_TLS_CERT"));
        InetSocketAddress destino = new InetSocketAddress(ConfiguracionEntorno.obtenerValorObligatorio("SV_PROXY_HOST"),
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_PROXY_PORT"));
        return new ConexionProxy(transporte, destino);
    }

    /** Compatibilidad de diagnostico: solo informa el codigo; no conserva ni acredita una sesion. */
    public ResultadoOperacion<CodigoRespuesta> enviar(byte[] cuerpo) {
        ResultadoOperacion<RespuestaTransporte> respuesta = enviarConRespuesta(cuerpo);
        ResultadoOperacion<CodigoRespuesta> codigo = ResultadoOperacion.rechazado();
        if (respuesta.esAceptado()) {
            try (RespuestaTransporte recibida = respuesta.obtenerValor()) {
                codigo = ResultadoOperacion.aceptado(recibida.obtenerCodigo());
            }
        } else if (respuesta.obtenerEstado() != Estado.RECHAZADO) {
            codigo = ResultadoOperacion.fallido(respuesta.obtenerEstado());
        }
        return codigo;
    }

    /** El consumidor limpia el cuerpo y cierra la respuesta; los tokens se transfieren una sola vez. */
    public ResultadoOperacion<RespuestaTransporte> enviarConRespuesta(byte[] cuerpo) {
        ResultadoOperacion<RespuestaTransporte> respuesta = ResultadoOperacion.rechazado();
        try {
            ResultadoOperacion<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpo);
            if (solicitud.esAceptado()) {
                respuesta = intercambiar(cuerpo, solicitud.obtenerValor());
            }
        } catch (SocketTimeoutException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Tiempo de espera del Proxy agotado", excepcion);
            respuesta = ResultadoOperacion.fallido(Estado.TIEMPO_AGOTADO);
        } catch (SSLException | GeneralSecurityException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Fallo de seguridad en conexion al Proxy", excepcion);
            respuesta = ResultadoOperacion.fallido(Estado.FALLO_SEGURIDAD);
        } catch (IOException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Fallo de transporte hacia el Proxy", excepcion);
            respuesta = ResultadoOperacion.fallido(Estado.FALLO_TRANSPORTE);
        } catch (RuntimeException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado del transporte", excepcion);
            respuesta = ResultadoOperacion.fallido(Estado.FALLO_TECNICO);
        }
        return respuesta;
    }

    private ResultadoOperacion<RespuestaTransporte> intercambiar(byte[] cuerpo, SolicitudTransporte solicitud)
            throws IOException, GeneralSecurityException {
        ScheduledThreadPoolExecutor temporizador = new ScheduledThreadPoolExecutor(1);
        temporizador.setRemoveOnCancelPolicy(true);
        ResultadoOperacion<RespuestaTransporte> respuesta = ResultadoOperacion.rechazado();
        try (Socket tcp = new Socket(); PlazoConexion plazo = new PlazoConexion(tcp, temporizador)) {
            try (SSLSocket proxy = transporte.conectar(destino, tcp, temporizador)) {
                if (plazo.estaVigente() && solicitudes.escribirTrama(proxy.getOutputStream(), cuerpo)) {
                    if (solicitud.obtenerAccion() == AccionProtocolo.AUDIT) {
                        TransporteTls.ampliarEsperaAuditoria(proxy, true);
                    }
                    respuesta = leerRespuesta(proxy, solicitud);
                }
            }
        } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
            if (respuesta.esAceptado()) {
                respuesta.obtenerValor().close();
            }
            throw excepcion;
        } finally {
            temporizador.shutdownNow();
        }
        return respuesta;
    }

    private ResultadoOperacion<RespuestaTransporte> leerRespuesta(SSLSocket proxy, SolicitudTransporte solicitud)
            throws IOException {
        ResultadoOperacion<RespuestaTransporte> respuesta = ResultadoOperacion.rechazado();
        CodificadorTramas respuestas = new CodificadorTramas(solicitud.obtenerLimiteRespuesta());
        try (ResultadoLecturaTrama trama = respuestas.leerTrama(proxy.getInputStream())) {
            ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
            if (contenido.esAceptado()) {
                byte[] cuerpoRespuesta = contenido.obtenerValor();
                try {
                    respuesta = RespuestaTransporte.interpretar(cuerpoRespuesta, solicitud);
                } finally {
                    Arrays.fill(cuerpoRespuesta, (byte) 0);
                }
            }
        }
        return respuesta;
    }
}
