package securevault.client.comunicacion;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import javax.net.ssl.SSLSocket;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transport.ConfiguracionTls;
import securevault.common.transport.PlazoConexion;
import securevault.common.transport.TlsTransport;

/** Transporte inicial para la futura interfaz JavaFX; no realiza autenticacion local. */
public final class ConexionProxy {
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
    public Optional<CodigoRespuesta> enviar(byte[] cuerpo) throws IOException, GeneralSecurityException {
        Optional<CodigoRespuesta> codigo = Optional.empty();
        Optional<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpo);
        if (solicitud.isPresent()) {
            codigo = intercambiar(cuerpo, solicitud.get());
        }
        return codigo;
    }

    private Optional<CodigoRespuesta> intercambiar(byte[] cuerpo, SolicitudTransporte solicitud)
            throws IOException, GeneralSecurityException {
        ScheduledThreadPoolExecutor temporizador = new ScheduledThreadPoolExecutor(1);
        temporizador.setRemoveOnCancelPolicy(true);
        Optional<CodigoRespuesta> codigo = Optional.empty();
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

    private Optional<CodigoRespuesta> leerRespuesta(SSLSocket proxy, SolicitudTransporte solicitud) throws IOException {
        Optional<CodigoRespuesta> codigo = Optional.empty();
        try (ResultadoLecturaTrama trama = respuestas.leerTrama(proxy.getInputStream())) {
            Optional<byte[]> contenido = trama.extraerContenido();
            if (contenido.isPresent()) {
                byte[] respuesta = contenido.get();
                try {
                    if (solicitud.esRespuestaNoDisponible(respuesta)) {
                        codigo = Optional.of(CodigoRespuesta.UNAVAILABLE);
                    }
                } finally {
                    Arrays.fill(respuesta, (byte) 0);
                }
            }
        }
        return codigo;
    }
}
