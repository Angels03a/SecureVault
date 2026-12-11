package securevault.proxy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.function.LongSupplier;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transporte.PlazoConexion;
import securevault.common.transporte.TransporteTls;
import securevault.proxy.seguridad.LimitadorIp;

final class ReenviadorSolicitudes {
    private final TransporteTls transporte;
    private final InetSocketAddress direccionCore;
    private final AutenticadorM2m autenticador;
    private final LimitadorIp cuotaAcceso = LimitadorIp.paraAutenticacion(new LongSupplier() {
        @Override
        public long getAsLong() {
            return System.nanoTime();
        }
    });
    private final CodificadorTramas codificadorSolicitudesCliente =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
    private final CodificadorTramas codificadorSolicitudesM2m =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);

    ReenviadorSolicitudes(TransporteTls transporte, InetSocketAddress direccionCore, AutenticadorM2m autenticador) {
        this.transporte = transporte;
        this.direccionCore = direccionCore;
        this.autenticador = autenticador;
    }

    boolean procesar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador)
            throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (ResultadoLecturaTrama trama = codificadorSolicitudesCliente.leerTrama(conexion.getInputStream())) {
            ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
            if (contenido.esAceptado()) {
                byte[] cuerpoJson = contenido.obtenerValor();
                try {
                    ResultadoOperacion<SolicitudTransporte> solicitud = SolicitudTransporte.interpretar(cuerpoJson);
                    if (solicitud.esAceptado() && plazo.estaVigente()) {
                        esProcesada = procesarSolicitud(conexion, plazo, temporizador, cuerpoJson,
                                solicitud.obtenerValor());
                    }
                } finally {
                    Arrays.fill(cuerpoJson, (byte) 0);
                }
            }
        }
        return esProcesada;
    }

    // Cinco parametros por la frontera de transporte: no se duplican socket, plazo ni cuerpo autenticado.
    private boolean procesarSolicitud(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador,
            byte[] cuerpoJson, SolicitudTransporte solicitud) throws IOException, GeneralSecurityException {
        boolean esProcesada;
        if (!solicitud.obtenerAccion().requiereToken() && !cuotaAcceso.admitir(conexion.getInetAddress())) {
            CodificadorTramas codificadorRespuestas = new CodificadorTramas(solicitud.obtenerLimiteRespuesta());
            esProcesada = codificadorRespuestas.escribirTrama(conexion.getOutputStream(),
                    solicitud.crearRespuestaRechazo(CodigoRespuesta.RATE_LIMITED));
        } else {
            byte[] sobreM2m = autenticador.crearSobreAutenticado(cuerpoJson);
            try {
                esProcesada = reenviar(conexion, plazo, temporizador, sobreM2m, solicitud);
            } finally {
                Arrays.fill(sobreM2m, (byte) 0);
            }
        }
        return esProcesada;
    }

    // Cinco parametros: conserva el socket, plazo, bytes exactos y correlacion sin duplicar estado.
    private boolean reenviar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador,
            byte[] sobreM2m, SolicitudTransporte solicitud) throws IOException, GeneralSecurityException {
        boolean esProcesada = false;
        try (Socket tcp = new Socket()) {
            if (plazo.asociarSalida(tcp)) {
                try (SSLSocket conexionCore = transporte.conectar(direccionCore, tcp, temporizador)) {
                    if (codificadorSolicitudesM2m.escribirTrama(conexionCore.getOutputStream(), sobreM2m)) {
                        if (solicitud.obtenerAccion() == AccionProtocolo.AUDIT) {
                            TransporteTls.ampliarEsperaAuditoria(conexionCore, false);
                        }
                        esProcesada = entregarRespuesta(conexionCore, conexion, solicitud);
                    }
                }
            }
        }
        return esProcesada;
    }

    private boolean entregarRespuesta(SSLSocket conexionCore, SSLSocket conexion, SolicitudTransporte solicitud)
            throws IOException {
        boolean esProcesada = false;
        CodificadorTramas codificadorRespuestas = new CodificadorTramas(solicitud.obtenerLimiteRespuesta());
        try (ResultadoLecturaTrama trama = codificadorRespuestas.leerTrama(conexionCore.getInputStream())) {
            ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
            if (contenido.esAceptado()) {
                byte[] respuesta = contenido.obtenerValor();
                try {
                    ResultadoOperacion<RespuestaTransporte> interpretada = RespuestaTransporte.interpretar(respuesta,
                            solicitud);
                    if (interpretada.esAceptado()) {
                        try (RespuestaTransporte comprobada = interpretada.obtenerValor()) {
                            esProcesada = codificadorRespuestas.escribirTrama(conexion.getOutputStream(), respuesta);
                        }
                    }
                } finally {
                    Arrays.fill(respuesta, (byte) 0);
                }
            }
        }
        return esProcesada;
    }
}
