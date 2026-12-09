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
import securevault.core.persistencia.ServicioAccesoRed;

final class ReceptorSolicitudes {
    private final AutenticadorM2m autenticador;
    private final RegistroNonces registroNonces;
    private final ResultadoOperacion<ServicioAccesoRed> acceso;
    private final CodificadorTramas codificadorSolicitudesM2m =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private final CodificadorTramas codificadorRespuestas =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);

    ReceptorSolicitudes(AutenticadorM2m autenticador, RegistroNonces registroNonces,
            ResultadoOperacion<ServicioAccesoRed> acceso) {
        this.autenticador = autenticador;
        this.registroNonces = registroNonces;
        this.acceso = acceso;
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
                byte[] respuesta = crearRespuesta(solicitud.obtenerValor(), cuerpoJson);
                try {
                    esProcesada = codificadorRespuestas.escribirTrama(conexion.getOutputStream(), respuesta);
                } finally {
                    Arrays.fill(respuesta, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(cuerpoJson, (byte) 0);
        }
        return esProcesada;
    }
    private byte[] crearRespuesta(SolicitudTransporte solicitud, byte[] cuerpoJson) {
        byte[] respuesta;
        if (acceso.esAceptado() && !solicitud.obtenerAccion().requiereToken()) {
            respuesta = acceso.obtenerValor().responder(solicitud, cuerpoJson);
        } else {
            // Un MAC valido ni un token no verificado conceden permisos de usuario.
            respuesta = solicitud.crearRespuestaNoDisponible();
        }
        return respuesta;
    }
}
