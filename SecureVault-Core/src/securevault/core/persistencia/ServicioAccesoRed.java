package securevault.core.persistencia;

import java.time.Clock;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ConfiguracionInvalidaException;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transport.DiagnosticoFallo;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.ServicioTokenSesion;

/** Frontera entre el protocolo y el servicio transaccional; nunca emite token a partir de resultados tentativos. */
public final class ServicioAccesoRed {
    private static final Logger REGISTRO = Logger.getLogger(ServicioAccesoRed.class.getName());
    private final ServicioAutenticacion autenticacion;
    private final ServicioTokenSesion tokens;
    private final ServicioAutorizacion autorizacion;
    private final AtomicLong ultimoAviso = new AtomicLong(Long.MIN_VALUE);

    private ServicioAccesoRed(ServicioAutenticacion autenticacion, ServicioTokenSesion tokens,
            ServicioAutorizacion autorizacion) {
        this.autenticacion = autenticacion;
        this.tokens = tokens;
        this.autorizacion = autorizacion;
    }

    /** Sin activacion explicita se conserva la denegacion de infraestructura. */
    public static ResultadoOperacion<ServicioAccesoRed> cargar(ConexionesMysql conexiones, CifradoReposo cifrado) {
        String activacion = System.getenv("SV_AUTH_ENABLED");
        ResultadoOperacion<ServicioAccesoRed> servicio = ResultadoOperacion.rechazado();
        if ("true".equals(activacion)) {
            Clock reloj = Clock.systemUTC();
            UUID instalacion = cargarInstalacion();
            ServicioTokenSesion tokens = ServicioTokenSesion.cargar(reloj);
            servicio = ResultadoOperacion.aceptado(new ServicioAccesoRed(
                    new ServicioAutenticacion(conexiones, cifrado, instalacion, reloj), tokens,
                    new ServicioAutorizacion(conexiones, tokens, instalacion, reloj)));
        } else if (activacion != null && !"false".equals(activacion)) {
            throw new ConfiguracionInvalidaException("SV_AUTH_ENABLED debe ser true o false");
        }
        return servicio;
    }

    private static UUID cargarInstalacion() {
        String identificador = ConfiguracionEntorno.obtenerValorObligatorio("SV_INSTALLATION_ID");
        if (!identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new ConfiguracionInvalidaException("Identificador de instalacion invalido");
        }
        return UUID.fromString(identificador);
    }

    public byte[] responder(SolicitudTransporte transporte, byte[] cuerpo) {
        byte[] respuesta = transporte.crearRespuestaNoDisponible();
        if (!transporte.obtenerAccion().requiereToken()) {
            ResultadoOperacion<SolicitudAutenticacion> interpretada = SolicitudAutenticacion.interpretar(cuerpo);
            if (interpretada.esAceptado()) {
                try (SolicitudAutenticacion solicitud = interpretada.obtenerValor()) {
                    if (transporte.obtenerIdentificadorSolicitud().equals(solicitud.obtenerIdentificadorSolicitud())
                            && transporte.obtenerAccion() == solicitud.obtenerAccion()) {
                        ResultadoOperacion<ResultadoAutenticacion> confirmada = autenticacion.procesar(solicitud);
                        if (confirmada.esAceptado()) {
                            respuesta = crearRespuestaConfirmada(transporte, confirmada.obtenerValor());
                        }
                    }
                } catch (RuntimeException excepcion) {
                    notificarFallo(excepcion);
                }
            } else {
                respuesta = transporte.crearRespuestaRechazo(CodigoRespuesta.INVALID_REQUEST);
            }
        } else {
            respuesta = responderProtegida(transporte, cuerpo);
        }
        return respuesta;
    }

    private byte[] responderProtegida(SolicitudTransporte transporte, byte[] cuerpo) {
        byte[] respuesta = transporte.crearRespuestaRechazo(CodigoRespuesta.INVALID_REQUEST);
        ResultadoOperacion<SolicitudSesion> interpretada = SolicitudSesion.interpretar(cuerpo);
        if (interpretada.esAceptado()) {
            try (SolicitudSesion solicitud = interpretada.obtenerValor()) {
                SolicitudTransporte metadatos = solicitud.obtenerTransporte();
                if (transporte.obtenerIdentificadorSolicitud().equals(metadatos.obtenerIdentificadorSolicitud())
                        && transporte.obtenerAccion() == metadatos.obtenerAccion()) {
                    CodigoRespuesta codigo = autorizacion.procesar(solicitud);
                    if (codigo == CodigoRespuesta.OK && transporte.obtenerAccion() == AccionProtocolo.LOGOUT) {
                        respuesta = RespuestaTransporte.crearCierreSesion(transporte);
                    } else if (!codigo.esExitoso()) {
                        respuesta = transporte.crearRespuestaRechazo(codigo);
                    } else {
                        respuesta = transporte.crearRespuestaNoDisponible();
                    }
                }
            } catch (RuntimeException excepcion) {
                notificarFallo(excepcion);
                respuesta = transporte.crearRespuestaNoDisponible();
            }
        }
        return respuesta;
    }

    private byte[] crearRespuestaConfirmada(SolicitudTransporte solicitud, ResultadoAutenticacion acceso) {
        byte[] respuesta;
        if (acceso.obtenerEstado() == ResultadoAutenticacion.Estado.MFA_PENDIENTE) {
            VerificacionMfaAcceso verificacion = acceso.obtenerVerificacion().obtenerValor();
            respuesta = RespuestaTransporte.crearVerificacion(solicitud, verificacion.obtenerIdentificador(),
                    verificacion.obtenerVenceUtc());
        } else if (acceso.obtenerEstado() == ResultadoAutenticacion.Estado.MFA_CONFIRMADA) {
            // procesar() ya confirmo y cerro la transaccion. No se usa el metodo tentativo de pruebas.
            String token = tokens.emitir(acceso.obtenerUsuarioConfirmado().obtenerValor());
            respuesta = RespuestaTransporte.crearSesion(solicitud, token);
        } else {
            respuesta = solicitud.crearRespuestaRechazo(acceso.obtenerCodigo());
        }
        return respuesta;
    }

    private void notificarFallo(RuntimeException excepcion) {
        long ahora = System.nanoTime();
        long anterior = ultimoAviso.get();
        if ((anterior == Long.MIN_VALUE || ahora - anterior >= TimeUnit.SECONDS.toNanos(30))
                && ultimoAviso.compareAndSet(anterior, ahora)) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado al responder control de acceso",
                    excepcion);
        }
    }
}
