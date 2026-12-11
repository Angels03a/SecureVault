package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.PerfilSesion;
import securevault.core.seguridad.IdentidadSesion;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.ServicioTokenSesion;

/** Frontera entre el protocolo y el servicio transaccional; nunca emite token a partir de resultados tentativos. */
public final class ServicioAccesoRed {
    private static final Logger REGISTRO = Logger.getLogger(ServicioAccesoRed.class.getName());
    private final ServicioAutenticacion autenticacion;
    private final ServicioTokenSesion tokens;
    private final ServicioAutorizacion autorizacion;
    private final RegistroClavesFirma registroFinanciero;
    private final AtomicLong ultimoAviso = new AtomicLong(Long.MIN_VALUE);

    ServicioAccesoRed(ServicioAutenticacion autenticacion, ServicioTokenSesion tokens,
            ServicioAutorizacion autorizacion, RegistroClavesFirma registroFinanciero) {
        this.autenticacion = autenticacion;
        this.tokens = tokens;
        this.autorizacion = autorizacion;
        this.registroFinanciero = registroFinanciero;
    }

    /** La creacion exige activacion explicita, registro anclado y esquema financiero disponible. */
    public static ResultadoOperacion<ServicioAccesoRed> cargar(ConexionesMysql conexiones, CifradoReposo cifrado)
            throws IOException, GeneralSecurityException, SQLException {
        boolean esAccesoActivo = leerActivacion("SV_AUTH_ENABLED");
        boolean esFinanzaActiva = leerActivacion("SV_FINANCE_ENABLED");
        ResultadoOperacion<ServicioAccesoRed> servicio = ResultadoOperacion.rechazado();
        boolean esAuditoriaActiva = leerActivacion("SV_AUDIT_ENABLED");
        if (leerActivacion("SV_CHECKPOINT_ENABLED") && !esAuditoriaActiva) {
            throw new ExcepcionConfiguracionInvalida("El checkpoint requiere auditoria habilitada");
        }
        if (esAuditoriaActiva && !esFinanzaActiva) {
            throw new ExcepcionConfiguracionInvalida("La auditoria requiere el registro financiero habilitado");
        }
        if (esFinanzaActiva && !esAccesoActivo) {
            throw new ExcepcionConfiguracionInvalida("Las ordenes requieren autenticacion humana");
        }
        if (esAccesoActivo) {
            Clock reloj = Clock.systemUTC();
            UUID instalacion = cargarInstalacion();
            if (esFinanzaActiva) {
                servicio = ResultadoOperacion.aceptado(cargarFinanzas(conexiones, cifrado, reloj));
            } else {
                ServicioTokenSesion tokens = ServicioTokenSesion.cargar(reloj);
                servicio = ResultadoOperacion.aceptado(new ServicioAccesoRed(
                        new ServicioAutenticacion(conexiones, cifrado, instalacion, reloj), tokens,
                        new ServicioAutorizacion(conexiones, tokens, instalacion, reloj), null));
            }
        }
        return servicio;
    }

    private static boolean leerActivacion(String nombre) {
        String activacion = System.getenv(nombre);
        if (activacion != null && !"false".equals(activacion) && !"true".equals(activacion)) {
            throw new ExcepcionConfiguracionInvalida(nombre + " debe ser true o false");
        }
        return "true".equals(activacion);
    }

    private static ServicioAccesoRed cargarFinanzas(ConexionesMysql conexiones, CifradoReposo cifrado, Clock reloj)
            throws IOException, GeneralSecurityException, SQLException {
        ResultadoOperacion<RegistroClavesFirma> carga = RegistroClavesFirma.cargarConfigurado();
        if (!carga.esAceptado()) {
            throw new ExcepcionConfiguracionInvalida("Registro financiero de claves no autenticado");
        }
        verificarEsquemaFinanciero(conexiones);
        RegistroClavesFirma registro = carga.obtenerValor();
        UUID instalacion = cargarInstalacion();
        ServicioTokenSesion tokens = ServicioTokenSesion.cargarParaRegistro(reloj, registro);
        RepositorioOrdenesJdbc ordenes = new RepositorioOrdenesJdbc(cifrado);
        AnclajeBitacora anclaje = null;
        if (leerActivacion("SV_CHECKPOINT_ENABLED")) {
            anclaje = AnclajeBitacora.cargar(instalacion, reloj);
        }
        BitacoraSeguridadJdbc bitacora = new BitacoraSeguridadJdbc(instalacion, anclaje);
        ServicioCreacionOrden creacion = new ServicioCreacionOrden(ordenes, registro, bitacora, reloj);
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(ordenes, registro, bitacora, reloj);
        ServicioResolucionOrden resoluciones = new ServicioResolucionOrden(ordenes, cifrado, registro, bitacora, reloj);
        ServicioAuditoria auditoria = null;
        if (leerActivacion("SV_AUDIT_ENABLED")) {
            auditoria = new ServicioAuditoria(instalacion, reloj,
                    new VerificadorEvidenciaAuditoria(ordenes, cifrado, registro, reloj), anclaje);
        }
        return new ServicioAccesoRed(new ServicioAutenticacion(conexiones, cifrado, bitacora, reloj), tokens,
                new ServicioAutorizacion(conexiones, tokens, bitacora, reloj, creacion, consultas, resoluciones,
                        auditoria),
                registro);
    }

    private static void verificarEsquemaFinanciero(ConexionesMysql conexiones) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT actor_id,accion,request_id,orden_id,digest_intencion,vinculo_cifrado "
                + "FROM idempotencia_financiera WHERE 1=0"); ResultSet filas = consulta.executeQuery()) {
            if (filas.next()) {
                throw new SQLException("Comprobacion de esquema financiero invalida");
            }
            verificarEsquemaResolucion(conexion);
        }
    }

    private static void verificarEsquemaResolucion(Connection conexion) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT d.id,r.orden_id FROM desafios_decision d CROSS JOIN resoluciones_orden r WHERE 1=0");
                ResultSet filas = consulta.executeQuery()) {
            if (filas.next()) {
                throw new SQLException("Comprobacion de esquema de resolucion invalida");
            }
        }
    }

    public boolean estanHabilitadasFinanzas() {
        return registroFinanciero != null;
    }

    private static UUID cargarInstalacion() {
        String identificador = ConfiguracionEntorno.obtenerValorObligatorio("SV_INSTALLATION_ID");
        if (!identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new ExcepcionConfiguracionInvalida("Identificador de instalacion invalido");
        }
        return UUID.fromString(identificador);
    }

    public byte[] responder(SolicitudTransporte transporte, byte[] cuerpo) {
        byte[] respuesta = transporte.crearRespuestaNoDisponible();
        try {
            if (registroFinanciero == null || registroFinanciero.sigueInstalado()) {
                respuesta = responderHabilitada(transporte, cuerpo);
            } else {
                throw new GeneralSecurityException("Registro de claves cambio; reinicio requerido");
            }
        } catch (IOException | GeneralSecurityException excepcion) {
            notificarFallo(excepcion);
        }
        return respuesta;
    }

    private byte[] responderHabilitada(SolicitudTransporte transporte, byte[] cuerpo) {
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
        try {
            ResultadoOperacion<SolicitudSesion> interpretada;
            if (estanHabilitadasFinanzas() && transporte.obtenerAccion() == AccionProtocolo.CREATE_ORDER) {
                interpretada = SolicitudSesion.interpretarCreacionOrden(cuerpo);
            } else {
                interpretada = SolicitudSesion.interpretar(cuerpo);
            }
            if (interpretada.esAceptado()) {
                try (SolicitudSesion solicitud = interpretada.obtenerValor()) {
                    respuesta = responderSolicitudProtegida(transporte, solicitud);
                }
            }
        } catch (GeneralSecurityException | RuntimeException excepcion) {
            notificarFallo(excepcion);
            respuesta = transporte.crearRespuestaNoDisponible();
        }
        return respuesta;
    }

    private byte[] responderSolicitudProtegida(SolicitudTransporte transporte, SolicitudSesion solicitud) {
        byte[] respuesta = transporte.crearRespuestaRechazo(CodigoRespuesta.INVALID_REQUEST);
        SolicitudTransporte metadatos = solicitud.obtenerTransporte();
        if (transporte.coincideCon(metadatos)) {
            try (ResultadoAutorizacion resultado = autorizacion.procesarConfirmado(solicitud)) {
                respuesta = codificarConfirmada(metadatos, solicitud, resultado);
            }
        }
        return respuesta;
    }

    private byte[] codificarConfirmada(SolicitudTransporte transporte, SolicitudSesion solicitud,
            ResultadoAutorizacion resultado) {
        CodigoRespuesta codigo = resultado.obtenerCodigo();
        byte[] respuesta = transporte.crearRespuestaNoDisponible();
        if (!codigo.esExitoso()) {
            respuesta = transporte.crearRespuestaRechazo(codigo);
        } else if (transporte.obtenerAccion().esConsultaOrden()
                || transporte.obtenerAccion() == AccionProtocolo.DECISION_CHALLENGE
                || transporte.obtenerAccion() == AccionProtocolo.AUDIT) {
            ResultadoOperacion<byte[]> consulta = resultado.transferirRespuesta();
            if (!consulta.esAceptado()) {
                throw new IllegalStateException("Operacion confirmada sin respuesta");
            }
            respuesta = consulta.obtenerValor();
        } else if (transporte.obtenerAccion() == AccionProtocolo.RESOLVE_ORDER) {
            respuesta = RespuestaTransporte.crearResolucionConfirmada(transporte);
        } else if (transporte.obtenerAccion() == AccionProtocolo.LOGOUT) {
            respuesta = RespuestaTransporte.crearCierreSesion(transporte);
        } else if (transporte.obtenerAccion() == AccionProtocolo.CREATE_ORDER
                && solicitud.obtenerOrdenFirmada().esAceptado()) {
            String orden = solicitud.obtenerOrdenFirmada().obtenerValor().obtenerOrden()
                    .obtenerIdentificadorOrden();
            respuesta = RespuestaTransporte.crearOrdenConfirmada(transporte, UUID.fromString(orden));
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
            respuesta = crearSesionConfirmada(solicitud, acceso);
        } else {
            respuesta = solicitud.crearRespuestaRechazo(acceso.obtenerCodigo());
        }
        return respuesta;
    }

    private byte[] crearSesionConfirmada(SolicitudTransporte solicitud, ResultadoAutenticacion acceso) {
        UUID usuario = acceso.obtenerUsuarioConfirmado().obtenerValor();
        String token = tokens.emitir(usuario);
        ResultadoOperacion<IdentidadSesion> identidad = tokens.validar(token);
        byte[] respuesta = solicitud.crearRespuestaNoDisponible();
        if (identidad.esAceptado()) {
            PerfilSesion.Rol rol = PerfilSesion.Rol.valueOf(acceso.obtenerRolConfirmado().obtenerValor());
            ResultadoOperacion<PerfilSesion> perfil = PerfilSesion.crear(usuario, rol,
                    identidad.obtenerValor().obtenerVenceUtc());
            if (perfil.esAceptado()) {
                respuesta = RespuestaTransporte.crearSesion(solicitud, token, perfil.obtenerValor());
            }
        }
        return respuesta;
    }

    private void notificarFallo(Exception excepcion) {
        long ahora = System.nanoTime();
        long anterior = ultimoAviso.get();
        if ((anterior == Long.MIN_VALUE || ahora - anterior >= TimeUnit.SECONDS.toNanos(30))
                && ultimoAviso.compareAndSet(anterior, ahora)) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado al responder control de acceso",
                    excepcion);
        }
    }
}
