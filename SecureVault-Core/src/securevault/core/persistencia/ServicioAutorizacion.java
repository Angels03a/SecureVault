package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.ServicioTokenSesion;

/** Autoridad por accion; bloqueo de cuenta, rol vigente, revocacion y efecto bajo la misma transaccion. */
final class ServicioAutorizacion {
    private static final Logger REGISTRO = Logger.getLogger(ServicioAutorizacion.class.getName());
    private final ConexionesMysql conexiones;
    private final ServicioTokenSesion tokens;
    private final BitacoraSeguridadJdbc bitacora;
    private final Clock reloj;
    private final ServicioCreacionOrden creacion;
    private final ServicioConsultaOrden consultas;
    private final ServicioResolucionOrden resoluciones;
    private final ServicioAuditoria auditoria;
    private final AtomicLong ultimoAviso = new AtomicLong(Long.MIN_VALUE);

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            UUID identificadorInstalacion, Clock reloj) {
        this(conexiones, tokens, identificadorInstalacion, reloj, null);
    }

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            UUID identificadorInstalacion, Clock reloj, ServicioCreacionOrden creacion) {
        this(conexiones, tokens, identificadorInstalacion, reloj, creacion, null);
    }

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            UUID identificadorInstalacion, Clock reloj, ServicioCreacionOrden creacion,
            ServicioConsultaOrden consultas) {
        this(conexiones, tokens, identificadorInstalacion, reloj, creacion, consultas, null);
    }

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            UUID identificadorInstalacion, Clock reloj, ServicioCreacionOrden creacion,
            ServicioConsultaOrden consultas, ServicioResolucionOrden resoluciones) {
        this(conexiones, tokens, identificadorInstalacion, reloj, creacion, consultas, resoluciones, null);
    }

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            UUID identificadorInstalacion, Clock reloj, ServicioCreacionOrden creacion,
            ServicioConsultaOrden consultas, ServicioResolucionOrden resoluciones, ServicioAuditoria auditoria) {
        this(conexiones, tokens, new BitacoraSeguridadJdbc(identificadorInstalacion), reloj, creacion, consultas,
                resoluciones, auditoria);
    }

    ServicioAutorizacion(ConexionesMysql conexiones, ServicioTokenSesion tokens,
            BitacoraSeguridadJdbc bitacora, Clock reloj, ServicioCreacionOrden creacion,
            ServicioConsultaOrden consultas, ServicioResolucionOrden resoluciones, ServicioAuditoria auditoria) {
        if (conexiones == null || tokens == null || reloj == null || (consultas != null && creacion == null)
                || (resoluciones != null && consultas == null)) {
            throw new IllegalArgumentException("Configuracion de autorizacion incompleta");
        }
        this.conexiones = conexiones;
        this.tokens = tokens;
        this.reloj = reloj;
        this.creacion = creacion;
        this.consultas = consultas;
        this.resoluciones = resoluciones;
        if (bitacora == null) {
            throw new IllegalArgumentException("Bitacora requerida");
        }
        this.bitacora = bitacora;
        this.auditoria = auditoria;
    }

    /** Conserva el contrato de las pruebas y de los consumidores que solo requieren el codigo. */
    CodigoRespuesta procesar(SolicitudSesion solicitud) {
        CodigoRespuesta codigo;
        try (ResultadoAutorizacion resultado = procesarConfirmado(solicitud)) {
            codigo = resultado.obtenerCodigo();
        }
        return codigo;
    }

    /** Los bytes sensibles solo se transfieren despues del commit y cierre de la conexion. */
    ResultadoAutorizacion procesarConfirmado(SolicitudSesion solicitud) {
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
        if (solicitud != null) {
            try {
                ResultadoOperacion<IdentidadSesion> identidad = validarSesion(solicitud);
                try (Connection conexion = conexiones.abrir()) {
                    resultado = confirmarTransaccion(conexion, solicitud, identidad);
                }
                resultado.marcarConfirmado();
            } catch (SQLException excepcion) {
                resultado.close();
                conexiones.notificarFallo(excepcion);
                resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
            } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
                resultado.close();
                notificarFallo(excepcion);
                resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
            }
        }
        return resultado;
    }

    private ResultadoOperacion<IdentidadSesion> validarSesion(SolicitudSesion solicitud) {
        ResultadoOperacion<IdentidadSesion> identidad = ResultadoOperacion.rechazado();
        ResultadoOperacion<char[]> lectura = solicitud.consumirToken();
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                // Auth0 exige String; no conservar la copia mas alla de la verificacion.
                identidad = tokens.validar(new String(caracteres));
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return identidad;
    }

    private ResultadoAutorizacion confirmarTransaccion(Connection conexion, SolicitudSesion solicitud,
            ResultadoOperacion<IdentidadSesion> identidad) throws SQLException, IOException, GeneralSecurityException {
        conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        conexion.setAutoCommit(false);
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
        try {
            SolicitudTransporte transporte = solicitud.obtenerTransporte();
            resultado = evaluarEnTransaccion(conexion, transporte, identidad, solicitud);
            if (resultado.obtenerCodigo() == CodigoRespuesta.OK && (esNegocioHabilitado(transporte.obtenerAccion())
                    || transporte.obtenerAccion() == AccionProtocolo.AUDIT)) {
                if (esNegocioHabilitado(transporte.obtenerAccion())) {
                    creacion.exigirRegistroVigente();
                }
                if (requiereRevalidarVigencia(transporte.obtenerAccion())
                        && !tokens.estaVigente(identidad.obtenerValor())) {
                    resultado.close();
                    conexion.rollback();
                    registrarVencimiento(conexion, transporte, identidad.obtenerValor());
                    resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAUTHENTICATED);
                }
            }
            conexion.commit();
        } catch (SQLException | IOException | GeneralSecurityException | RuntimeException excepcion) {
            resultado.close();
            conexiones.revertir(conexion, excepcion);
            throw excepcion;
        }
        return resultado;
    }

    /** Registra el rechazo sin conservar un evento exitoso de una consulta vencida. */
    private void registrarVencimiento(Connection conexion, SolicitudTransporte transporte, IdentidadSesion identidad)
            throws SQLException, GeneralSecurityException {
        bitacora.registrar(conexion, new EventoBitacora(obtenerInstante(),
                transporte.obtenerIdentificadorSolicitud().toString(),
                identidad.obtenerIdentificadorUsuario().toString(),
                null, transporte.obtenerAccion().name(), null, CodigoRespuesta.UNAUTHENTICATED.name(),
                "TOKEN_EXPIRADO", null));
    }

    /** Resultado tentativo interno para pruebas; no concede permisos fuera de la transaccion. */
    CodigoRespuesta procesarEnTransaccion(Connection conexion, SolicitudTransporte solicitud,
            ResultadoOperacion<IdentidadSesion> identidad) throws SQLException, GeneralSecurityException {
        CodigoRespuesta codigo;
        try (ResultadoAutorizacion resultado = evaluarEnTransaccion(conexion, solicitud, identidad, null)) {
            codigo = resultado.obtenerCodigo();
        } catch (IOException excepcion) {
            throw new GeneralSecurityException("Fallo de registro en transaccion de autorizacion", excepcion);
        }
        return codigo;
    }

    // Cuatro parametros: metadatos, identidad verificada, evidencia opcional y transaccion del llamador.
    private ResultadoAutorizacion evaluarEnTransaccion(Connection conexion, SolicitudTransporte solicitud,
            ResultadoOperacion<IdentidadSesion> identidad, SolicitudSesion solicitudCompleta)
            throws SQLException, IOException, GeneralSecurityException {
        if (conexion.getAutoCommit() || conexion.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Autorizacion requiere transaccion READ COMMITTED");
        }
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAUTHENTICATED);
        if (identidad.esAceptado()) {
            resultado = evaluarSesion(conexion, solicitud, identidad.obtenerValor(), solicitudCompleta);
        } else {
            bitacora.registrar(conexion, new EventoBitacora(obtenerInstante(),
                    solicitud.obtenerIdentificadorSolicitud().toString(), null, null,
                    solicitud.obtenerAccion().name(), null, resultado.obtenerCodigo().name(), "TOKEN_INVALIDO", null));
        }
        return resultado;
    }

    // Cuatro parametros: conserva evidencia y contexto autenticado mientras se bloquea la cuenta.
    private ResultadoAutorizacion evaluarSesion(Connection conexion, SolicitudTransporte solicitud,
            IdentidadSesion identidad, SolicitudSesion solicitudCompleta)
            throws SQLException, IOException, GeneralSecurityException {
        ResultadoOperacion<AccesoUsuarioJdbc> usuario = AccesoUsuarioJdbc.bloquearUsuario(conexion,
                identidad.obtenerIdentificadorUsuario());
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAUTHENTICATED);
        if (usuario.esAceptado()) {
            if (requiereRevalidarVigencia(solicitud.obtenerAccion()) && !tokens.estaVigente(identidad)) {
                registrarVencimiento(conexion, solicitud, identidad);
            } else {
                resultado = evaluarCuenta(conexion, solicitud, identidad, solicitudCompleta, usuario.obtenerValor());
            }
        } else {
            bitacora.registrar(conexion, new EventoBitacora(obtenerInstante(),
                    solicitud.obtenerIdentificadorSolicitud().toString(),
                    identidad.obtenerIdentificadorUsuario().toString(),
                    null, solicitud.obtenerAccion().name(), null, resultado.obtenerCodigo().name(),
                    "CUENTA_NO_DISPONIBLE", null));
        }
        return resultado;
    }

    // Cinco parametros: conserva la cuenta bloqueada y la solicitud propietaria del OTP, sin duplicar identidad.
    private ResultadoAutorizacion evaluarCuenta(Connection conexion, SolicitudTransporte solicitud,
            IdentidadSesion identidad, SolicitudSesion solicitudCompleta, AccesoUsuarioJdbc usuario)
            throws SQLException, IOException, GeneralSecurityException {
        String rol = usuario.consultarRol();
        CodigoRespuesta codigo = CodigoRespuesta.UNAUTHENTICATED;
        String motivo = "SESION_REVOCADA";
        ResultadoAutorizacion resultado;
        boolean esAutorizada = false;
        if (!esRolConocido(rol)) {
            rol = null;
            codigo = CodigoRespuesta.FORBIDDEN;
            motivo = "ROL_NO_PERMITIDO";
        } else if (estaRevocada(conexion, identidad.obtenerIdentificadorSesion())) {
            motivo = "SESION_REVOCADA";
        } else if (!tienePermiso(solicitud.obtenerAccion(), rol)) {
            codigo = CodigoRespuesta.FORBIDDEN;
            motivo = "ROL_NO_PERMITIDO";
        } else {
            esAutorizada = true;
        }
        if (esAutorizada) {
            resultado = ejecutarAutorizada(conexion, solicitud, identidad, solicitudCompleta, usuario);
        } else {
            resultado = new ResultadoAutorizacion(codigo);
            registrarResultado(conexion, solicitud, identidad, rol, codigo, motivo);
        }
        return resultado;
    }

    // Cinco parametros: mantiene el contrato de pruebas de metadatos y la solicitud completa del cliente real.
    private ResultadoAutorizacion ejecutarAutorizada(Connection conexion, SolicitudTransporte solicitud,
            IdentidadSesion identidad, SolicitudSesion solicitudCompleta, AccesoUsuarioJdbc usuario)
            throws SQLException, IOException, GeneralSecurityException {
        AccionProtocolo accion = solicitud.obtenerAccion();
        ResultadoAutorizacion resultado;
        if (accion == AccionProtocolo.LOGOUT) {
            registrarRevocacion(conexion, identidad);
            resultado = new ResultadoAutorizacion(CodigoRespuesta.OK);
            registrarResultado(conexion, solicitud, identidad, usuario.consultarRol(), CodigoRespuesta.OK,
                    "SESION_REVOCADA");
        } else if (accion == AccionProtocolo.CREATE_ORDER && creacion != null) {
            ResultadoOperacion<OrdenFirmada> evidencia = obtenerEvidenciaCreacion(solicitudCompleta);
            resultado = new ResultadoAutorizacion(creacion.procesar(conexion, solicitud, identidad, evidencia));
        } else if (accion.esConsultaOrden() && consultas != null) {
            resultado = consultas.procesar(conexion, solicitud, identidad);
        } else if (esAuditoriaHabilitada(accion, solicitudCompleta)) {
            resultado = auditoria.procesar(conexion, solicitud, identidad);
        } else if (accion.esDecisionOrden() && resoluciones != null && solicitudCompleta != null) {
            resultado = resoluciones.procesar(conexion, solicitudCompleta, identidad, usuario);
        } else {
            resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
            registrarResultado(conexion, solicitud, identidad, usuario.consultarRol(), CodigoRespuesta.UNAVAILABLE,
                    "OPERACION_NO_HABILITADA");
        }
        return resultado;
    }

    private static ResultadoOperacion<OrdenFirmada> obtenerEvidenciaCreacion(SolicitudSesion solicitud) {
        ResultadoOperacion<OrdenFirmada> evidencia = ResultadoOperacion.rechazado();
        if (solicitud != null) {
            evidencia = solicitud.obtenerOrdenFirmada();
        }
        return evidencia;
    }

    private boolean esAuditoriaHabilitada(AccionProtocolo accion, SolicitudSesion solicitud) {
        return accion == AccionProtocolo.AUDIT && solicitud != null && auditoria != null;
    }

    // Seis parametros: campos independientes del evento de autorizacion sin retener credenciales.
    private void registrarResultado(Connection conexion, SolicitudTransporte solicitud, IdentidadSesion identidad,
            String rol, CodigoRespuesta codigo, String motivo) throws SQLException, GeneralSecurityException {
        bitacora.registrar(conexion, new EventoBitacora(obtenerInstante(),
                solicitud.obtenerIdentificadorSolicitud().toString(),
                identidad.obtenerIdentificadorUsuario().toString(),
                rol, solicitud.obtenerAccion().name(), null, codigo.name(), motivo, null));
    }

    private boolean esNegocioHabilitado(AccionProtocolo accion) {
        return (accion == AccionProtocolo.CREATE_ORDER && creacion != null)
                || (accion.esConsultaOrden() && consultas != null)
                || (accion.esDecisionOrden() && resoluciones != null);
    }

    private static boolean requiereRevalidarVigencia(AccionProtocolo accion) {
        return accion.esConsultaOrden() || accion.esDecisionOrden() || accion == AccionProtocolo.AUDIT;
    }

    private static boolean esRolConocido(String rol) {
        return "OPERADOR".equals(rol) || "SUPERVISOR".equals(rol) || "AUDITOR".equals(rol);
    }

    static boolean tienePermiso(AccionProtocolo accion, String rol) {
        boolean permitido = false;
        if (accion != null) {
            switch (accion) {
                case CREATE_ORDER:
                    permitido = "OPERADOR".equals(rol);
                    break;
                case LIST_PENDING:
                case GET_ORDER:
                case DECISION_CHALLENGE:
                case RESOLVE_ORDER:
                    permitido = "SUPERVISOR".equals(rol);
                    break;
                case AUDIT:
                    permitido = "AUDITOR".equals(rol);
                    break;
                case LOGOUT:
                    permitido = esRolConocido(rol);
                    break;
                default:
                    break;
            }
        }
        return permitido;
    }

    private static boolean estaRevocada(Connection conexion, UUID identificadorSesion) throws SQLException {
        boolean revocada;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT identificador_token FROM tokens_revocados WHERE identificador_token=?")) {
            consulta.setString(1, identificadorSesion.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                revocada = filas.next();
            }
        }
        return revocada;
    }

    private static void registrarRevocacion(Connection conexion, IdentidadSesion identidad) throws SQLException {
        // El jti y exp provienen del JWT verificado, nunca de la carga JSON ni de un rol de cliente.
        // La limpieza administrativa debe conservar la fila hasta despues de exp + tolerancia JWT.
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO tokens_revocados (identificador_token,vence_utc) VALUES (?,?)")) {
            insercion.setString(1, identidad.obtenerIdentificadorSesion().toString());
            insercion.setLong(2, identidad.obtenerVenceUtc());
            if (insercion.executeUpdate() != 1) {
                throw new SQLException("No se registro exactamente una revocacion");
            }
        }
    }

    private long obtenerInstante() throws GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        if (instante < 0) {
            throw new GeneralSecurityException("Reloj de autorizacion invalido");
        }
        return instante;
    }

    private void notificarFallo(Exception excepcion) {
        long ahora = System.nanoTime();
        long anterior = ultimoAviso.get();
        if ((anterior == Long.MIN_VALUE || ahora - anterior >= TimeUnit.SECONDS.toNanos(30))
                && ultimoAviso.compareAndSet(anterior, ahora)) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo de seguridad o integridad de autorizacion",
                    excepcion);
        }
    }
}
