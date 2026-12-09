package securevault.core.persistencia;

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
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.transport.DiagnosticoFallo;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.DerivadorContrasenas;
import securevault.core.persistencia.ResultadoAutenticacion.Estado;

/** Coordina factores y bitacora. Uso interno; aun no existe emision de JWT ni despacho de red. */
final class ServicioAutenticacion {
    private static final Logger REGISTRO = Logger.getLogger(ServicioAutenticacion.class.getName());
    private final ConexionesMysql conexiones;
    private final CifradoReposo cifradoReposo;
    private final BitacoraSeguridadJdbc bitacora;
    private final Clock reloj;
    private final DerivadorContrasenas derivador = new DerivadorContrasenas();
    private final byte[] salFicticia = derivador.generarSal();
    private final AtomicLong ultimoAviso = new AtomicLong(Long.MIN_VALUE);

    ServicioAutenticacion(ConexionesMysql conexiones, CifradoReposo cifradoReposo,
            UUID identificadorInstalacion, Clock reloj) {
        if (conexiones == null || cifradoReposo == null || reloj == null) {
            throw new IllegalArgumentException("Configuracion de autenticacion incompleta");
        }
        this.conexiones = conexiones;
        this.cifradoReposo = cifradoReposo;
        this.reloj = reloj;
        bitacora = new BitacoraSeguridadJdbc(identificadorInstalacion);
    }

    /** La admision por IP debe ocurrir antes de llamar. El resultado se entrega solo tras commit y cierre. */
    ResultadoOperacion<ResultadoAutenticacion> procesar(SolicitudAutenticacion solicitud) {
        ResultadoOperacion<ResultadoAutenticacion> acceso = ResultadoOperacion.rechazado();
        if (solicitud != null) {
            try (SolicitudAutenticacion solicitudConsumida = solicitud; Connection conexion = conexiones.abrir()) {
                acceso = ResultadoOperacion.aceptado(confirmarTransaccion(conexion, solicitudConsumida));
            } catch (SQLException excepcion) {
                conexiones.notificarFallo(excepcion);
                acceso = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_TECNICO);
            } catch (GeneralSecurityException excepcion) {
                notificarFallo("Fallo criptografico o de integridad de autenticacion", excepcion);
                acceso = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
            } catch (RuntimeException excepcion) {
                notificarFallo("Fallo inesperado de autenticacion", excepcion);
                acceso = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_TECNICO);
            }
        }
        return acceso;
    }

    private ResultadoAutenticacion confirmarTransaccion(Connection conexion, SolicitudAutenticacion solicitud)
            throws SQLException, GeneralSecurityException {
        conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        conexion.setAutoCommit(false);
        ResultadoAutenticacion acceso;
        try {
            acceso = procesarEnTransaccion(conexion, solicitud);
            conexion.commit();
        } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
            conexiones.revertir(conexion, excepcion);
            throw excepcion;
        }
        return acceso;
    }

    /** Resultado tentativo para pruebas JDBC; no se debe entregar al cliente antes de confirmar. */
    ResultadoAutenticacion procesarEnTransaccion(Connection conexion, SolicitudAutenticacion solicitud)
            throws SQLException, GeneralSecurityException {
        if (conexion.getAutoCommit() || conexion.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("Autenticacion requiere transaccion READ COMMITTED");
        }
        ResultadoAutenticacion acceso;
        if (solicitud.obtenerAccion() == AccionProtocolo.LOGIN) {
            acceso = verificarContrasena(conexion, solicitud);
        } else {
            acceso = verificarMfa(conexion, solicitud);
        }
        bitacora.registrar(conexion, acceso.crearEvento(solicitud, obtenerInstante()));
        return acceso;
    }

    private ResultadoAutenticacion verificarContrasena(Connection conexion, SolicitudAutenticacion solicitud)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<AccesoUsuarioJdbc> usuario = AccesoUsuarioJdbc.bloquearPorNombre(conexion,
                solicitud.obtenerNombreUsuario());
        ResultadoAutenticacion acceso;
        if (usuario.esAceptado()) {
            AccesoUsuarioJdbc cuenta = usuario.obtenerValor();
            acceso = comprobarContrasena(cuenta, solicitud, consultarRol(conexion, cuenta));
        } else {
            derivarContrasenaFicticia(solicitud.obtenerCredencial());
            acceso = new ResultadoAutenticacion(Estado.CREDENCIALES_RECHAZADAS, null, null, null);
        }
        return acceso;
    }

    private ResultadoAutenticacion comprobarContrasena(AccesoUsuarioJdbc cuenta, SolicitudAutenticacion solicitud,
            String rol) throws SQLException, GeneralSecurityException {
        long instante = obtenerInstante();
        ControlIntentosAcceso control = cuenta.consultarControl(instante);
        ResultadoAutenticacion acceso = new ResultadoAutenticacion(Estado.CUOTA_AGOTADA,
                cuenta.obtenerIdentificadorUsuario(), rol, null);
        if (control.admiteContrasena(instante) && control.admiteMfa(instante)) {
            if (cuenta.verificarContrasena(solicitud.obtenerCredencial(), derivador)) {
                ResultadoOperacion<VerificacionMfaAcceso> verificacion = cuenta.iniciarVerificacion(obtenerInstante());
                if (verificacion.esAceptado()) {
                    acceso = new ResultadoAutenticacion(Estado.MFA_PENDIENTE, cuenta.obtenerIdentificadorUsuario(),
                            rol, verificacion.obtenerValor());
                }
            } else if (cuenta.registrarFalloContrasena(obtenerInstante())) {
                acceso = new ResultadoAutenticacion(Estado.CREDENCIALES_RECHAZADAS,
                        cuenta.obtenerIdentificadorUsuario(), rol, null);
            }
        }
        return acceso;
    }

    private void derivarContrasenaFicticia(CredencialLecturaUnica contrasena) throws GeneralSecurityException {
        ResultadoOperacion<char[]> lectura = contrasena.consumir();
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                ResultadoOperacion<byte[]> hash = derivador.derivar(caracteres, salFicticia,
                        DerivadorContrasenas.ITERACIONES_PBKDF2);
                if (hash.esAceptado()) {
                    Arrays.fill(hash.obtenerValor(), (byte) 0);
                }
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
    }

    private ResultadoAutenticacion verificarMfa(Connection conexion, SolicitudAutenticacion solicitud)
            throws SQLException, GeneralSecurityException {
        ResultadoAutenticacion acceso = new ResultadoAutenticacion(Estado.VERIFICACION_RECHAZADA, null, null, null);
        ResultadoOperacion<UUID> identificadorUsuario = AccesoUsuarioJdbc.buscarUsuarioPorVerificacion(conexion,
                solicitud.obtenerIdentificadorVerificacion());
        if (identificadorUsuario.esAceptado()) {
            ResultadoOperacion<AccesoUsuarioJdbc> usuario = AccesoUsuarioJdbc.bloquearUsuario(conexion,
                    identificadorUsuario.obtenerValor());
            if (usuario.esAceptado()) {
                AccesoUsuarioJdbc cuenta = usuario.obtenerValor();
                acceso = comprobarMfa(cuenta, solicitud, consultarRol(conexion, cuenta));
            }
        }
        return acceso;
    }

    private ResultadoAutenticacion comprobarMfa(AccesoUsuarioJdbc cuenta, SolicitudAutenticacion solicitud, String rol)
            throws SQLException, GeneralSecurityException {
        long instante = obtenerInstante();
        String identificadorVerificacion = solicitud.obtenerIdentificadorVerificacion();
        Estado estado = Estado.VERIFICACION_RECHAZADA;
        if (!cuenta.consultarControl(instante).admiteMfa(instante)) {
            estado = Estado.CUOTA_AGOTADA;
        } else if (cuenta.consultarVerificacion(identificadorVerificacion, instante).esAceptado()) {
            estado = validarYConsumirMfa(cuenta, solicitud, instante);
        }
        return new ResultadoAutenticacion(estado, cuenta.obtenerIdentificadorUsuario(), rol, null);
    }

    private Estado validarYConsumirMfa(AccesoUsuarioJdbc cuenta, SolicitudAutenticacion solicitud, long instante)
            throws SQLException, GeneralSecurityException {
        String identificadorVerificacion = solicitud.obtenerIdentificadorVerificacion();
        ResultadoOperacion<Long> intervalo = cuenta.verificarCodigoTotp(solicitud.obtenerCredencial(),
                cifradoReposo, instante);
        Estado estado = Estado.VERIFICACION_RECHAZADA;
        if (intervalo.obtenerEstado() == ResultadoOperacion.Estado.FALLO_SEGURIDAD) {
            throw new GeneralSecurityException("Semilla TOTP no autenticada");
        }
        long instanteConfirmacion = obtenerInstante();
        if (intervalo.esAceptado() && instanteConfirmacion >= instante && cuenta.completarVerificacion(
                identificadorVerificacion, intervalo.obtenerValor(), instanteConfirmacion)) {
            estado = Estado.MFA_CONFIRMADA;
        } else {
            cuenta.registrarFalloMfa(identificadorVerificacion, instanteConfirmacion);
        }
        return estado;
    }

    private static String consultarRol(Connection conexion, AccesoUsuarioJdbc cuenta) throws SQLException {
        String rol;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT r.nombre FROM usuarios u INNER JOIN roles r ON u.rol_id=r.id WHERE u.id=?")) {
            consulta.setString(1, cuenta.obtenerIdentificadorUsuario().toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new SQLException("Rol de cuenta bloqueada ausente");
                }
                rol = filas.getString(1);
            }
        }
        return rol;
    }

    private long obtenerInstante() throws GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        if (instante < 0) {
            throw new GeneralSecurityException("Reloj de autenticacion invalido");
        }
        return instante;
    }

    private void notificarFallo(String contexto, Throwable causa) {
        long ahora = System.nanoTime();
        long anterior = ultimoAviso.get();
        if ((anterior == Long.MIN_VALUE || ahora - anterior >= TimeUnit.SECONDS.toNanos(30))
                && ultimoAviso.compareAndSet(anterior, ahora)) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, contexto, causa);
        }
    }
}
