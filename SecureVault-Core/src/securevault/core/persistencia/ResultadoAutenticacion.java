package securevault.core.persistencia;

import java.util.UUID;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;

/** Resultado interno de los factores de acceso; no representa un token ni una sesion autorizada. */
final class ResultadoAutenticacion {
    enum Estado {
        MFA_PENDIENTE(CodigoRespuesta.OK),
        MFA_CONFIRMADA(CodigoRespuesta.OK),
        CREDENCIALES_RECHAZADAS(CodigoRespuesta.UNAUTHENTICATED),
        VERIFICACION_RECHAZADA(CodigoRespuesta.UNAUTHENTICATED),
        CUOTA_AGOTADA(CodigoRespuesta.UNAUTHENTICATED);

        private final CodigoRespuesta codigo;

        Estado(CodigoRespuesta codigo) {
            this.codigo = codigo;
        }
    }

    private final Estado estado;
    private final UUID identificadorUsuario;
    private final String rol;
    private final VerificacionMfaAcceso verificacion;

    ResultadoAutenticacion(Estado estado, UUID identificadorUsuario, String rol, VerificacionMfaAcceso verificacion) {
        if (estado == null || !esActorValido(identificadorUsuario, rol)
                || !esVerificacionValida(estado, identificadorUsuario, verificacion)) {
            throw new IllegalArgumentException("Resultado de autenticacion invalido");
        }
        this.estado = estado;
        this.identificadorUsuario = identificadorUsuario;
        this.rol = rol;
        this.verificacion = verificacion;
    }

    private static boolean esActorValido(UUID identificadorUsuario, String rol) {
        boolean valido = identificadorUsuario == null && rol == null;
        if (identificadorUsuario != null) {
            valido = "OPERADOR".equals(rol) || "SUPERVISOR".equals(rol) || "AUDITOR".equals(rol);
        }
        return valido;
    }

    private static boolean esVerificacionValida(Estado estado, UUID usuario, VerificacionMfaAcceso verificacion) {
        boolean valida = verificacion == null;
        if (estado == Estado.MFA_PENDIENTE) {
            valida = verificacion != null && verificacion.obtenerIdentificadorUsuario().equals(usuario);
        } else if (estado == Estado.MFA_CONFIRMADA) {
            valida = valida && usuario != null;
        }
        return valida;
    }

    Estado obtenerEstado() {
        return estado;
    }

    CodigoRespuesta obtenerCodigo() {
        return estado.codigo;
    }

    ResultadoOperacion<VerificacionMfaAcceso> obtenerVerificacion() {
        ResultadoOperacion<VerificacionMfaAcceso> verificacionPendiente = ResultadoOperacion.rechazado();
        if (estado == Estado.MFA_PENDIENTE) {
            verificacionPendiente = ResultadoOperacion.aceptado(verificacion);
        }
        return verificacionPendiente;
    }

    ResultadoOperacion<UUID> obtenerUsuarioConfirmado() {
        ResultadoOperacion<UUID> usuarioConfirmado = ResultadoOperacion.rechazado();
        if (estado == Estado.MFA_CONFIRMADA) {
            usuarioConfirmado = ResultadoOperacion.aceptado(identificadorUsuario);
        }
        return usuarioConfirmado;
    }

    ResultadoOperacion<String> obtenerRolConfirmado() {
        ResultadoOperacion<String> resultado = ResultadoOperacion.rechazado();
        if (estado == Estado.MFA_CONFIRMADA) {
            resultado = ResultadoOperacion.aceptado(rol);
        }
        return resultado;
    }

    EventoBitacora crearEvento(SolicitudAutenticacion solicitud, long instanteUtc) {
        String actor = null;
        if (identificadorUsuario != null) {
            actor = identificadorUsuario.toString();
        }
        return new EventoBitacora(instanteUtc, solicitud.obtenerIdentificadorSolicitud().toString(), actor, rol,
                solicitud.obtenerAccion().name(), null, estado.codigo.name(), estado.name(), null);
    }
}
