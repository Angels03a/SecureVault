package securevault.common.protocolo;

import java.util.UUID;

/** Metadatos informativos entregados por Core tras MFA. No sustituyen la autorizacion de cada solicitud. */
public final class PerfilSesion {
    public enum Rol {
        OPERADOR, SUPERVISOR, AUDITOR
    }

    private final UUID usuario;
    private final Rol rol;
    private final long venceUtc;

    private PerfilSesion(UUID usuario, Rol rol, long venceUtc) {
        this.usuario = usuario;
        this.rol = rol;
        this.venceUtc = venceUtc;
    }

    public static ResultadoOperacion<PerfilSesion> crear(UUID usuario, Rol rol, long venceUtc) {
        ResultadoOperacion<PerfilSesion> resultado = ResultadoOperacion.rechazado();
        if (usuario != null && rol != null && venceUtc > 0 && venceUtc <= 253402300799L) {
            resultado = ResultadoOperacion.aceptado(new PerfilSesion(usuario, rol, venceUtc));
        }
        return resultado;
    }

    public UUID obtenerUsuario() {
        return usuario;
    }

    public Rol obtenerRol() {
        return rol;
    }

    public long obtenerVenceUtc() {
        return venceUtc;
    }
}
