package securevault.core.seguridad;

import java.util.UUID;

/** Identidad criptograficamente comprobada. No acredita rol vigente ni revocacion. */
public final class IdentidadSesion {
    private final UUID identificadorUsuario;
    private final UUID identificadorSesion;
    private final long venceUtc;

    IdentidadSesion(UUID identificadorUsuario, UUID identificadorSesion, long venceUtc) {
        this.identificadorUsuario = identificadorUsuario;
        this.identificadorSesion = identificadorSesion;
        this.venceUtc = venceUtc;
    }

    public UUID obtenerIdentificadorUsuario() {
        return identificadorUsuario;
    }

    public UUID obtenerIdentificadorSesion() {
        return identificadorSesion;
    }

    public long obtenerVenceUtc() {
        return venceUtc;
    }
}
