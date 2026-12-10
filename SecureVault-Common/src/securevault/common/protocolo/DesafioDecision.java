package securevault.common.protocolo;

import java.util.UUID;

/** Metadatos del reto emitido; el contexto de la orden procede de la solicitud correlacionada. */
public final class DesafioDecision {
    private final String identificador;
    private final UUID sesion;
    private final long version;
    private final long venceUtc;

    private DesafioDecision(String identificador, UUID sesion, long version, long venceUtc) {
        this.identificador = identificador;
        this.sesion = sesion;
        this.version = version;
        this.venceUtc = venceUtc;
    }

    // Cuatro campos independientes del reto, todos requeridos para construir DECISION-v1 o controlar su vigencia.
    public static ResultadoOperacion<DesafioDecision> crear(String identificador, UUID sesion, long version,
            long venceUtc) {
        ResultadoOperacion<DesafioDecision> desafio = ResultadoOperacion.rechazado();
        if (identificador != null && identificador.matches("[0-9a-f]{32}") && sesion != null
                && version >= 1 && version < 0xffffffffL && venceUtc > 0 && venceUtc <= 253402300799L) {
            desafio = ResultadoOperacion.aceptado(new DesafioDecision(identificador, sesion, version, venceUtc));
        }
        return desafio;
    }

    public String obtenerIdentificador() {
        return identificador;
    }

    public UUID obtenerSesion() {
        return sesion;
    }

    public long obtenerVersion() {
        return version;
    }

    public long obtenerVenceUtc() {
        return venceUtc;
    }
}
