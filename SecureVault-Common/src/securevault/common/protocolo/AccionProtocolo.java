package securevault.common.protocolo;

import java.util.Optional;

public enum AccionProtocolo {
    // Estos nombres son valores del contrato de comunicación; no deben traducirse.
    LOGIN(false),
    MFA_VERIFY(false),
    CREATE_ORDER(true),
    LIST_PENDING(true),
    GET_ORDER(true),
    DECISION_CHALLENGE(true),
    RESOLVE_ORDER(true),
    AUDIT(true),
    LOGOUT(true);

    private final boolean requiereToken;

    AccionProtocolo(boolean requiereToken) {
        this.requiereToken = requiereToken;
    }

    public boolean requiereToken() {
        return requiereToken;
    }

    public static Optional<AccionProtocolo> interpretarAccion(String nombreEnProtocolo) {
        Optional<AccionProtocolo> accion = Optional.empty();
        for (AccionProtocolo accionCandidata : values()) {
            if (accionCandidata.name().equals(nombreEnProtocolo)) {
                accion = Optional.of(accionCandidata);
            }
        }
        return accion;
    }
}
