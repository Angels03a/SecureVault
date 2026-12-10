package securevault.common.protocolo;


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

    public boolean esConsultaOrden() {
        return this == LIST_PENDING || this == GET_ORDER;
    }

    public boolean esDecisionOrden() {
        return this == DECISION_CHALLENGE || this == RESOLVE_ORDER;
    }

    public static ResultadoOperacion<AccionProtocolo> interpretarAccion(String nombreEnProtocolo) {
        ResultadoOperacion<AccionProtocolo> accion = ResultadoOperacion.rechazado();
        for (AccionProtocolo accionCandidata : values()) {
            if (accionCandidata.name().equals(nombreEnProtocolo)) {
                accion = ResultadoOperacion.aceptado(accionCandidata);
            }
        }
        return accion;
    }
}
