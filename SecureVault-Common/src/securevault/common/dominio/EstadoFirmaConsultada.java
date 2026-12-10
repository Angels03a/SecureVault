package securevault.common.dominio;

/** Validez matematica no acredita momento de firma ni permiso para resolver la orden. */
public enum EstadoFirmaConsultada {
    VALIDA_MATEMATICAMENTE,
    INDETERMINADA,
    INVALIDA;

    public boolean permiteConsulta() {
        return this == VALIDA_MATEMATICAMENTE || this == INDETERMINADA;
    }
}
