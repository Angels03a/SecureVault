package securevault.common.protocolo;

public enum CodigoRespuesta {
    // Los códigos transmitidos por el protocolo permanecen estables.
    OK,
    INVALID_REQUEST,
    UNAUTHENTICATED,
    FORBIDDEN,
    CONFLICT,
    RATE_LIMITED,
    UNAVAILABLE;

    public boolean esExitoso() {
        return this == OK;
    }
}
