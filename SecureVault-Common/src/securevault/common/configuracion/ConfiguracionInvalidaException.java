package securevault.common.configuracion;

/** Fallo de configuracion local. El mensaje no debe contener valores ni secretos. */
public final class ConfiguracionInvalidaException extends IllegalStateException {
    private static final long serialVersionUID = 1L;

    public ConfiguracionInvalidaException(String mensaje) {
        super(mensaje);
    }
}
