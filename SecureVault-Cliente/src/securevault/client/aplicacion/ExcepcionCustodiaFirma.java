package securevault.client.aplicacion;

import java.security.GeneralSecurityException;

/** Distingue un fallo de custodia local de un fallo de transporte o del Core. */
public final class ExcepcionCustodiaFirma extends GeneralSecurityException {
    private static final long serialVersionUID = 1L;

    public ExcepcionCustodiaFirma(Throwable causa) {
        super("Identidad privada de firma no disponible", causa);
    }
}
