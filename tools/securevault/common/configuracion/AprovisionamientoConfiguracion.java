package securevault.common.configuracion;

import java.io.Console;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.transporte.DiagnosticoFallo;

/** Se ejecuta solo al preparar una instalacion; nunca en la presentacion. */
public final class AprovisionamientoConfiguracion {
    private static final Logger REGISTRO = Logger.getLogger(AprovisionamientoConfiguracion.class.getName());

    private AprovisionamientoConfiguracion() {
    }

    public static void main(String[] argumentos) {
        boolean completada = false;
        try {
            if (argumentos.length == 1 && System.console() != null) {
                completada = guardar(ConfiguracionLocal.Componente.valueOf(argumentos[0]), System.console());
            }
        } catch (IOException | GeneralSecurityException | IllegalArgumentException
                | ExcepcionConfiguracionInvalida excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Configuracion no guardada", excepcion);
        }
        if (completada) {
            REGISTRO.info("Configuracion protegida guardada");
        } else {
            REGISTRO.warning("No se confirmo la configuracion; no se sobrescriben custodias existentes");
            System.exit(1);
        }
    }

    private static boolean guardar(ConfiguracionLocal.Componente componente, Console consola)
            throws IOException, GeneralSecurityException {
        char[] contrasena = consola.readPassword("Nueva contrasena de configuracion (minimo 16): ");
        char[] confirmacion = consola.readPassword("Confirme la contrasena: ");
        boolean guardada = false;
        try {
            if (contrasena != null && contrasena.length >= 16 && Arrays.equals(contrasena, confirmacion)) {
                ConfiguracionLocal.guardarDesdeEntorno(componente, contrasena);
                guardada = true;
            }
        } finally {
            if (contrasena != null) {
                Arrays.fill(contrasena, '\0');
            }
            if (confirmacion != null) {
                Arrays.fill(confirmacion, '\0');
            }
        }
        return guardada;
    }
}
