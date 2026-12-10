package securevault.common.transporte;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import securevault.common.configuracion.ConfiguracionEntorno;

/** Carga las identidades sin incorporar contrasenas a archivos o argumentos de ejecucion. */
public final class ConfiguracionTls {
    private ConfiguracionTls() {
    }

    public static Path ruta(String variable) {
        return Paths.get(ConfiguracionEntorno.obtenerValorObligatorio(variable));
    }

    public static IdentidadTls identidad(String variableRuta, String variableClave)
            throws IOException, GeneralSecurityException {
        return IdentidadTls.cargar(ruta(variableRuta),
                ConfiguracionEntorno.obtenerSecretoObligatorio(variableClave));
    }
}
