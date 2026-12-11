package securevault.common.configuracion;

import java.util.Properties;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public final class PruebasConfiguracionLocal {
    private final char[] contrasena = "custodia-ficticia-de-pruebas".toCharArray();

    private Properties crearConfiguracion() {
        Properties propiedades = new Properties();
        propiedades.setProperty("SV_M2M_PSK_BASE64", "valor-ficticio");
        return propiedades;
    }

    @Test
    public void cifrar_descifrar_conservaConfiguracion()
            throws IOException, GeneralSecurityException {
        Properties propiedades = crearConfiguracion();
        byte[] sobre = ConfiguracionLocal.cifrar(propiedades, contrasena, ConfiguracionLocal.Componente.CORE);
        assertEquals(propiedades, ConfiguracionLocal.descifrar(sobre, contrasena, ConfiguracionLocal.Componente.CORE));
    }

    @Test(expected = AEADBadTagException.class)
    public void descifrar_sobreManipulado_rechaza()
            throws IOException, GeneralSecurityException {
        byte[] sobre = ConfiguracionLocal.cifrar(crearConfiguracion(), contrasena, ConfiguracionLocal.Componente.CORE);
        sobre[sobre.length - 1] ^= 1;
        ConfiguracionLocal.descifrar(sobre, contrasena, ConfiguracionLocal.Componente.CORE);
    }

    @Test(expected = AEADBadTagException.class)
    public void descifrar_componenteIncorrecto_rechaza()
            throws IOException, GeneralSecurityException {
        byte[] sobre = ConfiguracionLocal.cifrar(crearConfiguracion(), contrasena, ConfiguracionLocal.Componente.CORE);
        ConfiguracionLocal.descifrar(sobre, contrasena, ConfiguracionLocal.Componente.PROXY);
    }

    @Test(expected = AEADBadTagException.class)
    public void descifrar_contrasenaIncorrecta_rechaza()
            throws IOException, GeneralSecurityException {
        byte[] sobre = ConfiguracionLocal.cifrar(crearConfiguracion(), contrasena, ConfiguracionLocal.Componente.CORE);
        ConfiguracionLocal.descifrar(sobre, "clave-distinta-de-pruebas".toCharArray(),
                ConfiguracionLocal.Componente.CORE);
    }

    @Test
    public void cifrar_dosVeces_generaSobresDiferentes()
            throws IOException, GeneralSecurityException {
        Properties propiedades = crearConfiguracion();
        byte[] primero = ConfiguracionLocal.cifrar(propiedades, contrasena, ConfiguracionLocal.Componente.CORE);
        byte[] segundo = ConfiguracionLocal.cifrar(propiedades, contrasena, ConfiguracionLocal.Componente.CORE);
        assertFalse(Arrays.equals(primero, segundo));
    }
}
