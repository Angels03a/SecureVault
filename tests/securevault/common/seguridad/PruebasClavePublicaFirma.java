package securevault.common.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;

public final class PruebasClavePublicaFirma {
    private static final UUID USUARIO = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static KeyPair par;

    @BeforeClass
    public static void generarClave() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        par = generador.generateKeyPair();
    }

    @Test
    public void crear_huellaSpki_coincideConSha256() throws GeneralSecurityException {
        byte[] spki = par.getPublic().getEncoded();
        ResultadoOperacion<ClavePublicaFirma> clave = ClavePublicaFirma.crear(USUARIO, "firma-1", spki, 1, 100, 0);
        assertTrue(clave.esAceptado());
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(spki), clave.obtenerValor().obtenerHuella());
    }

    @Test
    public void crear_claveDebil_rechaza() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(1024);
        byte[] spki = generador.generateKeyPair().getPublic().getEncoded();
        assertFalse(ClavePublicaFirma.crear(USUARIO, "firma-1", spki, 1, 100, 0).esAceptado());
    }

    @Test
    public void crear_periodoVacio_rechaza() throws GeneralSecurityException {
        assertFalse(ClavePublicaFirma.crear(USUARIO, "firma-1", par.getPublic().getEncoded(), 10, 10, 0).esAceptado());
    }

    @Test
    public void crear_identificadorConEspacio_rechaza() throws GeneralSecurityException {
        assertFalse(ClavePublicaFirma.crear(USUARIO, "firma 1", par.getPublic().getEncoded(), 1, 100, 0).esAceptado());
    }

    @Test
    public void interpretarClave_derTruncado_rechaza() throws GeneralSecurityException {
        byte[] spki = par.getPublic().getEncoded();
        assertFalse(ClavePublicaFirma.interpretarClave(Arrays.copyOf(spki, spki.length - 1)).esAceptado());
    }

    @Test
    public void interpretarClave_derConDatosSobrantes_rechaza() throws GeneralSecurityException {
        byte[] spki = par.getPublic().getEncoded();
        assertFalse(ClavePublicaFirma.interpretarClave(Arrays.copyOf(spki, spki.length + 1)).esAceptado());
    }

    @Test
    public void obtenerHuella_copiaModificada_noAlteraRegistro() throws GeneralSecurityException {
        ResultadoOperacion<ClavePublicaFirma> clave = ClavePublicaFirma.crear(USUARIO, "firma-1",
                par.getPublic().getEncoded(), 1, 100, 0);
        assertTrue(clave.esAceptado());
        byte[] huella = clave.obtenerValor().obtenerHuella();
        huella[0] ^= 1;
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(par.getPublic().getEncoded()),
                clave.obtenerValor().obtenerHuella());
    }
}
