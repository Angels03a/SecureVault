package securevault.client.seguridad;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStoreException;
import java.security.interfaces.RSAPublicKey;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;

public final class PruebasCustodiaClaveFirma {
    private static final byte[] CONTENIDO = "prueba de firma".getBytes(StandardCharsets.US_ASCII);
    private Path almacenFirma;
    private Path almacenTls;
    private String secretoPrueba;

    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @Before
    public void preparar() {
        String ruta = System.getProperty("sv.test.firma.dir");
        secretoPrueba = System.getenv("SV_FIRMA_TEST_PASSWORD");
        assertTrue("Material PKCS12 de laboratorio requerido", ruta != null && secretoPrueba != null);
        almacenFirma = Paths.get(ruta).resolve("firma.p12");
        almacenTls = Paths.get(ruta).resolve("tls.p12");
        assertTrue(Files.isRegularFile(almacenFirma));
        assertTrue(Files.isRegularFile(almacenTls));
    }

    @Test
    public void firmar_custodiaValida_firmaVerificable() throws GeneralSecurityException, IOException {
        byte[] spki = CustodiaClaveFirma.exportarPublica(almacenFirma, secretoPrueba.toCharArray());
        ResultadoOperacion<RSAPublicKey> publica = ClavePublicaFirma.interpretarClave(spki);
        assertTrue(publica.esAceptado());
        ResultadoOperacion<byte[]> firma = CustodiaClaveFirma.firmar(almacenFirma,
                secretoPrueba.toCharArray(), CONTENIDO);
        assertTrue(firma.esAceptado());
        assertTrue(FirmaDigital.verificar(publica.obtenerValor(), CONTENIDO, firma.obtenerValor()));
    }

    @Test
    public void firmar_operacionExitosa_limpiaContrasena() throws GeneralSecurityException, IOException {
        char[] contrasena = secretoPrueba.toCharArray();
        assertTrue(CustodiaClaveFirma.firmar(almacenFirma, contrasena, CONTENIDO).esAceptado());
        assertArrayEquals(new char[contrasena.length], contrasena);
    }

    @Test
    public void exportarPublica_operacionExitosa_limpiaContrasena() throws GeneralSecurityException, IOException {
        char[] contrasena = secretoPrueba.toCharArray();
        assertTrue(ClavePublicaFirma.interpretarClave(CustodiaClaveFirma.exportarPublica(almacenFirma,
                contrasena)).esAceptado());
        assertArrayEquals(new char[contrasena.length], contrasena);
    }

    @Test
    public void firmar_contrasenaIncorrecta_rechazaYLimpia() throws GeneralSecurityException {
        char[] incorrecta = (secretoPrueba + "-incorrecta").toCharArray();
        try {
            CustodiaClaveFirma.firmar(almacenFirma, incorrecta, CONTENIDO);
            fail("Almacen PKCS12 abierto con contrasena incorrecta");
        } catch (IOException excepcion) {
            assertArrayEquals(new char[incorrecta.length], incorrecta);
        }
    }

    @Test
    public void exportarPublica_identidadTls_rechazaYLimpia() throws GeneralSecurityException, IOException {
        char[] contrasena = secretoPrueba.toCharArray();
        try {
            CustodiaClaveFirma.exportarPublica(almacenTls, contrasena);
            fail("Se acepto una identidad destinada a TLS");
        } catch (KeyStoreException excepcion) {
            assertArrayEquals(new char[contrasena.length], contrasena);
        }
    }

    @Test
    public void firmar_contenidoNulo_rechazaYLimpia() throws GeneralSecurityException, IOException {
        char[] contrasena = secretoPrueba.toCharArray();
        assertFalse(CustodiaClaveFirma.firmar(almacenFirma, contrasena, null).esAceptado());
        assertArrayEquals(new char[contrasena.length], contrasena);
    }

    @Test
    public void exportarPublica_almacenExcesivo_rechazaYLimpia() throws GeneralSecurityException, IOException {
        Path excesivo = directorio.newFile("excesivo.p12").toPath();
        Files.write(excesivo, new byte[1024 * 1024 + 1]);
        char[] contrasena = secretoPrueba.toCharArray();
        try {
            CustodiaClaveFirma.exportarPublica(excesivo, contrasena);
            fail("Se acepto un almacen que excede el limite");
        } catch (IOException excepcion) {
            assertArrayEquals(new char[contrasena.length], contrasena);
        }
    }
}
