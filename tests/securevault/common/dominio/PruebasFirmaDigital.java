package securevault.common.dominio;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import org.junit.Before;
import org.junit.Test;
import static securevault.common.dominio.PruebasOrdenCanonica.obtenerAceptado;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.seguridad.FirmaDigital;

public final class PruebasFirmaDigital {
    private KeyPair claves;
    private byte[] contenido;

    @Before
    public void preparar() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        claves = generador.generateKeyPair();
        contenido = "contenido canonico de laboratorio".getBytes(StandardCharsets.UTF_8);
    }

    @Test
    public void verificar_firmaOriginal_valida() throws GeneralSecurityException {
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(claves.getPrivate(), contenido));
        assertTrue(FirmaDigital.verificar(claves.getPublic(), contenido, firma));
    }

    @Test
    public void verificar_contenidoAlterado_invalida() throws GeneralSecurityException {
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(claves.getPrivate(), contenido));
        contenido[0] ^= 1;
        assertFalse(FirmaDigital.verificar(claves.getPublic(), contenido, firma));
    }

    @Test
    public void verificar_firmaAlterada_invalida() throws GeneralSecurityException {
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(claves.getPrivate(), contenido));
        firma[0] ^= 1;
        assertFalse(FirmaDigital.verificar(claves.getPublic(), contenido, firma));
    }

    @Test
    public void verificar_firmaTruncada_invalida() throws GeneralSecurityException {
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(claves.getPrivate(), contenido));
        assertFalse(FirmaDigital.verificar(claves.getPublic(), contenido, Arrays.copyOf(firma, firma.length - 1)));
    }

    @Test
    public void verificar_claveDistinta_invalida() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair otrasClaves = generador.generateKeyPair();
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(claves.getPrivate(), contenido));
        assertFalse(FirmaDigital.verificar(otrasClaves.getPublic(), contenido, firma));
    }

    @Test
    public void firmar_claveDebil_rechazada() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(1024);
        KeyPair clavesDebiles = generador.generateKeyPair();
        assertFalse(FirmaDigital.firmar(clavesDebiles.getPrivate(), contenido).esAceptado());
    }

    @Test
    public void verificar_claveDebil_rechazada() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(1024);
        KeyPair clavesDebiles = generador.generateKeyPair();
        assertFalse(FirmaDigital.verificar(clavesDebiles.getPublic(), contenido, new byte[128]));
    }

    @Test
    public void verificar_firmaFueraDeRango_invalida() throws GeneralSecurityException {
        byte[] firma = new byte[256];
        Arrays.fill(firma, (byte) 255);
        assertFalse(FirmaDigital.verificar(claves.getPublic(), contenido, firma));
    }
}
