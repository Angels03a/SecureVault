package securevault.pruebas;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.core.seguridad.DerivadorContrasenas;

public final class PruebasContrasenas {
    private final DerivadorContrasenas derivador = new DerivadorContrasenas();

    @Test
    public void derivar_vectorIndependiente_coincide() throws GeneralSecurityException {
        char[] contrasena = "contrasena-prueba".toCharArray();
        byte[] sal = new byte[16];
        for (int indice = 0; indice < sal.length; indice++) {
            sal[indice] = (byte) indice;
        }
        byte[] esperado = new byte[]{(byte) 0xd7, (byte) 0xaa, 0x32, (byte) 0xb7, (byte) 0xad, 0x7f, 0x6b, 0x72,
            0x4d, 0x15, 0x1a, 0x53, 0x03, (byte) 0xff, (byte) 0x96, (byte) 0x83,
            (byte) 0xc6, (byte) 0xeb, (byte) 0xb5, (byte) 0x8d, (byte) 0x99, 0x3c, (byte) 0xab, 0x00,
            0x23, (byte) 0x90, (byte) 0xb2, 0x2c, 0x5c, (byte) 0x9b, 0x5d, (byte) 0xfd};
        byte[] hash = derivador.derivar(contrasena, sal, DerivadorContrasenas.ITERACIONES_PBKDF2).obtenerValor();
        try {
            assertArrayEquals(esperado, hash);
        } finally {
            Arrays.fill(contrasena, '\0');
            Arrays.fill(hash, (byte) 0);
        }
    }

    @Test
    public void derivar_contrasenaDistinta_noCoincide() throws GeneralSecurityException {
        byte[] sal = derivador.generarSal();
        byte[] primero = derivador.derivar(new char[]{'a'}, sal, 600000).obtenerValor();
        byte[] segundo = derivador.derivar(new char[]{'b'}, sal, 600000).obtenerValor();
        assertFalse(derivador.coincideHash(primero, segundo));
    }

    @Test
    public void derivar_salDistinta_noCoincide() throws GeneralSecurityException {
        byte[] sal = new byte[16];
        byte[] primera = derivador.derivar(new char[]{'a'}, sal, 600000).obtenerValor();
        sal[0] = 1;
        byte[] segunda = derivador.derivar(new char[]{'a'}, sal, 600000).obtenerValor();
        assertFalse(derivador.coincideHash(primera, segunda));
    }

    @Test
    public void generarSal_dosSolicitudes_generaValoresDistintos() {
        byte[] primera = derivador.generarSal();
        byte[] segunda = derivador.generarSal();
        assertEquals(16, primera.length);
        assertFalse(Arrays.equals(primera, segunda));
    }

    @Test
    public void derivar_parametrosFueraDePolitica_rechaza() throws GeneralSecurityException {
        assertFalse(derivador.derivar(new char[]{'a'}, new byte[16], Integer.MAX_VALUE).esAceptado());
        assertFalse(derivador.derivar(new char[]{'a'}, new byte[15], 600000).esAceptado());
        assertFalse(derivador.derivar(new char[129], new byte[16], 600000).esAceptado());
        assertFalse(derivador.derivar(new char[0], new byte[16], 600000).esAceptado());
    }

    @Test
    public void esConfiguracionValida_versionNoReconocida_rechaza() {
        assertTrue(derivador.esConfiguracionValida(1, 600000));
        assertFalse(derivador.esConfiguracionValida(2, 600000));
        assertFalse(derivador.esConfiguracionValida(1, 1));
    }
}
