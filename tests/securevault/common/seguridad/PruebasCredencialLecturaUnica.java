package securevault.common.seguridad;

import java.util.Arrays;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;

public final class PruebasCredencialLecturaUnica {
    @Test
    public void consumir_dosLecturas_transfiereSoloUnaVez() {
        char[] caracteres = {'p', 'r', 'u', 'e', 'b', 'a'};
        try (CredencialLecturaUnica credencial = new CredencialLecturaUnica(caracteres)) {
            ResultadoOperacion<char[]> primera = credencial.consumir();
            assertTrue(primera.esAceptado());
            assertSame(caracteres, primera.obtenerValor());
            assertFalse(credencial.consumir().esAceptado());
        } finally {
            Arrays.fill(caracteres, '\0');
        }
    }

    @Test
    public void close_sinConsumir_limpiaArregloYRechazaLectura() {
        char[] caracteres = {'1', '2', '3', '4', '5', '6'};
        CredencialLecturaUnica credencial = new CredencialLecturaUnica(caracteres);
        credencial.close();
        credencial.close();
        assertArrayEquals(new char[6], caracteres);
        assertFalse(credencial.consumir().esAceptado());
    }
}
