package securevault.client.aplicacion;

import java.util.Arrays;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Buffer acotado de TOTP; no conserva el codigo en controles de texto ni en String. */
public final class CodigoVirtual implements AutoCloseable {
    public static final int LONGITUD = 6;
    private final char[] digitos = new char[LONGITUD];
    private int cantidad;

    public void agregar(char digito) {
        if (cantidad < LONGITUD && digito >= '0' && digito <= '9') {
            digitos[cantidad] = digito;
            cantidad++;
        }
    }

    public void borrar() {
        if (cantidad > 0) {
            cantidad--;
            digitos[cantidad] = '\0';
        }
    }

    public int obtenerCantidad() {
        return cantidad;
    }

    public ResultadoOperacion<CredencialLecturaUnica> transferir() {
        ResultadoOperacion<CredencialLecturaUnica> resultado = ResultadoOperacion.rechazado();
        if (cantidad == LONGITUD) {
            resultado = ResultadoOperacion.aceptado(new CredencialLecturaUnica(digitos.clone()));
            close();
        }
        return resultado;
    }

    @Override
    public void close() {
        Arrays.fill(digitos, '\0');
        cantidad = 0;
    }
}
