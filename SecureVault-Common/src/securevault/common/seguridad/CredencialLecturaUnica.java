package securevault.common.seguridad;

import java.util.Arrays;
import securevault.common.protocolo.ResultadoOperacion;

/** Transfiere la propiedad de un arreglo sensible una sola vez, sin crear un String. */
public final class CredencialLecturaUnica implements AutoCloseable {
    private char[] caracteres;

    /** El llamador cede la propiedad del arreglo; no debe conservarlo ni reutilizarlo. */
    public CredencialLecturaUnica(char[] caracteres) {
        if (caracteres == null) {
            throw new IllegalArgumentException("Arreglo de credencial requerido");
        }
        this.caracteres = caracteres;
    }

    /** El consumidor pasa a ser responsable de limpiar el arreglo en finally. */
    public synchronized ResultadoOperacion<char[]> consumir() {
        char[] credencial = caracteres;
        caracteres = null;
        return ResultadoOperacion.desdeTransferencia(credencial);
    }

    /** Borra una credencial que no fue transferida. Es seguro cerrar mas de una vez. */
    @Override
    public synchronized void close() {
        if (caracteres != null) {
            Arrays.fill(caracteres, '\0');
            caracteres = null;
        }
    }
}
