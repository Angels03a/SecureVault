package securevault.client.aplicacion;

import java.nio.file.Path;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import securevault.client.seguridad.CustodiaClaveFirma;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Identificador provisionado y ubicacion local de la identidad; no conserva la clave privada. */
public final class IdentidadFirmaLocal {
    private final Path archivo;
    private final String identificador;

    public IdentidadFirmaLocal(Path archivo, String identificador) {
        this.archivo = archivo;
        this.identificador = identificador;
    }

    public String obtenerIdentificador() {
        return identificador;
    }

    public boolean esValida() {
        return archivo != null && archivo.isAbsolute() && identificador != null
                && identificador.matches("[!-~]{1,64}");
    }

    public ResultadoOperacion<byte[]> firmar(byte[] contenido, CredencialLecturaUnica contrasena)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = ResultadoOperacion.rechazado();
        try (CredencialLecturaUnica lectura = contrasena) {
            if (esValida() && lectura != null) {
                ResultadoOperacion<char[]> secreto = lectura.consumir();
                if (secreto.esAceptado()) {
                    char[] caracteres = secreto.obtenerValor();
                    try {
                        if (caracteres.length > 0) {
                            try {
                                firma = CustodiaClaveFirma.firmar(archivo, caracteres, contenido);
                            } catch (IOException | GeneralSecurityException excepcion) {
                                throw new ExcepcionCustodiaFirma(excepcion);
                            }
                        }
                    } finally {
                        Arrays.fill(caracteres, '\0');
                    }
                }
            }
        }
        return firma;
    }
}
