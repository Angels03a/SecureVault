package securevault.common.dominio;

import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import securevault.common.protocolo.ResultadoOperacion;

/** Descriptor inmutable calculado desde los bytes recibidos, no desde un hash declarado por el cliente. */
public final class RespaldoCanonico {
    public static final int MAX_BYTES = 1024 * 1024;
    private final String identificador;
    private final String mime;
    private final String nombre;
    private final int longitud;
    private final byte[] hash;

    private RespaldoCanonico(String identificador, String mime, String nombre, int longitud, byte[] hash) {
        this.identificador = identificador;
        this.mime = mime;
        this.nombre = nombre;
        this.longitud = longitud;
        this.hash = hash;
    }

    // El llamador conserva la propiedad exclusiva de contenido hasta terminar su uso.
    // Los cuatro parametros corresponden a los datos independientes del descriptor, incluido el contenido.
    public static ResultadoOperacion<RespaldoCanonico> crear(String identificador, String mime, String nombre,
            byte[] contenido) throws NoSuchAlgorithmException {
        ResultadoOperacion<RespaldoCanonico> respaldo = ResultadoOperacion.rechazado();
        if (CodificacionCanonica.esUuidCanonico(identificador) && esNombreValido(nombre)
                && contenido != null && contenido.length > 0 && contenido.length <= MAX_BYTES
                && coincideTipo(mime, contenido)) {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(contenido);
            respaldo = ResultadoOperacion.aceptado(
                    new RespaldoCanonico(identificador, mime, nombre, contenido.length, hash));
        }
        return respaldo;
    }

    private static boolean esNombreValido(String nombre) {
        return CodificacionCanonica.esTextoValido(nombre, 128) && !nombre.contains("/")
                && !nombre.contains("\\") && !nombre.contains(":") && !".".equals(nombre) && !"..".equals(nombre);
    }

    // Comprobacion inicial de tipo, no sustituye validacion estructural ni garantiza que un archivo sea inocuo.
    private static boolean coincideTipo(String mime, byte[] contenido) {
        boolean coincide = false;
        if ("application/pdf".equals(mime)) {
            coincide = comienzaCon(contenido, new byte[] {37, 80, 68, 70, 45});
        } else if ("image/png".equals(mime)) {
            coincide = comienzaCon(contenido, new byte[] {(byte) 137, 80, 78, 71, 13, 10, 26, 10});
        } else if ("image/jpeg".equals(mime)) {
            coincide = comienzaCon(contenido, new byte[] {(byte) 255, (byte) 216, (byte) 255});
        }
        return coincide;
    }

    private static boolean comienzaCon(byte[] contenido, byte[] prefijo) {
        boolean coincide = contenido.length >= prefijo.length;
        int indice = 0;
        while (coincide && indice < prefijo.length) {
            coincide = contenido[indice] == prefijo[indice];
            indice++;
        }
        return coincide;
    }

    String obtenerIdentificador() {
        return identificador;
    }

    void escribir(DataOutputStream salida, int posicion) throws IOException {
        salida.writeInt(posicion);
        CodificacionCanonica.escribirTexto(salida, identificador);
        CodificacionCanonica.escribirTexto(salida, mime);
        CodificacionCanonica.escribirTexto(salida, nombre);
        salida.writeInt(longitud);
        salida.write(hash);
    }
}
