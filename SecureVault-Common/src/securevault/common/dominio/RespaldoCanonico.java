package securevault.common.dominio;

import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import securevault.common.protocolo.ResultadoOperacion;

/** Descriptor inmutable calculado desde los bytes recibidos, no desde un hash declarado por el cliente. */
public final class RespaldoCanonico {
    public static final int MAX_BYTES = 1024 * 1024;
    private final String identificadorRespaldo;
    private final String mime;
    private final String nombreArchivo;
    private final int longitudContenido;
    private final byte[] hashContenido;

    private RespaldoCanonico(String identificadorRespaldo, String mime, String nombreArchivo,
            int longitudContenido, byte[] hashContenido) {
        this.identificadorRespaldo = identificadorRespaldo;
        this.mime = mime;
        this.nombreArchivo = nombreArchivo;
        this.longitudContenido = longitudContenido;
        this.hashContenido = hashContenido;
    }

    // El llamador conserva la propiedad exclusiva de contenido hasta terminar su uso.
    // Excepcion de 4 parametros: identificador, MIME, nombre y contenido son campos independientes.
    public static ResultadoOperacion<RespaldoCanonico> crear(String identificadorRespaldo, String mime,
            String nombreArchivo,
            byte[] contenido) throws NoSuchAlgorithmException {
        ResultadoOperacion<RespaldoCanonico> respaldo = ResultadoOperacion.rechazado();
        if (CodificacionCanonica.esUuidCanonico(identificadorRespaldo) && esNombreValido(nombreArchivo)
                && contenido != null && contenido.length > 0 && contenido.length <= MAX_BYTES
                && coincideTipo(mime, contenido)) {
            byte[] hashContenido = MessageDigest.getInstance("SHA-256").digest(contenido);
            respaldo = ResultadoOperacion.aceptado(
                    new RespaldoCanonico(identificadorRespaldo, mime, nombreArchivo, contenido.length, hashContenido));
        }
        return respaldo;
    }

    private static boolean esNombreValido(String nombreArchivo) {
        return CodificacionCanonica.esTextoValido(nombreArchivo, 128) && !nombreArchivo.contains("/")
                && !nombreArchivo.contains("\\") && !nombreArchivo.contains(":")
                && !".".equals(nombreArchivo) && !"..".equals(nombreArchivo);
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

    public String obtenerIdentificador() {
        return identificadorRespaldo;
    }

    public String obtenerMime() {
        return mime;
    }

    public String obtenerNombreArchivo() {
        return nombreArchivo;
    }

    public byte[] obtenerHashContenido() {
        return hashContenido.clone();
    }

    /** Comprueba los bytes que se conservaran, no un hash declarado por el cliente. */
    boolean coincideContenido(byte[] contenido) throws NoSuchAlgorithmException {
        boolean coincide = false;
        if (contenido != null && contenido.length == longitudContenido) {
            byte[] hashRecibido = MessageDigest.getInstance("SHA-256").digest(contenido);
            coincide = MessageDigest.isEqual(hashContenido, hashRecibido);
        }
        return coincide;
    }

    void escribir(DataOutputStream salida, int posicion) throws IOException {
        salida.writeInt(posicion);
        CodificacionCanonica.escribirTexto(salida, identificadorRespaldo);
        CodificacionCanonica.escribirTexto(salida, mime);
        CodificacionCanonica.escribirTexto(salida, nombreArchivo);
        salida.writeInt(longitudContenido);
        salida.write(hashContenido);
    }
}
