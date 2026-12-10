package securevault.common.dominio;

import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import securevault.common.protocolo.ResultadoOperacion;

/** Descriptor inmutable calculado desde los bytes recibidos, no desde un hash declarado por el cliente. */
public final class RespaldoCanonico {
    public static final int MAX_BYTES = 1024 * 1024;
    private static final String MIME_PDF = "application/pdf";
    private static final String MIME_PNG = "image/png";
    private static final String MIME_JPEG = "image/jpeg";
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
        if (contenido != null && contenido.length > 0 && contenido.length <= MAX_BYTES
                && coincideTipo(mime, contenido)) {
            respaldo = interpretarDescriptor(identificadorRespaldo, mime, nombreArchivo, contenido.length,
                    MessageDigest.getInstance("SHA-256").digest(contenido));
        }
        return respaldo;
    }

    // Cinco campos independientes del descriptor ORDER-v1; no acredita los bytes de un respaldo.
    static ResultadoOperacion<RespaldoCanonico> interpretarDescriptor(String identificador, String mime,
            String nombre, int longitud, byte[] hash) {
        ResultadoOperacion<RespaldoCanonico> respaldo = ResultadoOperacion.rechazado();
        if (CodificacionCanonica.esUuidCanonico(identificador) && esNombreValido(nombre)
                && esMimeAdmitido(mime) && longitud > 0 && longitud <= MAX_BYTES && hash != null && hash.length == 32) {
            respaldo = ResultadoOperacion.aceptado(new RespaldoCanonico(identificador, mime, nombre, longitud,
                    hash.clone()));
        }
        return respaldo;
    }

    private static boolean esMimeAdmitido(String mime) {
        return MIME_PDF.equals(mime) || MIME_PNG.equals(mime) || MIME_JPEG.equals(mime);
    }

    private static boolean esNombreValido(String nombreArchivo) {
        return CodificacionCanonica.esTextoValido(nombreArchivo, 128) && !nombreArchivo.contains("/")
                && !nombreArchivo.contains("\\") && !nombreArchivo.contains(":")
                && !".".equals(nombreArchivo) && !"..".equals(nombreArchivo);
    }

    // Comprobacion inicial de tipo, no sustituye validacion estructural ni garantiza que un archivo sea inocuo.
    private static boolean coincideTipo(String mime, byte[] contenido) {
        boolean coincide = false;
        if (MIME_PDF.equals(mime)) {
            coincide = comienzaCon(contenido, new byte[] {37, 80, 68, 70, 45});
        } else if (MIME_PNG.equals(mime)) {
            coincide = comienzaCon(contenido, new byte[] {(byte) 137, 80, 78, 71, 13, 10, 26, 10});
        } else if (MIME_JPEG.equals(mime)) {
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

    public int obtenerLongitudContenido() {
        return longitudContenido;
    }

    public byte[] obtenerHashContenido() {
        return hashContenido.clone();
    }

    /** Comprueba los bytes que se conservaran, no un hash declarado por el cliente. */
    public boolean coincideContenido(byte[] contenido) throws NoSuchAlgorithmException {
        boolean coincide = false;
        if (contenido != null && contenido.length == longitudContenido && coincideTipo(mime, contenido)) {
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
