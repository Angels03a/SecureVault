package securevault.common.protocolo;

public final class LimitesProtocolo {

    public static final int VERSION = 1;
    public static final int MAX_BYTES_TRAMA_CONTROL = 16 * 1024;
    public static final int MAX_BYTES_TRAMA_CLIENTE = 5 * 1024 * 1024;
    public static final int MAX_BYTES_RESPUESTA_RESPALDO = 2 * 1024 * 1024;
    public static final int MAX_BYTES_TRAMA_M2M = MAX_BYTES_TRAMA_CLIENTE + 512;
    public static final int MAX_CARACTERES_TOKEN_SESION = 1837;
    // Forma lexical HS256; no implica autenticidad ni validez criptografica del token.
    public static final String FORMATO_TOKEN_SESION = "[A-Za-z0-9_-]{1,256}\\.[A-Za-z0-9_-]{1,1536}"
            + "\\.[A-Za-z0-9_-]{43}";

    private LimitesProtocolo() {
    }
}
