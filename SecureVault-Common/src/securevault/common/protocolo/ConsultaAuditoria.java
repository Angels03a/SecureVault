package securevault.common.protocolo;

import java.nio.ByteBuffer;
import java.util.Base64;

/** Cursor de un prefijo de bitacora; su MAC solo se autentica en Core. */
public final class ConsultaAuditoria {
    public static final int EVENTOS_POR_PAGINA = 25;
    static final int CARACTERES_CURSOR = 107;
    private static final int BYTES_CURSOR = 80;
    private final String cursor;
    private final long secuenciaCorte;
    private final long ultimaSecuencia;
    private final byte[] hashCorte;
    private final byte[] mac;

    private ConsultaAuditoria(String cursor, long secuenciaCorte, long ultimaSecuencia,
            byte[] hashCorte, byte[] mac) {
        this.cursor = cursor;
        this.secuenciaCorte = secuenciaCorte;
        this.ultimaSecuencia = ultimaSecuencia;
        this.hashCorte = hashCorte.clone();
        this.mac = mac.clone();
    }

    public static ResultadoOperacion<ConsultaAuditoria> interpretar(String cursor) {
        ResultadoOperacion<ConsultaAuditoria> consulta = ResultadoOperacion.rechazado();
        if (cursor != null) {
            if (cursor.isEmpty()) {
                consulta = ResultadoOperacion.aceptado(new ConsultaAuditoria("", 0, 0, new byte[32], new byte[32]));
            } else if (cursor.matches("[A-Za-z0-9_-]{107}")) {
                byte[] bytes = Base64.getUrlDecoder().decode(cursor);
                if (bytes.length == BYTES_CURSOR && cursor.equals(codificar(bytes))) {
                    consulta = interpretarBytes(cursor, bytes);
                }
            }
        }
        return consulta;
    }

    private static ResultadoOperacion<ConsultaAuditoria> interpretarBytes(String cursor, byte[] bytes) {
        ByteBuffer lector = ByteBuffer.wrap(bytes);
        long secuenciaCorte = lector.getLong();
        long ultima = lector.getLong();
        byte[] hash = new byte[32];
        byte[] mac = new byte[32];
        lector.get(hash).get(mac);
        ResultadoOperacion<ConsultaAuditoria> consulta = ResultadoOperacion.rechazado();
        if (ultima > 0 && ultima < secuenciaCorte) {
            consulta = ResultadoOperacion.aceptado(new ConsultaAuditoria(cursor, secuenciaCorte, ultima, hash, mac));
        }
        return consulta;
    }

    public static byte[] construirContenidoCursor(long secuenciaCorte, long ultima, byte[] hash) {
        return ByteBuffer.allocate(48).putLong(secuenciaCorte).putLong(ultima).put(hash).array();
    }

    public static String construirCursor(byte[] contenido, byte[] mac) {
        return codificar(ByteBuffer.allocate(BYTES_CURSOR).put(contenido).put(mac).array());
    }

    private static String codificar(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public boolean esPrimeraPagina() {
        return cursor.isEmpty();
    }

    public long obtenerSecuenciaCorte() {
        return secuenciaCorte;
    }

    public long obtenerUltimaSecuencia() {
        return ultimaSecuencia;
    }

    public byte[] copiarHashCorte() {
        return hashCorte.clone();
    }

    public boolean coincideMac(byte[] esperada) {
        return java.security.MessageDigest.isEqual(mac, esperada);
    }

    boolean coincideCon(ConsultaAuditoria otra) {
        return otra != null && cursor.equals(otra.cursor);
    }

    String codificarCarga() {
        return "{\"cursor\":\"" + cursor + "\"}";
    }
}
