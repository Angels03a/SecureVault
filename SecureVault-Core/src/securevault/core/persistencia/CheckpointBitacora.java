package securevault.core.persistencia;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import securevault.common.protocolo.ResultadoOperacion;

/** Formato binario autenticado: dominio fijo, UUID, uint64, SHA-256, UTC, LP(kid), HMAC-SHA256. */
final class CheckpointBitacora {
    private static final byte[] DOMINIO = "SV-CHECKPOINT-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int LONGITUD_FIJA = DOMINIO.length + 16 + 8 + 32 + 8 + 4 + 32;
    static final int MAX_BYTES = LONGITUD_FIJA + 64;
    private final UUID instalacion;
    private final long secuencia;
    private final byte[] hash;
    private final long instanteUtc;
    private final String identificadorClave;

    CheckpointBitacora(UUID instalacion, long secuencia, byte[] hash, long instanteUtc, String identificadorClave) {
        if (!esValido(instalacion, secuencia, hash) || instanteUtc <= 0 || !esIdentificadorValido(identificadorClave)) {
            throw new IllegalArgumentException("Checkpoint invalido");
        }
        this.instalacion = instalacion;
        this.secuencia = secuencia;
        this.hash = hash.clone();
        this.instanteUtc = instanteUtc;
        this.identificadorClave = identificadorClave;
    }

    private static boolean esValido(UUID instalacion, long secuencia, byte[] hash) {
        return instalacion != null && secuencia >= 0 && hash != null && hash.length == 32
                && (secuencia != 0 || MessageDigest.isEqual(hash, new byte[32]));
    }

    static boolean esIdentificadorValido(String identificador) {
        return identificador != null && identificador.matches("[A-Za-z0-9_-]{1,64}");
    }

    long obtenerSecuencia() {
        return secuencia;
    }

    byte[] copiarHash() {
        return hash.clone();
    }

    boolean corresponde(UUID instalacionEsperada, String claveEsperada) {
        return instalacion.equals(instalacionEsperada) && identificadorClave.equals(claveEsperada);
    }

    byte[] codificar(SecretKey clave) throws GeneralSecurityException {
        byte[] identificador = identificadorClave.getBytes(StandardCharsets.US_ASCII);
        byte[] contenido = ByteBuffer.allocate(LONGITUD_FIJA + identificador.length - 32).put(DOMINIO)
                .putLong(instalacion.getMostSignificantBits()).putLong(instalacion.getLeastSignificantBits())
                .putLong(secuencia).put(hash).putLong(instanteUtc).putInt(identificador.length)
                .put(identificador).array();
        return ByteBuffer.allocate(contenido.length + 32).put(contenido).put(calcularMac(clave, contenido)).array();
    }

    static ResultadoOperacion<CheckpointBitacora> interpretar(byte[] sobre, SecretKey clave)
            throws GeneralSecurityException {
        ResultadoOperacion<CheckpointBitacora> checkpoint = ResultadoOperacion.rechazado();
        if (sobre != null && sobre.length > LONGITUD_FIJA && sobre.length <= MAX_BYTES) {
            byte[] contenido = Arrays.copyOf(sobre, sobre.length - 32);
            byte[] mac = Arrays.copyOfRange(sobre, contenido.length, sobre.length);
            if (MessageDigest.isEqual(mac, calcularMac(clave, contenido))) {
                checkpoint = interpretarContenido(ByteBuffer.wrap(contenido));
            }
        }
        return checkpoint;
    }

    private static ResultadoOperacion<CheckpointBitacora> interpretarContenido(ByteBuffer lector) {
        byte[] dominio = new byte[DOMINIO.length];
        lector.get(dominio);
        UUID instalacion = new UUID(lector.getLong(), lector.getLong());
        long secuencia = lector.getLong();
        byte[] hash = new byte[32];
        lector.get(hash);
        long instante = lector.getLong();
        int longitud = lector.getInt();
        ResultadoOperacion<CheckpointBitacora> checkpoint = ResultadoOperacion.rechazado();
        if (Arrays.equals(DOMINIO, dominio) && longitud >= 1 && longitud <= 64 && longitud == lector.remaining()
                && esValido(instalacion, secuencia, hash) && instante > 0) {
            byte[] identificador = new byte[longitud];
            lector.get(identificador);
            String clave = new String(identificador, StandardCharsets.US_ASCII);
            if (esIdentificadorValido(clave)) {
                checkpoint = ResultadoOperacion.aceptado(new CheckpointBitacora(instalacion, secuencia, hash,
                        instante, clave));
            }
        }
        return checkpoint;
    }

    private static byte[] calcularMac(SecretKey clave, byte[] contenido) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(clave);
        return mac.doFinal(contenido);
    }
}
