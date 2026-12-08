package securevault.common.protocolo;

public final class LimitesProtocolo {

    public static final int VERSION = 1;
    public static final int MAX_BYTES_TRAMA_CONTROL = 16 * 1024;
    public static final int MAX_BYTES_TRAMA_CLIENTE = 5 * 1024 * 1024;
    public static final int MAX_BYTES_TRAMA_M2M = MAX_BYTES_TRAMA_CLIENTE + 512;

    private LimitesProtocolo() {
    }
}
