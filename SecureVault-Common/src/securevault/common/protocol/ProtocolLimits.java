package securevault.common.protocol;

public final class ProtocolLimits {

    public static final int VERSION = 1;
    public static final int MAX_CONTROL_FRAME_BYTES = 16 * 1024;
    public static final int MAX_CLIENT_FRAME_BYTES = 5 * 1024 * 1024;
    public static final int MAX_M2M_FRAME_BYTES = MAX_CLIENT_FRAME_BYTES + 512;

    private ProtocolLimits() {
    }
}
