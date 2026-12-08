package securevault.common.protocol;

import java.util.Arrays;
import java.util.Optional;

public final class FrameReadResult implements AutoCloseable {

    public enum Status {
        ACCEPTED,
        END_OF_STREAM,
        INVALID_LENGTH,
        TRUNCATED
    }

    private final Status status;
    private byte[] body;

    FrameReadResult(Status status, byte[] body) {
        this.status = status;
        this.body = body;
    }

    public Status getStatus() {
        return status;
    }

    /**
     * Transfers ownership once. The recipient must clear the returned bytes after use.
     */
    public Optional<byte[]> takeBody() {
        byte[] ownedBody = body;
        body = null;
        return Optional.ofNullable(ownedBody);
    }

    @Override
    public void close() {
        if (body != null) {
            Arrays.fill(body, (byte) 0);
            body = null;
        }
    }
}
