package securevault.common.protocol;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;
import securevault.common.protocol.FrameReadResult.Status;

public final class FrameCodec {

    private final int maxFrameBytes;

    public FrameCodec(int maxFrameBytes) {
        if (maxFrameBytes <= 0 || maxFrameBytes > ProtocolLimits.MAX_M2M_FRAME_BYTES) {
            throw new IllegalArgumentException("Límite de trama inválido");
        }
        this.maxFrameBytes = maxFrameBytes;
    }

    /**
     * Reads one bounded frame. The caller owns the stream and must close the connection on rejection.
     */
    public FrameReadResult read(InputStream input) throws IOException {
        Objects.requireNonNull(input, "input");
        DataInputStream stream = new DataInputStream(input);
        FrameReadResult frame = new FrameReadResult(Status.END_OF_STREAM, null);
        int firstByte = stream.read();
        if (firstByte != -1) {
            try {
                int length = readLength(stream, firstByte);
                if (isValidLength(length)) {
                    frame = readBody(stream, length);
                } else {
                    frame = new FrameReadResult(Status.INVALID_LENGTH, null);
                }
            } catch (EOFException exception) {
                frame = new FrameReadResult(Status.TRUNCATED, null);
            }
        }
        return frame;
    }

    private int readLength(DataInputStream stream, int firstByte) throws IOException {
        return (firstByte << 24) | (stream.readUnsignedByte() << 16)
                | (stream.readUnsignedByte() << 8) | stream.readUnsignedByte();
    }

    private FrameReadResult readBody(DataInputStream stream, int length) throws IOException {
        byte[] body = new byte[length];
        boolean isComplete = false;
        FrameReadResult frame;
        try {
            stream.readFully(body);
            frame = new FrameReadResult(Status.ACCEPTED, body);
            isComplete = true;
        } finally {
            if (!isComplete) {
                Arrays.fill(body, (byte) 0);
            }
        }
        return frame;
    }

    /**
     * Writes one frame without closing the stream. Invalid payloads produce no output.
     */
    public boolean write(OutputStream output, byte[] body) throws IOException {
        Objects.requireNonNull(output, "output");
        boolean isAccepted = body != null && isValidLength(body.length);
        if (isAccepted) {
            DataOutputStream stream = new DataOutputStream(output);
            stream.writeInt(body.length);
            stream.write(body);
            stream.flush();
        }
        return isAccepted;
    }

    private boolean isValidLength(int length) {
        return length > 0 && length <= maxFrameBytes;
    }
}
