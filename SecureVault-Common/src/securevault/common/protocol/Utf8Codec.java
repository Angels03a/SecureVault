package securevault.common.protocol;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

public final class Utf8Codec {

    private Utf8Codec() {
    }

    /**
     * Decodes strict UTF-8. The recipient owns and must clear the returned array.
     */
    public static Optional<char[]> decode(byte[] body) {
        Optional<char[]> decodedBody = Optional.empty();
        if (body != null && body.length > 0 && body.length <= ProtocolLimits.MAX_CLIENT_FRAME_BYTES) {
            char[] scratch = new char[body.length];
            try {
                decodedBody = decodeInto(body, scratch);
            } finally {
                Arrays.fill(scratch, '\0');
            }
        }
        return decodedBody;
    }

    private static Optional<char[]> decodeInto(byte[] body, char[] scratch) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        CharBuffer characters = CharBuffer.wrap(scratch);
        Optional<char[]> decodedBody = Optional.empty();
        if (decoder.decode(ByteBuffer.wrap(body), characters, true).isUnderflow()
                && decoder.flush(characters).isUnderflow()) {
            decodedBody = Optional.of(Arrays.copyOf(scratch, characters.position()));
        }
        return decodedBody;
    }
}
