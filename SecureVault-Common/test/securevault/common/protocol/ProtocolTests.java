package securevault.common.protocol;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.logging.Logger;
import securevault.common.config.EnvironmentConfig;
import securevault.common.protocol.FrameReadResult.Status;

public final class ProtocolTests {

    private static final Logger LOGGER = Logger.getLogger(ProtocolTests.class.getName());
    private static final int TEST_LIMIT = 8;
    private final FrameCodec codec = new FrameCodec(TEST_LIMIT);
    private int passedTests;

    public static void main(String[] args) throws IOException {
        new ProtocolTests().run();
    }

    private void run() throws IOException {
        write_validBody_usesBigEndianLength();
        write_invalidBody_writesNothing();
        read_validBody_transfersOwnershipOnce();
        read_exactLimit_acceptsFrame();
        read_productionLimits_enforcesConfiguredBoundaries();
        read_overLimit_rejectsBeforeReadingBody();
        read_zeroLength_rejectsFrame();
        read_unsignedOverflow_rejectsFrame();
        read_emptyStream_reportsEndOfStream();
        read_partialHeader_reportsTruncated();
        read_partialBody_reportsTruncated();
        read_closedResult_doesNotExposeBody();
        read_twoFrames_preservesNextFrame();
        read_ioFailure_propagatesFailure();
        decode_validUnicode_preservesCharacters();
        decode_invalidUtf8_rejectsInput();
        parse_unknownAction_rejectsInput();
        requiresToken_knownActions_onlyLoginAndMfaArePublic();
        isSuccess_responseCodes_onlyOkSucceeds();
        parsePort_validBoundaries_acceptsPorts();
        parsePort_invalidValues_rejectsPorts();
        LOGGER.info("Pruebas aprobadas: " + passedTests);
    }

    private void write_validBody_usesBigEndianLength() throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] body = {12, 34};

        boolean isAccepted = codec.write(output, body);

        check(isAccepted && Arrays.equals(output.toByteArray(), new byte[]{0, 0, 0, 2, 12, 34}),
                "write_validBody_usesBigEndianLength");
    }

    private void write_invalidBody_writesNothing() throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        boolean isNullAccepted = codec.write(output, null);
        boolean isEmptyAccepted = codec.write(output, new byte[0]);
        boolean isLargeAccepted = codec.write(output, new byte[TEST_LIMIT + 1]);

        check(!isNullAccepted && !isEmptyAccepted && !isLargeAccepted && output.size() == 0,
                "write_invalidBody_writesNothing");
    }

    private void read_validBody_transfersOwnershipOnce() throws IOException {
        byte[] body = {0, 1, 2};
        try (FrameReadResult frame = readFrame(body.length, body)) {
            byte[] received = frame.takeBody().orElseThrow(AssertionError::new);
            check(frame.getStatus() == Status.ACCEPTED && Arrays.equals(body, received)
                    && !frame.takeBody().isPresent(), "read_validBody_transfersOwnershipOnce");
            Arrays.fill(received, (byte) 0);
        }
    }

    private void read_exactLimit_acceptsFrame() throws IOException {
        try (FrameReadResult frame = readFrame(TEST_LIMIT, new byte[TEST_LIMIT])) {
            check(frame.getStatus() == Status.ACCEPTED, "read_exactLimit_acceptsFrame");
        }
    }

    private void read_productionLimits_enforcesConfiguredBoundaries() throws IOException {
        FrameCodec clientCodec = new FrameCodec(ProtocolLimits.MAX_CLIENT_FRAME_BYTES);
        byte[] maximumBody = new byte[ProtocolLimits.MAX_CLIENT_FRAME_BYTES];
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        boolean isWritten = clientCodec.write(output, maximumBody);
        try (FrameReadResult frame = clientCodec.read(new ByteArrayInputStream(output.toByteArray()))) {
            byte[] received = frame.takeBody().orElseThrow(AssertionError::new);
            check(isWritten && frame.getStatus() == Status.ACCEPTED && received.length == maximumBody.length
                    && !clientCodec.write(output, new byte[maximumBody.length + 1]),
                    "read_productionLimits_enforcesConfiguredBoundaries");
            Arrays.fill(received, (byte) 0);
        }
    }

    private void read_overLimit_rejectsBeforeReadingBody() throws IOException {
        InputStream input = new ByteArrayInputStream(new byte[]{0, 0, 0, 9, 42});
        try (FrameReadResult frame = codec.read(input)) {
            check(frame.getStatus() == Status.INVALID_LENGTH && !frame.takeBody().isPresent()
                    && input.read() == 42, "read_overLimit_rejectsBeforeReadingBody");
        }
    }

    private void read_zeroLength_rejectsFrame() throws IOException {
        assertStatus(readFrame(0, new byte[0]), Status.INVALID_LENGTH, "read_zeroLength_rejectsFrame");
    }

    private void read_unsignedOverflow_rejectsFrame() throws IOException {
        assertStatus(readFrame(-1, new byte[0]), Status.INVALID_LENGTH, "read_unsignedOverflow_rejectsFrame");
    }

    private void read_emptyStream_reportsEndOfStream() throws IOException {
        try (FrameReadResult frame = codec.read(new ByteArrayInputStream(new byte[0]))) {
            check(frame.getStatus() == Status.END_OF_STREAM && !frame.takeBody().isPresent(),
                    "read_emptyStream_reportsEndOfStream");
        }
    }

    private void read_partialHeader_reportsTruncated() throws IOException {
        try (FrameReadResult frame = codec.read(new ByteArrayInputStream(new byte[]{0, 0}))) {
            check(frame.getStatus() == Status.TRUNCATED && !frame.takeBody().isPresent(),
                    "read_partialHeader_reportsTruncated");
        }
    }

    private void read_partialBody_reportsTruncated() throws IOException {
        assertStatus(readFrame(4, new byte[]{1, 2}), Status.TRUNCATED, "read_partialBody_reportsTruncated");
    }

    private void read_closedResult_doesNotExposeBody() throws IOException {
        FrameReadResult frame = readFrame(1, new byte[]{7});
        frame.close();
        frame.close();
        check(!frame.takeBody().isPresent(), "read_closedResult_doesNotExposeBody");
    }

    private void read_twoFrames_preservesNextFrame() throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        codec.write(output, new byte[]{1});
        codec.write(output, new byte[]{2});
        ByteArrayInputStream input = new ByteArrayInputStream(output.toByteArray());
        try (FrameReadResult first = codec.read(input); FrameReadResult second = codec.read(input)) {
            byte[] firstBody = first.takeBody().orElseThrow(AssertionError::new);
            byte[] secondBody = second.takeBody().orElseThrow(AssertionError::new);
            check(first.getStatus() == Status.ACCEPTED && second.getStatus() == Status.ACCEPTED
                    && firstBody[0] == 1 && secondBody[0] == 2 && input.available() == 0,
                    "read_twoFrames_preservesNextFrame");
        }
    }

    private void read_ioFailure_propagatesFailure() throws IOException {
        InputStream input = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("Fallo simulado");
            }
        };
        boolean hasFailed = false;
        try (FrameReadResult frame = codec.read(input)) {
            check(frame.getStatus() != Status.ACCEPTED, "read_ioFailure_notAccepted");
        } catch (IOException exception) {
            hasFailed = true;
        }
        check(hasFailed, "read_ioFailure_propagatesFailure");
    }

    private void decode_validUnicode_preservesCharacters() {
        String text = "México \uD83D\uDD12";
        char[] decoded = Utf8Codec.decode(text.getBytes(StandardCharsets.UTF_8)).orElseThrow(AssertionError::new);
        check(Arrays.equals(decoded, text.toCharArray()), "decode_validUnicode_preservesCharacters");
        Arrays.fill(decoded, '\0');
    }

    private void decode_invalidUtf8_rejectsInput() {
        check(!Utf8Codec.decode(new byte[]{(byte) 0xC0, (byte) 0xAF}).isPresent()
                && !Utf8Codec.decode(new byte[]{(byte) 0xE2, (byte) 0x82}).isPresent()
                && !Utf8Codec.decode(new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80}).isPresent()
                && !Utf8Codec.decode(null).isPresent(), "decode_invalidUtf8_rejectsInput");
    }

    private void parse_unknownAction_rejectsInput() {
        check(!ProtocolAction.parse("login").isPresent() && !ProtocolAction.parse("DELETE_ORDER").isPresent()
                && !ProtocolAction.parse(null).isPresent(), "parse_unknownAction_rejectsInput");
    }

    private void requiresToken_knownActions_onlyLoginAndMfaArePublic() {
        boolean isCorrect = true;
        for (ProtocolAction action : ProtocolAction.values()) {
            boolean isPublic = action == ProtocolAction.LOGIN || action == ProtocolAction.MFA_VERIFY;
            isCorrect = isCorrect && action.requiresToken() != isPublic
                    && ProtocolAction.parse(action.name()).orElse(null) == action;
        }
        check(isCorrect, "requiresToken_knownActions_onlyLoginAndMfaArePublic");
    }

    private void isSuccess_responseCodes_onlyOkSucceeds() {
        boolean isCorrect = true;
        for (ResponseCode code : ResponseCode.values()) {
            isCorrect = isCorrect && code.isSuccess() == (code == ResponseCode.OK);
        }
        check(isCorrect, "isSuccess_responseCodes_onlyOkSucceeds");
    }

    private void parsePort_validBoundaries_acceptsPorts() {
        check(EnvironmentConfig.parsePort("1").orElse(0) == 1
                && EnvironmentConfig.parsePort("65535").orElse(0) == 65535,
                "parsePort_validBoundaries_acceptsPorts");
    }

    private void parsePort_invalidValues_rejectsPorts() {
        String[] invalidPorts = {null, "", "0", "65536", "-1", " 8443", "8443 ", "8443x", "999999"};
        boolean hasRejectedAll = true;
        for (String invalidPort : invalidPorts) {
            hasRejectedAll = hasRejectedAll && !EnvironmentConfig.parsePort(invalidPort).isPresent();
        }
        check(hasRejectedAll, "parsePort_invalidValues_rejectsPorts");
    }

    private FrameReadResult readFrame(int length, byte[] body) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        DataOutputStream stream = new DataOutputStream(output);
        stream.writeInt(length);
        stream.write(body);
        return codec.read(new ByteArrayInputStream(output.toByteArray()));
    }

    private void assertStatus(FrameReadResult frame, Status expected, String testName) {
        try (FrameReadResult ownedFrame = frame) {
            check(ownedFrame.getStatus() == expected && !ownedFrame.takeBody().isPresent(), testName);
        }
    }

    private void check(boolean isCorrect, String testName) {
        if (!isCorrect) {
            throw new AssertionError(testName);
        }
        passedTests++;
    }
}
