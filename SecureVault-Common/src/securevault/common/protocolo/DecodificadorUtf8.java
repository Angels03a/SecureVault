package securevault.common.protocolo;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

public final class DecodificadorUtf8 {

    private DecodificadorUtf8() {
    }

    /**
     * Decodifica UTF-8 estricto. El consumidor debe limpiar el arreglo que recibe.
     */
    public static Optional<char[]> decodificar(byte[] contenido) {
        Optional<char[]> contenidoDecodificado = Optional.empty();
        if (contenido != null && contenido.length > 0 && contenido.length <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE) {
            char[] bufferTemporal = new char[contenido.length];
            try {
                contenidoDecodificado = decodificarEnBuffer(contenido, bufferTemporal);
            } finally {
                Arrays.fill(bufferTemporal, '\0');
            }
        }
        return contenidoDecodificado;
    }

    private static Optional<char[]> decodificarEnBuffer(byte[] contenido, char[] bufferTemporal) {
        // Rechazar secuencias malformadas en lugar de sustituir caracteres.
        CharsetDecoder decodificador = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        CharBuffer caracteres = CharBuffer.wrap(bufferTemporal);
        Optional<char[]> contenidoDecodificado = Optional.empty();
        if (decodificador.decode(ByteBuffer.wrap(contenido), caracteres, true).isUnderflow()
                && decodificador.flush(caracteres).isUnderflow()) {
            contenidoDecodificado = Optional.of(Arrays.copyOf(bufferTemporal, caracteres.position()));
        }
        return contenidoDecodificado;
    }
}
