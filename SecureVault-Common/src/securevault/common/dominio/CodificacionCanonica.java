package securevault.common.dominio;

import java.nio.ByteBuffer;
import java.security.MessageDigest;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Arrays;

/** Codificacion binaria compartida por las representaciones firmadas del contrato 07. */
final class CodificacionCanonica {
    private CodificacionCanonica() {
    }

    static void escribirTexto(DataOutputStream salida, String texto) throws IOException {
        byte[] bytesTexto = texto.getBytes(StandardCharsets.UTF_8);
        try {
            salida.writeInt(bytesTexto.length);
            salida.write(bytesTexto);
        } finally {
            Arrays.fill(bytesTexto, (byte) 0);
        }
    }

    static boolean esTextoValido(String texto, int maximoCaracteres) {
        boolean esValido = texto != null && !texto.isEmpty() && texto.length() <= maximoCaracteres * 2;
        if (esValido) {
            esValido = texto.codePointCount(0, texto.length()) <= maximoCaracteres
                    && Normalizer.isNormalized(texto, Normalizer.Form.NFC);
        }
        int indice = 0;
        while (esValido && indice < texto.length()) {
            int puntoCodigo = texto.codePointAt(indice);
            esValido = !Character.isISOControl(puntoCodigo)
                    && (puntoCodigo < Character.MIN_SURROGATE || puntoCodigo > Character.MAX_SURROGATE);
            indice += Character.charCount(puntoCodigo);
        }
        return esValido;
    }

    static boolean esIdentificadorClave(String identificador) {
        return identificador != null && identificador.matches("[!-~]{1,64}");
    }

    static boolean esUuidCanonico(String identificador) {
        return identificador != null
                && identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }
    static void actualizarBloque(MessageDigest calculador, byte[] contenido) {
        calculador.update(ByteBuffer.allocate(Integer.BYTES).putInt(contenido.length).array());
        calculador.update(contenido);
    }

}
