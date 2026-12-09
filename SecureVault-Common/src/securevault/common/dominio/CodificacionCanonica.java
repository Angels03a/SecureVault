package securevault.common.dominio;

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
        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
        try {
            salida.writeInt(bytes.length);
            salida.write(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    static boolean esTextoValido(String texto, int maximo) {
        boolean valido = texto != null && !texto.isEmpty() && texto.length() <= maximo * 2;
        if (valido) {
            valido = texto.codePointCount(0, texto.length()) <= maximo
                    && Normalizer.isNormalized(texto, Normalizer.Form.NFC);
        }
        int indice = 0;
        while (valido && indice < texto.length()) {
            int codigo = texto.codePointAt(indice);
            valido = !Character.isISOControl(codigo)
                    && (codigo < Character.MIN_SURROGATE || codigo > Character.MAX_SURROGATE);
            indice += Character.charCount(codigo);
        }
        return valido;
    }

    static boolean esIdentificadorClave(String identificador) {
        return identificador != null && identificador.matches("[!-~]{1,64}");
    }

    static boolean esUuidCanonico(String identificador) {
        return identificador != null
                && identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }
}
