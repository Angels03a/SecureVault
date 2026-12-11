package securevault.common.protocolo;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;

/** Serializa la evidencia ya validada sin convertir el token o los documentos completos a String. */
final class CodificadorOrdenJson {
    private static final String HEXADECIMAL = "0123456789abcdef";
    private final ByteBuffer salida = ByteBuffer.allocate(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);

    byte[] codificar(OrdenFirmada firmada) {
        byte[] carga;
        try {
            escribirOrden(firmada.obtenerOrden());
            escribirRespaldos(firmada);
            escribir("],\"signature\":\"");
            escribirBase64(firmada.copiarFirma().obtenerValor());
            escribir("\"}");
            carga = Arrays.copyOf(salida.array(), salida.position());
        } finally {
            Arrays.fill(salida.array(), (byte) 0);
        }
        return carga;
    }

    private void escribirOrden(OrdenCanonica orden) {
        escribir("{");
        escribirCampo("orderId", orden.obtenerIdentificadorOrden());
        escribir(",");
        escribirCampo("operatorId", orden.obtenerIdentificadorOperador());
        escribir(",");
        escribirCampo("operatorKeyId", orden.obtenerIdentificadorClaveOperador());
        escribir(",");
        escribirCampo("amount", orden.obtenerMontoCanonico());
        escribir(",");
        escribirCampo("currency", orden.obtenerMoneda());
        escribir(",");
        escribirCampo("beneficiary", orden.obtenerBeneficiario());
        escribir(",");
        escribirCampo("description", orden.obtenerDescripcion());
        escribir(",\"attachments\":[");
    }

    private void escribirRespaldos(OrdenFirmada firmada) {
        int indice = 0;
        for (RespaldoCanonico respaldo : firmada.obtenerOrden().obtenerRespaldos()) {
            if (indice > 0) {
                escribir(",");
            }
            escribir("{");
            escribirCampo("attachmentId", respaldo.obtenerIdentificador());
            escribir(",");
            escribirCampo("mime", respaldo.obtenerMime());
            escribir(",");
            escribirCampo("displayName", respaldo.obtenerNombreArchivo());
            escribir(",\"content\":\"");
            escribirBase64(firmada.copiarContenidoRespaldo(indice).obtenerValor());
            escribir("\"}");
            indice++;
        }
    }

    private void escribirCampo(String nombre, String valor) {
        escribir("\"" + nombre + "\":\"");
        for (int indice = 0; indice < valor.length(); indice++) {
            char caracter = valor.charAt(indice);
            if (caracter >= 32 && caracter <= 126 && caracter != '"' && caracter != '\\') {
                salida.put((byte) caracter);
            } else {
                escribirUnicode(caracter);
            }
        }
        escribir("\"");
    }

    private void escribirUnicode(char caracter) {
        escribir("\\u");
        for (int desplazamiento = 12; desplazamiento >= 0; desplazamiento -= 4) {
            salida.put((byte) HEXADECIMAL.charAt((caracter >> desplazamiento) & 15));
        }
    }

    private void escribirBase64(byte[] contenido) {
        byte[] codificado = null;
        try {
            codificado = Base64.getEncoder().encode(contenido);
            salida.put(codificado);
        } finally {
            Arrays.fill(contenido, (byte) 0);
            if (codificado != null) {
                Arrays.fill(codificado, (byte) 0);
            }
        }
    }

    private void escribir(String texto) {
        salida.put(texto.getBytes(StandardCharsets.US_ASCII));
    }
}
