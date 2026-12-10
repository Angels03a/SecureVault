package securevault.common.protocolo;

import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;

/** Acumula campos ya leidos por AnalizadorJson; cede solo una orden completa y libera los bytes temporales. */
final class CargaOrdenJson implements AutoCloseable {
    static final int MAX_BYTES_FIRMA = 1024;
    private static final int MAX_RESPALDOS = 3;
    private final Map<String, String> campos = new HashMap<String, String>();
    private final List<RespaldoRecibido> respaldos = new ArrayList<RespaldoRecibido>();
    private byte[] firma;

    static int obtenerLimiteCampo(String nombre, int profundidad) {
        int maximo = 0;
        if (profundidad == 2) {
            maximo = obtenerLimiteOrden(nombre);
        } else if (profundidad == 3) {
            maximo = obtenerLimiteRespaldo(nombre);
        }
        return maximo;
    }

    private static int obtenerLimiteOrden(String nombre) {
        int maximo = 0;
        switch (nombre) {
            case "orderId":
            case "operatorId":
                maximo = 36;
                break;
            case "operatorKeyId":
                maximo = 64;
                break;
            case "amount":
                maximo = 12;
                break;
            case "currency":
                maximo = 3;
                break;
            case "beneficiary":
                maximo = 240;
                break;
            case "description":
                maximo = 2048;
                break;
            default:
                break;
        }
        return maximo;
    }

    private static int obtenerLimiteRespaldo(String nombre) {
        int maximo = 0;
        switch (nombre) {
            case "attachmentId":
                maximo = 36;
                break;
            case "mime":
                maximo = 32;
                break;
            case "displayName":
                maximo = 256;
                break;
            default:
                break;
        }
        return maximo;
    }

    boolean iniciarRespaldo() {
        boolean tieneEspacio = respaldos.size() < MAX_RESPALDOS;
        if (tieneEspacio) {
            respaldos.add(new RespaldoRecibido());
        }
        return tieneEspacio;
    }

    void recibirCampo(String nombre, String valor, int profundidad) {
        if (profundidad == 2) {
            campos.put(nombre, valor);
        } else {
            respaldos.get(respaldos.size() - 1).campos.put(nombre, valor);
        }
    }

    void recibirFirma(byte[] firma) {
        this.firma = firma;
    }

    void recibirContenido(byte[] contenido) {
        respaldos.get(respaldos.size() - 1).contenido = contenido;
    }

    ResultadoOperacion<OrdenFirmada> construir() throws NoSuchAlgorithmException {
        ResultadoOperacion<OrdenFirmada> resultado = ResultadoOperacion.rechazado();
        ResultadoOperacion<Monto> monto = Monto.crear(campos.get("amount"));
        if (campos.size() == 7 && monto.esAceptado() && firma != null && !respaldos.isEmpty()) {
            resultado = construirOrden(monto.obtenerValor());
        }
        return resultado;
    }

    private ResultadoOperacion<OrdenFirmada> construirOrden(Monto monto) throws NoSuchAlgorithmException {
        List<RespaldoCanonico> descriptores = new ArrayList<RespaldoCanonico>();
        List<byte[]> contenidos = new ArrayList<byte[]>();
        ResultadoOperacion<OrdenFirmada> resultado = ResultadoOperacion.rechazado();
        for (RespaldoRecibido respaldo : respaldos) {
            ResultadoOperacion<RespaldoCanonico> descriptor = respaldo.construir();
            if (descriptor.esAceptado()) {
                descriptores.add(descriptor.obtenerValor());
                contenidos.add(respaldo.contenido);
            }
        }
        if (descriptores.size() == respaldos.size()) {
            ResultadoOperacion<OrdenCanonica> orden = OrdenCanonica.crear(campos.get("orderId"),
                    campos.get("operatorId"), campos.get("operatorKeyId"), monto, campos.get("currency"),
                    campos.get("beneficiary"), campos.get("description"), descriptores);
            if (orden.esAceptado()) {
                resultado = OrdenFirmada.crear(orden.obtenerValor(), contenidos, firma);
            }
        }
        return resultado;
    }

    /** Base64 estandar, canonico, con padding exacto y sin espacios ni conversiones a String. */
    static ResultadoOperacion<byte[]> decodificarBase64(char[] caracteres, int maximoBytes) {
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        byte[] ascii = new byte[caracteres.length];
        boolean esAscii = caracteres.length > 0 && caracteres.length % 4 == 0;
        try {
            for (int indice = 0; esAscii && indice < caracteres.length; indice++) {
                esAscii = caracteres[indice] <= 127;
                ascii[indice] = (byte) caracteres[indice];
            }
            if (esAscii) {
                resultado = decodificarCanonico(ascii, maximoBytes);
            }
        } finally {
            Arrays.fill(ascii, (byte) 0);
        }
        return resultado;
    }

    private static ResultadoOperacion<byte[]> decodificarCanonico(byte[] ascii, int maximoBytes) {
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        try {
            byte[] contenido = Base64.getDecoder().decode(ascii);
            byte[] recodificado = Base64.getEncoder().encode(contenido);
            try {
                if (contenido.length > 0 && contenido.length <= maximoBytes && Arrays.equals(ascii, recodificado)) {
                    resultado = ResultadoOperacion.aceptado(contenido);
                }
            } finally {
                Arrays.fill(recodificado, (byte) 0);
                if (!resultado.esAceptado()) {
                    Arrays.fill(contenido, (byte) 0);
                }
            }
        } catch (IllegalArgumentException excepcion) {
            // El decodificador JDK usa excepciones para entradas Base64 invalidas.
            resultado = ResultadoOperacion.rechazado();
        }
        return resultado;
    }

    @Override
    public void close() {
        if (firma != null) {
            Arrays.fill(firma, (byte) 0);
        }
        for (RespaldoRecibido respaldo : respaldos) {
            if (respaldo.contenido != null) {
                Arrays.fill(respaldo.contenido, (byte) 0);
            }
            respaldo.campos.clear();
        }
        respaldos.clear();
        campos.clear();
    }

    private static final class RespaldoRecibido {
        private final Map<String, String> campos = new HashMap<String, String>();
        private byte[] contenido;

        ResultadoOperacion<RespaldoCanonico> construir() throws NoSuchAlgorithmException {
            return RespaldoCanonico.crear(campos.get("attachmentId"), campos.get("mime"),
                    campos.get("displayName"), contenido);
        }
    }
}
