package securevault.common.dominio;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import securevault.common.protocolo.DecodificadorUtf8;
import securevault.common.protocolo.ResultadoOperacion;

/** Decodifica la representacion existente sin confiar en longitudes, posiciones ni campos de la red. */
final class LectorOrdenCanonica {
    private final ByteBuffer lector;
    private boolean esValido = true;

    LectorOrdenCanonica(byte[] contenido) {
        lector = ByteBuffer.wrap(contenido).asReadOnlyBuffer();
    }

    ResultadoOperacion<OrdenCanonica> interpretar() {
        String etiqueta = leerTexto(11);
        String identificador = leerTexto(36);
        String operador = leerTexto(36);
        String clave = leerTexto(64);
        ResultadoOperacion<Monto> monto = Monto.crear(leerTexto(12));
        String moneda = leerTexto(3);
        String beneficiario = leerTexto(120 * 4);
        String descripcion = leerTexto(1024 * 4);
        List<RespaldoCanonico> respaldos = leerRespaldos();
        ResultadoOperacion<OrdenCanonica> orden = ResultadoOperacion.rechazado();
        if (esValido && !lector.hasRemaining() && "SV-ORDER-v1".equals(etiqueta) && monto.esAceptado()) {
            orden = OrdenCanonica.crear(identificador, operador, clave, monto.obtenerValor(), moneda, beneficiario,
                    descripcion, respaldos);
        }
        return orden;
    }

    private List<RespaldoCanonico> leerRespaldos() {
        List<RespaldoCanonico> respaldos = new ArrayList<RespaldoCanonico>();
        int cantidad = leerEntero();
        esValido = esValido && cantidad >= 1 && cantidad <= 3;
        for (int posicion = 0; esValido && posicion < cantidad; posicion++) {
            ResultadoOperacion<RespaldoCanonico> respaldo = leerRespaldo(posicion);
            esValido = esValido && respaldo.esAceptado();
            if (esValido) {
                respaldos.add(respaldo.obtenerValor());
            }
        }
        return respaldos;
    }

    private ResultadoOperacion<RespaldoCanonico> leerRespaldo(int posicion) {
        int posicionRecibida = leerEntero();
        String identificador = leerTexto(36);
        String mime = leerTexto(32);
        String nombre = leerTexto(128 * 4);
        int longitud = leerEntero();
        byte[] hash = leerBytes(32, 32);
        ResultadoOperacion<RespaldoCanonico> respaldo = ResultadoOperacion.rechazado();
        if (esValido && posicionRecibida == posicion) {
            respaldo = RespaldoCanonico.interpretarDescriptor(identificador, mime, nombre, longitud, hash);
        }
        return respaldo;
    }

    private String leerTexto(int maximoBytes) {
        byte[] bytes = leerBytes(leerEntero(), maximoBytes);
        String texto = "";
        try {
            ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(bytes);
            esValido = esValido && lectura.esAceptado();
            if (lectura.esAceptado()) {
                char[] caracteres = lectura.obtenerValor();
                try {
                    texto = new String(caracteres);
                } finally {
                    Arrays.fill(caracteres, '\0');
                }
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return texto;
    }

    private int leerEntero() {
        int entero = -1;
        esValido = esValido && lector.remaining() >= Integer.BYTES;
        if (esValido) {
            entero = lector.getInt();
        }
        return entero;
    }

    private byte[] leerBytes(int longitud, int maximo) {
        byte[] bytes = new byte[0];
        esValido = esValido && longitud > 0 && longitud <= maximo && longitud <= lector.remaining();
        if (esValido) {
            bytes = new byte[longitud];
            lector.get(bytes);
        }
        return bytes;
    }
}
