package securevault.common.protocolo;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Objects;
import securevault.common.protocolo.ResultadoLecturaTrama.Estado;

public final class CodificadorTramas {

    private final int maxBytesTrama;

    public CodificadorTramas(int maxBytesTrama) {
        if (maxBytesTrama <= 0 || maxBytesTrama > LimitesProtocolo.MAX_BYTES_TRAMA_M2M) {
            throw new IllegalArgumentException("Límite de trama inválido");
        }
        this.maxBytesTrama = maxBytesTrama;
    }

    /**
     * Lee una trama acotada. El consumidor debe cerrar la conexión si la trama se rechaza.
     */
    public ResultadoLecturaTrama leerTrama(InputStream entrada) throws IOException {
        Objects.requireNonNull(entrada, "input");
        DataInputStream flujo = new DataInputStream(entrada);
        ResultadoLecturaTrama trama = new ResultadoLecturaTrama(Estado.FIN_FLUJO, null);
        int primerByte = flujo.read();
        if (primerByte != -1) {
            try {
                int longitud = leerLongitud(flujo, primerByte);
                // Validar antes de reservar memoria para el contenido.
                if (esLongitudValida(longitud)) {
                    trama = leerContenido(flujo, longitud);
                } else {
                    trama = new ResultadoLecturaTrama(Estado.LONGITUD_INVALIDA, null);
                }
            } catch (EOFException excepcion) {
                trama = new ResultadoLecturaTrama(Estado.INCOMPLETA, null);
            }
        }
        return trama;
    }

    private int leerLongitud(DataInputStream flujo, int primerByte) throws IOException {
        return (primerByte << 24) | (flujo.readUnsignedByte() << 16)
                | (flujo.readUnsignedByte() << 8) | flujo.readUnsignedByte();
    }

    private ResultadoLecturaTrama leerContenido(DataInputStream flujo, int longitud) throws IOException {
        byte[] contenido = new byte[longitud];
        boolean estaCompleto = false;
        ResultadoLecturaTrama trama;
        try {
            flujo.readFully(contenido);
            trama = new ResultadoLecturaTrama(Estado.ACEPTADA, contenido);
            estaCompleto = true;
        } finally {
            if (!estaCompleto) {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        return trama;
    }

    /**
     * Escribe una trama sin cerrar el flujo. Un contenido inválido no genera salida.
     */
    public boolean escribirTrama(OutputStream salida, byte[] contenido) throws IOException {
        Objects.requireNonNull(salida, "output");
        boolean estaAceptada = contenido != null && esLongitudValida(contenido.length);
        if (estaAceptada) {
            DataOutputStream flujo = new DataOutputStream(salida);
            flujo.writeInt(contenido.length);
            flujo.write(contenido);
            flujo.flush();
        }
        return estaAceptada;
    }

    private boolean esLongitudValida(int longitud) {
        return longitud > 0 && longitud <= maxBytesTrama;
    }
}
