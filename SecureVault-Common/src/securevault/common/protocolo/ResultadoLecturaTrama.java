package securevault.common.protocolo;

import java.util.Arrays;
import java.util.Optional;

public final class ResultadoLecturaTrama implements AutoCloseable {

    public enum Estado {
        ACEPTADA,
        FIN_FLUJO,
        LONGITUD_INVALIDA,
        INCOMPLETA
    }

    private final Estado estado;
    private byte[] contenido;

    ResultadoLecturaTrama(Estado estado, byte[] contenido) {
        this.estado = estado;
        this.contenido = contenido;
    }

    public Estado obtenerEstado() {
        return estado;
    }

    /**
     * Transfiere el contenido una sola vez. El consumidor debe limpiar los bytes después de usarlos.
     */
    public Optional<byte[]> extraerContenido() {
        byte[] contenidoTransferido = contenido;
        // La instancia pierde acceso al arreglo después de transferirlo.
        contenido = null;
        return Optional.ofNullable(contenidoTransferido);
    }

    @Override
    public void close() {
        if (contenido != null) {
            Arrays.fill(contenido, (byte) 0);
            contenido = null;
        }
    }
}
