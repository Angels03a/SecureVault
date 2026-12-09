package securevault.common.seguridad;

import java.util.Arrays;
import securevault.common.protocolo.ResultadoOperacion;

public final class ResultadoM2m implements AutoCloseable {
    public enum Estado {
        ACEPTADO, FORMATO_INVALIDO, IDENTIDAD_INVALIDA, FUERA_DE_VENTANA, MAC_INVALIDO, NONCE_RECHAZADO
    }

    private final Estado estado;
    private byte[] cuerpo;

    private ResultadoM2m(Estado estado, byte[] cuerpo) {
        this.estado = estado;
        this.cuerpo = cuerpo;
    }

    static ResultadoM2m rechazo(Estado estado) {
        return new ResultadoM2m(estado, null);
    }

    static ResultadoM2m aceptado(byte[] cuerpo) {
        return new ResultadoM2m(Estado.ACEPTADO, cuerpo);
    }

    public Estado obtenerEstado() {
        return estado;
    }

    public ResultadoOperacion<byte[]> extraerCuerpo() {
        byte[] transferido = cuerpo;
        cuerpo = null;
        return ResultadoOperacion.desdeTransferencia(transferido);
    }

    @Override
    public void close() {
        if (cuerpo != null) {
            Arrays.fill(cuerpo, (byte) 0);
            cuerpo = null;
        }
    }
}
