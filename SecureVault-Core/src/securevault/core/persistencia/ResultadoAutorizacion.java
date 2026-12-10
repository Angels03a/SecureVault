package securevault.core.persistencia;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoOperacion;

/** Resultado interno y propietario exclusivo de una respuesta de consulta, aun no necesariamente confirmada. */
final class ResultadoAutorizacion implements AutoCloseable {
    private final CodigoRespuesta codigo;
    private byte[] respuestaConsulta;
    private boolean esConfirmado;

    ResultadoAutorizacion(CodigoRespuesta codigo) {
        if (codigo == null) {
            throw new IllegalArgumentException("Codigo de autorizacion requerido");
        }
        this.codigo = codigo;
    }

    /** El llamador cede la propiedad del arreglo. No implica commit. */
    ResultadoAutorizacion(byte[] respuestaConsulta) {
        if (respuestaConsulta == null || respuestaConsulta.length == 0
                || respuestaConsulta.length > LimitesProtocolo.MAX_BYTES_RESPUESTA_RESPALDO) {
            if (respuestaConsulta != null) {
                Arrays.fill(respuestaConsulta, (byte) 0);
            }
            throw new IllegalArgumentException("Respuesta de consulta fuera del limite");
        }
        codigo = CodigoRespuesta.OK;
        this.respuestaConsulta = respuestaConsulta;
    }

    CodigoRespuesta obtenerCodigo() {
        return codigo;
    }

    ResultadoOperacion<byte[]> calcularDigestConsulta() throws NoSuchAlgorithmException {
        ResultadoOperacion<byte[]> digest = ResultadoOperacion.rechazado();
        if (respuestaConsulta != null) {
            digest = ResultadoOperacion.aceptado(MessageDigest.getInstance("SHA-256").digest(respuestaConsulta));
        }
        return digest;
    }

    /** Invocar solamente despues del commit y del cierre de la conexion del servicio autoritativo. */
    void marcarConfirmado() {
        esConfirmado = true;
    }

    /** El resultado tentativo no permite transferir bytes. El consumidor debe limpiar el arreglo. */
    ResultadoOperacion<byte[]> transferirConsulta() {
        byte[] contenido = null;
        if (esConfirmado) {
            contenido = respuestaConsulta;
            respuestaConsulta = null;
        }
        return ResultadoOperacion.desdeTransferencia(contenido);
    }

    @Override
    public void close() {
        esConfirmado = false;
        if (respuestaConsulta != null) {
            Arrays.fill(respuestaConsulta, (byte) 0);
            respuestaConsulta = null;
        }
    }
}
