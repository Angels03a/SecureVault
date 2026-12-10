package securevault.core.persistencia;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoOperacion;

/** Resultado interno y propietario exclusivo de una respuesta autorizada, aun no necesariamente confirmada. */
final class ResultadoAutorizacion implements AutoCloseable {
    private final CodigoRespuesta codigo;
    private byte[] respuestaPayload;
    private boolean esConfirmado;

    ResultadoAutorizacion(CodigoRespuesta codigo) {
        if (codigo == null) {
            throw new IllegalArgumentException("Codigo de autorizacion requerido");
        }
        this.codigo = codigo;
    }

    /** El llamador cede la propiedad del arreglo. No implica commit. */
    ResultadoAutorizacion(byte[] respuestaPayload) {
        if (respuestaPayload == null || respuestaPayload.length == 0
                || respuestaPayload.length > LimitesProtocolo.MAX_BYTES_RESPUESTA_RESPALDO) {
            if (respuestaPayload != null) {
                Arrays.fill(respuestaPayload, (byte) 0);
            }
            throw new IllegalArgumentException("Respuesta autorizada fuera del limite");
        }
        codigo = CodigoRespuesta.OK;
        this.respuestaPayload = respuestaPayload;
    }

    CodigoRespuesta obtenerCodigo() {
        return codigo;
    }

    ResultadoOperacion<byte[]> calcularDigestConsulta() throws NoSuchAlgorithmException {
        ResultadoOperacion<byte[]> digest = ResultadoOperacion.rechazado();
        if (respuestaPayload != null) {
            digest = ResultadoOperacion.aceptado(MessageDigest.getInstance("SHA-256").digest(respuestaPayload));
        }
        return digest;
    }

    /** Invocar solamente despues del commit y del cierre de la conexion del servicio autoritativo. */
    void marcarConfirmado() {
        esConfirmado = true;
    }

    /** El resultado tentativo no permite transferir bytes. El consumidor debe limpiar el arreglo. */
    ResultadoOperacion<byte[]> transferirRespuesta() {
        byte[] contenido = null;
        if (esConfirmado) {
            contenido = respuestaPayload;
            respuestaPayload = null;
        }
        return ResultadoOperacion.desdeTransferencia(contenido);
    }

    @Override
    public void close() {
        esConfirmado = false;
        if (respuestaPayload != null) {
            Arrays.fill(respuestaPayload, (byte) 0);
            respuestaPayload = null;
        }
    }
}
