package securevault.core.persistencia;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;

public final class PruebasResultadoAutorizacion {
    @Test
    public void transferirRespuesta_antesDeConfirmar_noEntregaBytes() {
        byte[] cuerpo = {1, 2, 3};
        try (ResultadoAutorizacion resultado = new ResultadoAutorizacion(cuerpo)) {
            assertFalse(resultado.transferirRespuesta().esAceptado());
            assertArrayEquals(new byte[] {1, 2, 3}, cuerpo);
        }
        assertArrayEquals(new byte[3], cuerpo);
    }

    @Test
    public void transferirRespuesta_confirmada_transfiereUnaSolaVez() {
        byte[] cuerpo = {1, 2, 3};
        byte[] transferido;
        try (ResultadoAutorizacion resultado = new ResultadoAutorizacion(cuerpo)) {
            resultado.marcarConfirmado();
            ResultadoOperacion<byte[]> lectura = resultado.transferirRespuesta();
            assertTrue(lectura.esAceptado());
            transferido = lectura.obtenerValor();
            assertFalse(resultado.transferirRespuesta().esAceptado());
        }
        try {
            assertArrayEquals(new byte[] {1, 2, 3}, transferido);
        } finally {
            Arrays.fill(transferido, (byte) 0);
        }
    }

    @Test
    public void calcularDigestConsulta_tentativa_calculaHashSinTransferir()
            throws NoSuchAlgorithmException {
        byte[] cuerpo = {1, 2, 3};
        try (ResultadoAutorizacion resultado = new ResultadoAutorizacion(cuerpo)) {
            ResultadoOperacion<byte[]> digest = resultado.calcularDigestConsulta();
            assertTrue(digest.esAceptado());
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(cuerpo), digest.obtenerValor());
            assertFalse(resultado.transferirRespuesta().esAceptado());
        }
    }

    @Test
    public void transferirRespuesta_rechazoConfirmado_noPoseePayload() throws NoSuchAlgorithmException {
        try (ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.FORBIDDEN)) {
            resultado.marcarConfirmado();
            assertEquals(CodigoRespuesta.FORBIDDEN, resultado.obtenerCodigo());
            assertFalse(resultado.transferirRespuesta().esAceptado());
            assertFalse(resultado.calcularDigestConsulta().esAceptado());
        }
    }
}
