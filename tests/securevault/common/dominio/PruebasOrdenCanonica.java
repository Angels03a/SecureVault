package securevault.common.dominio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import securevault.common.protocolo.ResultadoOperacion;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasOrdenCanonica {
    private static final String ORDEN = "00000000-0000-4000-8000-000000000001";
    private static final String OPERADOR = "00000000-0000-4000-8000-000000000002";
    private static final String ANEXO = "00000000-0000-4000-8000-000000000003";
    private static final byte[] PDF = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);

    @Test
    public void crear_montoMinimo_aceptado() {
        assertEquals("0.01", obtenerAceptado(Monto.crear("0.01")).obtenerTextoCanonico());
    }

    @Test
    public void crear_montoMaximo_aceptado() {
        assertEquals("999999999.99", obtenerAceptado(Monto.crear("999999999.99")).obtenerTextoCanonico());
    }

    @Test
    public void crear_montoCero_rechazado() {
        assertFalse(Monto.crear("0.00").esAceptado());
    }

    @Test
    public void crear_montoSobreMaximo_rechazado() {
        assertFalse(Monto.crear("1000000000.00").esAceptado());
    }

    @Test
    public void crear_montoNegativo_rechazado() {
        assertFalse(Monto.crear("-1.00").esAceptado());
    }

    @Test
    public void crear_formatosNoCanonicos_rechazados() {
        String[] textos = {null, "01.00", "1.0", "1.000", "1e2", "+1.00", " 1.00", "1,00", "１.００"};
        for (String texto : textos) {
            assertFalse(Monto.crear(texto).esAceptado());
        }
    }

    @Test
    public void crear_respaldoTipoIncorrecto_rechazado() throws NoSuchAlgorithmException {
        assertFalse(RespaldoCanonico.crear(ANEXO, "image/png", "archivo.png", PDF).esAceptado());
        assertFalse(RespaldoCanonico.crear(ANEXO, "text/plain", "archivo.txt", PDF).esAceptado());
    }

    @Test
    public void crear_respaldoRuta_rechazado() throws NoSuchAlgorithmException {
        assertFalse(RespaldoCanonico.crear(ANEXO, "application/pdf", "../archivo.pdf", PDF).esAceptado());
        assertFalse(RespaldoCanonico.crear(ANEXO, "application/pdf", "C:\\archivo.pdf", PDF).esAceptado());
    }

    @Test
    public void crear_respaldoFueraDeLimites_rechazado() throws NoSuchAlgorithmException {
        byte[] demasiadoGrande = Arrays.copyOf(PDF, RespaldoCanonico.MAX_BYTES + 1);
        assertFalse(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf", demasiadoGrande).esAceptado());
        assertFalse(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf", new byte[0]).esAceptado());
    }

    @Test
    public void crear_respaldoLimite_aceptado() throws NoSuchAlgorithmException {
        byte[] limite = Arrays.copyOf(PDF, RespaldoCanonico.MAX_BYTES);
        assertTrue(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf", limite).esAceptado());
    }

    @Test
    public void crear_ordenSinRespaldo_rechazada() {
        assertFalse(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", obtenerAceptado(Monto.crear("12.34")),
                "MXN", "José", "Prueba", Collections.<RespaldoCanonico>emptyList()).esAceptado());
    }

    @Test
    public void crear_respaldosDuplicados_rechazados() throws NoSuchAlgorithmException {
        RespaldoCanonico respaldo = crearRespaldo(PDF);
        assertFalse(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", obtenerAceptado(Monto.crear("12.34")),
                "MXN", "José", "Prueba", Arrays.asList(respaldo, respaldo)).esAceptado());
    }

    @Test
    public void crear_ordenConTextoNoNormalizado_rechazada() throws NoSuchAlgorithmException {
        List<RespaldoCanonico> respaldos = Collections.singletonList(crearRespaldo(PDF));
        Monto monto = obtenerAceptado(Monto.crear("12.34"));
        assertFalse(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", monto, "MXN", "Jose\u0301", "Prueba",
                respaldos).esAceptado());
    }

    @Test
    public void crear_ordenConControl_rechazada() throws NoSuchAlgorithmException {
        List<RespaldoCanonico> respaldos = Collections.singletonList(crearRespaldo(PDF));
        Monto monto = obtenerAceptado(Monto.crear("12.34"));
        assertFalse(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", monto, "MXN", "José", "\u0001",
                respaldos).esAceptado());
    }

    @Test
    public void crear_ordenConUnicodeInvalido_rechazada() throws NoSuchAlgorithmException {
        List<RespaldoCanonico> respaldos = Collections.singletonList(crearRespaldo(PDF));
        Monto monto = obtenerAceptado(Monto.crear("12.34"));
        assertFalse(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", monto, "MXN", "\ud800", "Prueba",
                respaldos).esAceptado());
    }

    @Test
    public void obtenerHash_vectorIndependiente_coincide() throws IOException, NoSuchAlgorithmException {
        OrdenCanonica orden = crearOrden(Collections.singletonList(crearRespaldo(PDF)));
        assertEquals(262, orden.obtenerBytesCanonicos().length);
        assertEquals("4117a4f9f826de84551ad6ac2ad080b3c2dfec8723466e45132e6ef8cdb48d3d",
                hexadecimal(orden.obtenerHash()));
    }

    @Test
    public void obtenerHash_contenidoModificado_cambia() throws IOException, NoSuchAlgorithmException {
        byte[] modificado = PDF.clone();
        modificado[6] ^= 1;
        OrdenCanonica original = crearOrden(Collections.singletonList(crearRespaldo(PDF)));
        OrdenCanonica alterada = crearOrden(Collections.singletonList(crearRespaldo(modificado)));
        assertFalse(Arrays.equals(original.obtenerHash(), alterada.obtenerHash()));
    }

    @Test
    public void obtenerBytesCanonicos_mutacionLista_noCambia() throws IOException, NoSuchAlgorithmException {
        List<RespaldoCanonico> respaldos = new ArrayList<RespaldoCanonico>();
        respaldos.add(crearRespaldo(PDF));
        OrdenCanonica orden = crearOrden(respaldos);
        byte[] bytes = orden.obtenerBytesCanonicos();
        respaldos.clear();
        assertArrayEquals(bytes, orden.obtenerBytesCanonicos());
    }

    private static RespaldoCanonico crearRespaldo(byte[] contenido) throws NoSuchAlgorithmException {
        return obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf", contenido));
    }

    private static OrdenCanonica crearOrden(List<RespaldoCanonico> respaldos) {
        return obtenerAceptado(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", obtenerAceptado(Monto.crear("12.34")),
                "MXN", "José", "Prueba", respaldos));
    }

    static <T> T obtenerAceptado(ResultadoOperacion<T> operacion) {
        assertTrue("La operacion debe ser aceptada", operacion.esAceptado());
        return operacion.obtenerValor();
    }

    static String hexadecimal(byte[] bytes) {
        StringBuilder texto = new StringBuilder();
        for (byte valor : bytes) {
            texto.append(String.format("%02x", valor & 0xff));
        }
        return texto.toString();
    }
}
