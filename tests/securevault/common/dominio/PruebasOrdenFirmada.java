package securevault.common.dominio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.ResultadoOperacion.Estado;

public final class PruebasOrdenFirmada {
    private static final String ORDEN = "00000000-0000-4000-8000-000000000001";
    private static final String OPERADOR = "00000000-0000-4000-8000-000000000002";
    private static final String ANEXO = "00000000-0000-4000-8000-000000000003";
    private static final String SEGUNDO_ANEXO = "00000000-0000-4000-8000-000000000004";
    private byte[] contenido;
    private byte[] firma;
    private OrdenCanonica orden;

    @Before
    public void preparar() throws NoSuchAlgorithmException {
        contenido = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
        // Vector de forma valida, no una firma RSA autentica. La autenticidad se prueba en Core.
        firma = new byte[256];
        RespaldoCanonico respaldo = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                contenido));
        orden = crearOrden(Collections.singletonList(respaldo), "12.34");
    }

    @Test
    public void crear_respaldosCoincidentes_acepta() throws NoSuchAlgorithmException {
        try (OrdenFirmada solicitud = crearSolicitud()) {
            assertEquals(1, solicitud.obtenerCantidadRespaldos());
            assertArrayEquals(contenido, obtenerAceptado(solicitud.copiarContenidoRespaldo(0)));
            assertArrayEquals(firma, obtenerAceptado(solicitud.copiarFirma()));
        }
    }

    @Test
    public void copiarContenidoRespaldo_identificadorPropio_devuelveCopia() throws NoSuchAlgorithmException {
        try (OrdenFirmada evidencia = crearSolicitud()) {
            UUID identificador = UUID.fromString(ANEXO);
            byte[] copia = obtenerAceptado(evidencia.copiarContenidoRespaldo(identificador));
            assertArrayEquals(contenido, copia);
            Arrays.fill(copia, (byte) 0);
            assertArrayEquals(contenido, obtenerAceptado(evidencia.copiarContenidoRespaldo(identificador)));
        }
    }

    @Test
    public void copiarContenidoRespaldo_identificadorAjeno_rechaza() throws NoSuchAlgorithmException {
        try (OrdenFirmada evidencia = crearSolicitud()) {
            assertEquals(Estado.RECHAZADO, evidencia.copiarContenidoRespaldo(UUID.fromString(SEGUNDO_ANEXO))
                    .obtenerEstado());
        }
    }

    @Test
    public void copiarContenidoRespaldo_identificadorNulo_rechaza() throws NoSuchAlgorithmException {
        try (OrdenFirmada evidencia = crearSolicitud()) {
            assertEquals(Estado.RECHAZADO, evidencia.copiarContenidoRespaldo((UUID) null).obtenerEstado());
        }
    }

    @Test
    public void copiarContenidoRespaldo_identificadorConEvidenciaCerrada_rechaza() throws NoSuchAlgorithmException {
        OrdenFirmada evidencia = crearSolicitud();
        evidencia.close();
        assertEquals(Estado.RECHAZADO, evidencia.copiarContenidoRespaldo(UUID.fromString(ANEXO)).obtenerEstado());
    }

    @Test
    public void crear_contenidoAlterado_rechaza() throws NoSuchAlgorithmException {
        byte[] alterado = contenido.clone();
        alterado[alterado.length - 1] ^= 1;
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.singletonList(alterado), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_contenidoAusente_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.<byte[]>emptyList(), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_contenidoAdicional_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Arrays.asList(contenido, contenido), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_contenidoNulo_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.<byte[]>singletonList(null), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_contenidoExcesivo_rechaza() throws NoSuchAlgorithmException {
        byte[] excesivo = new byte[RespaldoCanonico.MAX_BYTES + 1];
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.singletonList(excesivo), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_firmaTruncada_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.singletonList(contenido), new byte[255])
                .obtenerEstado());
    }

    @Test
    public void crear_firmaExcesiva_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.singletonList(contenido), new byte[1025])
                .obtenerEstado());
    }

    @Test
    public void crear_firmaNula_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, Collections.singletonList(contenido), null)
                .obtenerEstado());
    }

    @Test
    public void crear_listaNula_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(orden, null, firma).obtenerEstado());
    }

    @Test
    public void crear_respaldoEnLimite_acepta() throws NoSuchAlgorithmException {
        byte[] maximo = Arrays.copyOf(contenido, RespaldoCanonico.MAX_BYTES);
        RespaldoCanonico respaldo = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                maximo));
        OrdenCanonica ordenMaxima = crearOrden(Collections.singletonList(respaldo), "12.34");
        try (OrdenFirmada solicitud = obtenerAceptado(OrdenFirmada.crear(ordenMaxima,
                Collections.singletonList(maximo), firma))) {
            assertArrayEquals(maximo, obtenerAceptado(solicitud.copiarContenidoRespaldo(0)));
        }
    }

    @Test
    public void crear_ordenNula_rechaza() throws NoSuchAlgorithmException {
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(null, Collections.singletonList(contenido), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_respaldosIntercambiados_rechaza() throws NoSuchAlgorithmException {
        byte[] segundoContenido = "%PDF-2.0\n".getBytes(StandardCharsets.US_ASCII);
        RespaldoCanonico primero = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                contenido));
        RespaldoCanonico segundo = obtenerAceptado(RespaldoCanonico.crear(SEGUNDO_ANEXO, "application/pdf",
                "segundo.pdf", segundoContenido));
        OrdenCanonica conDos = crearOrden(Arrays.asList(primero, segundo), "12.34");
        assertEquals(Estado.RECHAZADO, OrdenFirmada.crear(conDos, Arrays.asList(segundoContenido, contenido), firma)
                .obtenerEstado());
    }

    @Test
    public void crear_entradasMutadas_conservaCopia() throws NoSuchAlgorithmException {
        byte[] original = contenido.clone();
        List<byte[]> contenidos = new ArrayList<byte[]>(Collections.singletonList(contenido));
        try (OrdenFirmada solicitud = obtenerAceptado(OrdenFirmada.crear(orden, contenidos, firma))) {
            contenido[0] ^= 1;
            firma[0] ^= 1;
            contenidos.clear();
            assertArrayEquals(original, obtenerAceptado(solicitud.copiarContenidoRespaldo(0)));
            assertArrayEquals(new byte[256], obtenerAceptado(solicitud.copiarFirma()));
        }
    }

    @Test
    public void copiarContenidoRespaldo_copiaMutada_noAlteraContenido() throws NoSuchAlgorithmException {
        try (OrdenFirmada solicitud = crearSolicitud()) {
            byte[] copia = obtenerAceptado(solicitud.copiarContenidoRespaldo(0));
            copia[0] ^= 1;
            assertArrayEquals(contenido, obtenerAceptado(solicitud.copiarContenidoRespaldo(0)));
        }
    }

    @Test
    public void copiarFirma_copiaMutada_noAlteraFirma() throws NoSuchAlgorithmException {
        try (OrdenFirmada solicitud = crearSolicitud()) {
            byte[] copia = obtenerAceptado(solicitud.copiarFirma());
            copia[0] ^= 1;
            assertArrayEquals(firma, obtenerAceptado(solicitud.copiarFirma()));
        }
    }

    @Test
    public void copiarContenidoRespaldo_posicionAjena_rechaza() throws NoSuchAlgorithmException {
        try (OrdenFirmada solicitud = crearSolicitud()) {
            assertEquals(Estado.RECHAZADO, solicitud.copiarContenidoRespaldo(1).obtenerEstado());
        }
    }

    @Test
    public void close_solicitudCerrada_noEntregaContenido() throws IOException, NoSuchAlgorithmException {
        OrdenFirmada solicitud = crearSolicitud();
        solicitud.close();
        solicitud.close();
        assertFalse(solicitud.estaAbierta());
        assertEquals(Estado.RECHAZADO, solicitud.copiarContenidoRespaldo(0).obtenerEstado());
        assertEquals(Estado.RECHAZADO, solicitud.copiarFirma().obtenerEstado());
        assertEquals(Estado.RECHAZADO, solicitud.calcularDigestIntencion().obtenerEstado());
    }

    @Test
    public void calcularDigestIntencion_vectorIndependiente_coincide() throws IOException, NoSuchAlgorithmException {
        try (OrdenFirmada solicitud = crearSolicitud()) {
            // Vector SHA-256 calculado con un codificador binario independiente en Python.
            byte[] esperado = Base64.getDecoder().decode("DiXPoQFCQBWcoAQbaBPY4LQIqnuxwDlJi+b4/C5HJ3A=");
            assertArrayEquals(esperado, obtenerAceptado(solicitud.calcularDigestIntencion()));
        }
    }

    @Test
    public void calcularDigestIntencion_repeticionIdentica_coincide() throws IOException, NoSuchAlgorithmException {
        try (OrdenFirmada primera = crearSolicitud(); OrdenFirmada segunda = crearSolicitud()) {
            assertArrayEquals(obtenerAceptado(primera.calcularDigestIntencion()),
                    obtenerAceptado(segunda.calcularDigestIntencion()));
        }
    }

    @Test
    public void calcularDigestIntencion_firmaDistinta_cambia() throws IOException, NoSuchAlgorithmException {
        try (OrdenFirmada primera = crearSolicitud()) {
            firma[0] ^= 1;
            try (OrdenFirmada segunda = crearSolicitud()) {
                assertFalse(Arrays.equals(obtenerAceptado(primera.calcularDigestIntencion()),
                        obtenerAceptado(segunda.calcularDigestIntencion())));
            }
        }
    }

    @Test
    public void calcularDigestIntencion_montoDistinto_cambia() throws IOException, NoSuchAlgorithmException {
        try (OrdenFirmada primera = crearSolicitud()) {
            RespaldoCanonico respaldo = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                    contenido));
            orden = crearOrden(Collections.singletonList(respaldo), "12.35");
            try (OrdenFirmada segunda = crearSolicitud()) {
                assertFalse(Arrays.equals(obtenerAceptado(primera.calcularDigestIntencion()),
                        obtenerAceptado(segunda.calcularDigestIntencion())));
            }
        }
    }

    @Test
    public void calcularDigestIntencion_respaldoDistinto_cambia() throws IOException, NoSuchAlgorithmException {
        try (OrdenFirmada primera = crearSolicitud()) {
            contenido[contenido.length - 1] ^= 1;
            RespaldoCanonico respaldo = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                    contenido));
            orden = crearOrden(Collections.singletonList(respaldo), "12.34");
            try (OrdenFirmada segunda = crearSolicitud()) {
                assertFalse(Arrays.equals(obtenerAceptado(primera.calcularDigestIntencion()),
                        obtenerAceptado(segunda.calcularDigestIntencion())));
            }
        }
    }

    private OrdenFirmada crearSolicitud() throws NoSuchAlgorithmException {
        return obtenerAceptado(OrdenFirmada.crear(orden, Collections.singletonList(contenido), firma));
    }

    private OrdenCanonica crearOrden(List<RespaldoCanonico> respaldos, String monto) {
        return obtenerAceptado(OrdenCanonica.crear(ORDEN, OPERADOR, "operador-1", obtenerAceptado(Monto.crear(monto)),
                "MXN", "José", "Prueba", respaldos));
    }

    private static <T> T obtenerAceptado(ResultadoOperacion<T> operacion) {
        assertTrue("La operacion debe ser aceptada", operacion.esAceptado());
        return operacion.obtenerValor();
    }
}
