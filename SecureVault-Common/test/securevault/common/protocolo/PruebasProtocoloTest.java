package securevault.common.protocolo;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.ResultadoLecturaTrama.Estado;

public final class PruebasProtocoloTest {

    private static final int LIMITE_PRUEBA = 8;
    private final CodificadorTramas codificador = new CodificadorTramas(LIMITE_PRUEBA);

    @Test
    public void escribirTrama_contenidoValido_usaLongitudBigEndian() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] contenido = {12, 34};

        boolean estaAceptada = codificador.escribirTrama(salida, contenido);

        assertTrue("escribirTrama_contenidoValido_usaLongitudBigEndian",
                estaAceptada && Arrays.equals(salida.toByteArray(), new byte[]{0, 0, 0, 2, 12, 34}));
    }

    @Test
    public void escribirTrama_contenidoInvalido_noEscribe() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();

        boolean aceptaNulo = codificador.escribirTrama(salida, null);
        boolean aceptaVacio = codificador.escribirTrama(salida, new byte[0]);
        boolean aceptaExceso = codificador.escribirTrama(salida, new byte[LIMITE_PRUEBA + 1]);

        assertTrue("escribirTrama_contenidoInvalido_noEscribe",
                !aceptaNulo && !aceptaVacio && !aceptaExceso && salida.size() == 0);
    }

    @Test
    public void leerTrama_contenidoValido_transfiereUnaVez() throws IOException {
        byte[] contenido = {0, 1, 2};
        try (ResultadoLecturaTrama trama = leerTramaDePrueba(contenido.length, contenido)) {
            byte[] contenidoRecibido = trama.extraerContenido().obtenerValor();
            assertTrue("leerTrama_contenidoValido_transfiereUnaVez",
                    trama.obtenerEstado() == Estado.ACEPTADA && Arrays.equals(contenido, contenidoRecibido)
                    && !trama.extraerContenido().esAceptado());
            Arrays.fill(contenidoRecibido, (byte) 0);
        }
    }

    @Test
    public void leerTrama_limiteExacto_acepta() throws IOException {
        try (ResultadoLecturaTrama trama = leerTramaDePrueba(LIMITE_PRUEBA, new byte[LIMITE_PRUEBA])) {
            assertTrue("leerTrama_limiteExacto_acepta", trama.obtenerEstado() == Estado.ACEPTADA);
        }
    }

    @Test
    public void leerTrama_limitesConfigurados_respetaMaximos() throws IOException {
        CodificadorTramas codificadorCliente = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
        byte[] contenidoMaximo = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE];
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        boolean seEscribio = codificadorCliente.escribirTrama(salida, contenidoMaximo);
        try (ResultadoLecturaTrama trama = codificadorCliente.leerTrama(
                new ByteArrayInputStream(salida.toByteArray()))) {
            byte[] contenidoRecibido = trama.extraerContenido().obtenerValor();
            assertTrue("leerTrama_limitesConfigurados_respetaMaximos",
                    seEscribio && trama.obtenerEstado() == Estado.ACEPTADA
                    && contenidoRecibido.length == contenidoMaximo.length
                    && !codificadorCliente.escribirTrama(salida, new byte[contenidoMaximo.length + 1]));
            Arrays.fill(contenidoRecibido, (byte) 0);
        }
    }

    @Test
    public void leerTrama_longitudExcesiva_rechazaAntesDeLeer() throws IOException {
        InputStream entrada = new ByteArrayInputStream(new byte[]{0, 0, 0, 9, 42});
        try (ResultadoLecturaTrama trama = codificador.leerTrama(entrada)) {
            assertTrue("leerTrama_longitudExcesiva_rechazaAntesDeLeer",
                    trama.obtenerEstado() == Estado.LONGITUD_INVALIDA && !trama.extraerContenido().esAceptado()
                    && entrada.read() == 42);
        }
    }

    @Test
    public void leerTrama_longitudCero_rechaza() throws IOException {
        comprobarEstado(leerTramaDePrueba(0, new byte[0]), Estado.LONGITUD_INVALIDA, "leerTrama_longitudCero_rechaza");
    }

    @Test
    public void leerTrama_desbordamientoSinSigno_rechaza() throws IOException {
        comprobarEstado(leerTramaDePrueba(-1, new byte[0]), Estado.LONGITUD_INVALIDA,
                "leerTrama_desbordamientoSinSigno_rechaza");
    }

    @Test
    public void leerTrama_flujoVacio_informaFin() throws IOException {
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(new byte[0]))) {
            assertTrue("leerTrama_flujoVacio_informaFin",
                    trama.obtenerEstado() == Estado.FIN_FLUJO && !trama.extraerContenido().esAceptado());
        }
    }

    @Test
    public void leerTrama_encabezadoParcial_informaIncompleta() throws IOException {
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(new byte[]{0, 0}))) {
            assertTrue("leerTrama_encabezadoParcial_informaIncompleta",
                    trama.obtenerEstado() == Estado.INCOMPLETA && !trama.extraerContenido().esAceptado());
        }
    }

    @Test
    public void leerTrama_contenidoParcial_informaIncompleta() throws IOException {
        comprobarEstado(leerTramaDePrueba(4, new byte[]{1, 2}), Estado.INCOMPLETA,
                "leerTrama_contenidoParcial_informaIncompleta");
    }

    @Test
    public void leerTrama_resultadoCerrado_noExponeContenido() throws IOException {
        ResultadoLecturaTrama trama = leerTramaDePrueba(1, new byte[]{7});
        trama.close();
        trama.close();
        assertTrue("leerTrama_resultadoCerrado_noExponeContenido", !trama.extraerContenido().esAceptado());
    }

    @Test
    public void leerTrama_dosTramas_conservaSiguiente() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        codificador.escribirTrama(salida, new byte[]{1});
        codificador.escribirTrama(salida, new byte[]{2});
        ByteArrayInputStream entrada = new ByteArrayInputStream(salida.toByteArray());
        try (ResultadoLecturaTrama primeraTrama = codificador.leerTrama(entrada);
                ResultadoLecturaTrama segundaTrama = codificador.leerTrama(entrada)) {
            byte[] primerContenido = primeraTrama.extraerContenido().obtenerValor();
            byte[] segundoContenido = segundaTrama.extraerContenido().obtenerValor();
            assertTrue("leerTrama_dosTramas_conservaSiguiente",
                    primeraTrama.obtenerEstado() == Estado.ACEPTADA && segundaTrama.obtenerEstado() == Estado.ACEPTADA
                    && primerContenido[0] == 1 && segundoContenido[0] == 2 && entrada.available() == 0);
        }
    }

    @Test
    public void leerTrama_falloEntradaSalida_propagaFallo() throws IOException {
        InputStream entrada = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("Fallo simulado");
            }
        };
        boolean haFallado = false;
        try (ResultadoLecturaTrama trama = codificador.leerTrama(entrada)) {
            assertTrue("leerTrama_falloEntradaSalida_noAcepta", trama.obtenerEstado() != Estado.ACEPTADA);
        } catch (IOException excepcion) {
            haFallado = true;
        }
        assertTrue("leerTrama_falloEntradaSalida_propagaFallo", haFallado);
    }

    @Test
    public void decodificar_unicodeValido_conservaCaracteres() {
        String texto = "México \uD83D\uDD12";
        char[] textoDecodificado = DecodificadorUtf8.decodificar(texto.getBytes(StandardCharsets.UTF_8))
                .obtenerValor();
        assertTrue("decodificar_unicodeValido_conservaCaracteres",
                Arrays.equals(textoDecodificado, texto.toCharArray()));
        Arrays.fill(textoDecodificado, '\0');
    }

    @Test
    public void decodificar_utf8Invalido_rechaza() {
        assertTrue("decodificar_utf8Invalido_rechaza",
                !DecodificadorUtf8.decodificar(new byte[]{(byte) 0xC0, (byte) 0xAF}).esAceptado()
                && !DecodificadorUtf8.decodificar(new byte[]{(byte) 0xE2, (byte) 0x82}).esAceptado()
                && !DecodificadorUtf8.decodificar(new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80}).esAceptado()
                && !DecodificadorUtf8.decodificar(null).esAceptado());
    }

    @Test
    public void interpretarAccion_accionDesconocida_rechaza() {
        assertTrue("interpretarAccion_accionDesconocida_rechaza",
                !AccionProtocolo.interpretarAccion("login").esAceptado()
                && !AccionProtocolo.interpretarAccion("DELETE_ORDER").esAceptado()
                && !AccionProtocolo.interpretarAccion(null).esAceptado());
    }

    @Test
    public void requiereToken_accionesConocidas_soloLoginYMfaSonPublicas() {
        boolean esCorrecto = true;
        for (AccionProtocolo accion : AccionProtocolo.values()) {
            boolean esPublica = accion == AccionProtocolo.LOGIN || accion == AccionProtocolo.MFA_VERIFY;
            esCorrecto = esCorrecto && accion.requiereToken() != esPublica
                    && AccionProtocolo.interpretarAccion(accion.name()).obtenerValor() == accion;
        }
        assertTrue("requiereToken_accionesConocidas_soloLoginYMfaSonPublicas", esCorrecto);
    }

    @Test
    public void esExitoso_codigosRespuesta_soloOkEsExitoso() {
        boolean esCorrecto = true;
        for (CodigoRespuesta codigo : CodigoRespuesta.values()) {
            esCorrecto = esCorrecto && codigo.esExitoso() == (codigo == CodigoRespuesta.OK);
        }
        assertTrue("esExitoso_codigosRespuesta_soloOkEsExitoso", esCorrecto);
    }

    @Test
    public void interpretarPuerto_limitesValidos_acepta() {
        assertTrue("interpretarPuerto_limitesValidos_acepta",
                ConfiguracionEntorno.interpretarPuerto("1").obtenerValor() == 1
                && ConfiguracionEntorno.interpretarPuerto("65535").obtenerValor() == 65535);
    }

    @Test
    public void interpretarPuerto_valoresInvalidos_rechaza() {
        String[] puertosInvalidos = {null, "", "0", "65536", "-1", " 8443", "8443 ", "8443x", "999999"};
        boolean rechazoTodos = true;
        for (String puertoInvalido : puertosInvalidos) {
            rechazoTodos = rechazoTodos && !ConfiguracionEntorno.interpretarPuerto(puertoInvalido).esAceptado();
        }
        assertTrue("interpretarPuerto_valoresInvalidos_rechaza", rechazoTodos);
    }

    @Test
    public void resultadoOperacion_aceptado_conservaEstadoYValor() {
        ResultadoOperacion<String> aceptado = ResultadoOperacion.aceptado("prueba");
        assertTrue("resultado aceptado explicito",
                aceptado.esAceptado() && aceptado.obtenerEstado() == ResultadoOperacion.Estado.ACEPTADO
                && "prueba".equals(aceptado.obtenerValor()));
    }

    @Test
    public void resultadoOperacion_rechazado_noExponeValor() {
        ResultadoOperacion<String> rechazado = ResultadoOperacion.rechazado();
        boolean accesoRechazado = false;
        try {
            rechazado.obtenerValor();
        } catch (IllegalStateException excepcion) {
            accesoRechazado = true;
        }
        assertTrue("rechazo sin valor", !rechazado.esAceptado() && accesoRechazado
                && rechazado.obtenerEstado() == ResultadoOperacion.Estado.RECHAZADO);
    }

    @Test
    public void resultadoOperacion_fallido_distingueFallo() {
        ResultadoOperacion<String> fallo = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
        assertTrue("fallo de seguridad distinto de rechazo de entrada",
                !fallo.esAceptado() && fallo.obtenerEstado() == ResultadoOperacion.Estado.FALLO_SEGURIDAD);
    }

    private ResultadoLecturaTrama leerTramaDePrueba(int longitud, byte[] contenido) throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        DataOutputStream flujo = new DataOutputStream(salida);
        flujo.writeInt(longitud);
        flujo.write(contenido);
        return codificador.leerTrama(new ByteArrayInputStream(salida.toByteArray()));
    }

    private void comprobarEstado(ResultadoLecturaTrama trama, Estado estadoEsperado, String nombrePrueba) {
        try (ResultadoLecturaTrama tramaPropia = trama) {
            assertTrue(nombrePrueba, tramaPropia.obtenerEstado() == estadoEsperado
                    && !tramaPropia.extraerContenido().esAceptado());
        }
    }

}
