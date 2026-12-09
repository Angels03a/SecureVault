package securevault.common.protocolo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.ResultadoLecturaTrama.Estado;

public final class PruebasProtocolo {

    private static final Logger LOGGER = Logger.getLogger(PruebasProtocolo.class.getName());
    private static final int LIMITE_PRUEBA = 8;
    private final CodificadorTramas codificador = new CodificadorTramas(LIMITE_PRUEBA);
    private int pruebasAprobadas;

    public static void main(String[] args) throws IOException {
        new PruebasProtocolo().ejecutar();
    }

    private void ejecutar() throws IOException {
        escribirTrama_contenidoValido_usaLongitudBigEndian();
        escribirTrama_contenidoInvalido_noEscribe();
        leerTrama_contenidoValido_transfiereUnaVez();
        leerTrama_limiteExacto_acepta();
        leerTrama_limitesConfigurados_respetaMaximos();
        leerTrama_longitudExcesiva_rechazaAntesDeLeer();
        leerTrama_longitudCero_rechaza();
        leerTrama_desbordamientoSinSigno_rechaza();
        leerTrama_flujoVacio_informaFin();
        leerTrama_encabezadoParcial_informaIncompleta();
        leerTrama_contenidoParcial_informaIncompleta();
        leerTrama_resultadoCerrado_noExponeContenido();
        leerTrama_dosTramas_conservaSiguiente();
        leerTrama_falloEntradaSalida_propagaFallo();
        decodificar_unicodeValido_conservaCaracteres();
        decodificar_utf8Invalido_rechaza();
        interpretarAccion_accionDesconocida_rechaza();
        requiereToken_accionesConocidas_soloLoginYMfaSonPublicas();
        esExitoso_codigosRespuesta_soloOkEsExitoso();
        interpretarPuerto_limitesValidos_acepta();
        interpretarPuerto_valoresInvalidos_rechaza();
        resultadoOperacion_aceptado_conservaEstadoYValor();
        resultadoOperacion_rechazado_noExponeValor();
        resultadoOperacion_fallido_distingueFallo();
        LOGGER.info("Pruebas aprobadas: " + pruebasAprobadas);
    }

    private void escribirTrama_contenidoValido_usaLongitudBigEndian() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] contenido = {12, 34};

        boolean estaAceptada = codificador.escribirTrama(salida, contenido);

        comprobar(estaAceptada && Arrays.equals(salida.toByteArray(), new byte[]{0, 0, 0, 2, 12, 34}),
                "escribirTrama_contenidoValido_usaLongitudBigEndian");
    }

    private void escribirTrama_contenidoInvalido_noEscribe() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();

        boolean aceptaNulo = codificador.escribirTrama(salida, null);
        boolean aceptaVacio = codificador.escribirTrama(salida, new byte[0]);
        boolean aceptaExceso = codificador.escribirTrama(salida, new byte[LIMITE_PRUEBA + 1]);

        comprobar(!aceptaNulo && !aceptaVacio && !aceptaExceso && salida.size() == 0,
                "escribirTrama_contenidoInvalido_noEscribe");
    }

    private void leerTrama_contenidoValido_transfiereUnaVez() throws IOException {
        byte[] contenido = {0, 1, 2};
        try (ResultadoLecturaTrama trama = leerTramaDePrueba(contenido.length, contenido)) {
            byte[] contenidoRecibido = trama.extraerContenido().obtenerValor();
            comprobar(trama.obtenerEstado() == Estado.ACEPTADA && Arrays.equals(contenido, contenidoRecibido)
                    && !trama.extraerContenido().esAceptado(), "leerTrama_contenidoValido_transfiereUnaVez");
            Arrays.fill(contenidoRecibido, (byte) 0);
        }
    }

    private void leerTrama_limiteExacto_acepta() throws IOException {
        try (ResultadoLecturaTrama trama = leerTramaDePrueba(LIMITE_PRUEBA, new byte[LIMITE_PRUEBA])) {
            comprobar(trama.obtenerEstado() == Estado.ACEPTADA, "leerTrama_limiteExacto_acepta");
        }
    }

    private void leerTrama_limitesConfigurados_respetaMaximos() throws IOException {
        CodificadorTramas codificadorCliente = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
        byte[] contenidoMaximo = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE];
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        boolean seEscribio = codificadorCliente.escribirTrama(salida, contenidoMaximo);
        try (ResultadoLecturaTrama trama = codificadorCliente.leerTrama(
                new ByteArrayInputStream(salida.toByteArray()))) {
            byte[] contenidoRecibido = trama.extraerContenido().obtenerValor();
            comprobar(seEscribio && trama.obtenerEstado() == Estado.ACEPTADA
                    && contenidoRecibido.length == contenidoMaximo.length
                    && !codificadorCliente.escribirTrama(salida, new byte[contenidoMaximo.length + 1]),
                    "leerTrama_limitesConfigurados_respetaMaximos");
            Arrays.fill(contenidoRecibido, (byte) 0);
        }
    }

    private void leerTrama_longitudExcesiva_rechazaAntesDeLeer() throws IOException {
        InputStream entrada = new ByteArrayInputStream(new byte[]{0, 0, 0, 9, 42});
        try (ResultadoLecturaTrama trama = codificador.leerTrama(entrada)) {
            comprobar(trama.obtenerEstado() == Estado.LONGITUD_INVALIDA && !trama.extraerContenido().esAceptado()
                    && entrada.read() == 42, "leerTrama_longitudExcesiva_rechazaAntesDeLeer");
        }
    }

    private void leerTrama_longitudCero_rechaza() throws IOException {
        comprobarEstado(leerTramaDePrueba(0, new byte[0]), Estado.LONGITUD_INVALIDA, "leerTrama_longitudCero_rechaza");
    }

    private void leerTrama_desbordamientoSinSigno_rechaza() throws IOException {
        comprobarEstado(leerTramaDePrueba(-1, new byte[0]), Estado.LONGITUD_INVALIDA,
                "leerTrama_desbordamientoSinSigno_rechaza");
    }

    private void leerTrama_flujoVacio_informaFin() throws IOException {
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(new byte[0]))) {
            comprobar(trama.obtenerEstado() == Estado.FIN_FLUJO && !trama.extraerContenido().esAceptado(),
                    "leerTrama_flujoVacio_informaFin");
        }
    }

    private void leerTrama_encabezadoParcial_informaIncompleta() throws IOException {
        try (ResultadoLecturaTrama trama = codificador.leerTrama(new ByteArrayInputStream(new byte[]{0, 0}))) {
            comprobar(trama.obtenerEstado() == Estado.INCOMPLETA && !trama.extraerContenido().esAceptado(),
                    "leerTrama_encabezadoParcial_informaIncompleta");
        }
    }

    private void leerTrama_contenidoParcial_informaIncompleta() throws IOException {
        comprobarEstado(leerTramaDePrueba(4, new byte[]{1, 2}), Estado.INCOMPLETA,
                "leerTrama_contenidoParcial_informaIncompleta");
    }

    private void leerTrama_resultadoCerrado_noExponeContenido() throws IOException {
        ResultadoLecturaTrama trama = leerTramaDePrueba(1, new byte[]{7});
        trama.close();
        trama.close();
        comprobar(!trama.extraerContenido().esAceptado(), "leerTrama_resultadoCerrado_noExponeContenido");
    }

    private void leerTrama_dosTramas_conservaSiguiente() throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        codificador.escribirTrama(salida, new byte[]{1});
        codificador.escribirTrama(salida, new byte[]{2});
        ByteArrayInputStream entrada = new ByteArrayInputStream(salida.toByteArray());
        try (ResultadoLecturaTrama primeraTrama = codificador.leerTrama(entrada);
                ResultadoLecturaTrama segundaTrama = codificador.leerTrama(entrada)) {
            byte[] primerContenido = primeraTrama.extraerContenido().obtenerValor();
            byte[] segundoContenido = segundaTrama.extraerContenido().obtenerValor();
            comprobar(primeraTrama.obtenerEstado() == Estado.ACEPTADA && segundaTrama.obtenerEstado() == Estado.ACEPTADA
                    && primerContenido[0] == 1 && segundoContenido[0] == 2 && entrada.available() == 0,
                    "leerTrama_dosTramas_conservaSiguiente");
        }
    }

    private void leerTrama_falloEntradaSalida_propagaFallo() throws IOException {
        InputStream entrada = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("Fallo simulado");
            }
        };
        boolean haFallado = false;
        try (ResultadoLecturaTrama trama = codificador.leerTrama(entrada)) {
            comprobar(trama.obtenerEstado() != Estado.ACEPTADA, "leerTrama_falloEntradaSalida_noAcepta");
        } catch (IOException excepcion) {
            haFallado = true;
        }
        comprobar(haFallado, "leerTrama_falloEntradaSalida_propagaFallo");
    }

    private void decodificar_unicodeValido_conservaCaracteres() {
        String texto = "México \uD83D\uDD12";
        char[] textoDecodificado = DecodificadorUtf8.decodificar(texto.getBytes(StandardCharsets.UTF_8))
                .obtenerValor();
        comprobar(Arrays.equals(textoDecodificado, texto.toCharArray()),
                "decodificar_unicodeValido_conservaCaracteres");
        Arrays.fill(textoDecodificado, '\0');
    }

    private void decodificar_utf8Invalido_rechaza() {
        comprobar(!DecodificadorUtf8.decodificar(new byte[]{(byte) 0xC0, (byte) 0xAF}).esAceptado()
                && !DecodificadorUtf8.decodificar(new byte[]{(byte) 0xE2, (byte) 0x82}).esAceptado()
                && !DecodificadorUtf8.decodificar(new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80}).esAceptado()
                && !DecodificadorUtf8.decodificar(null).esAceptado(), "decodificar_utf8Invalido_rechaza");
    }

    private void interpretarAccion_accionDesconocida_rechaza() {
        comprobar(!AccionProtocolo.interpretarAccion("login").esAceptado()
                && !AccionProtocolo.interpretarAccion("DELETE_ORDER").esAceptado()
                && !AccionProtocolo.interpretarAccion(null).esAceptado(),
                "interpretarAccion_accionDesconocida_rechaza");
    }

    private void requiereToken_accionesConocidas_soloLoginYMfaSonPublicas() {
        boolean esCorrecto = true;
        for (AccionProtocolo accion : AccionProtocolo.values()) {
            boolean esPublica = accion == AccionProtocolo.LOGIN || accion == AccionProtocolo.MFA_VERIFY;
            esCorrecto = esCorrecto && accion.requiereToken() != esPublica
                    && AccionProtocolo.interpretarAccion(accion.name()).obtenerValor() == accion;
        }
        comprobar(esCorrecto, "requiereToken_accionesConocidas_soloLoginYMfaSonPublicas");
    }

    private void esExitoso_codigosRespuesta_soloOkEsExitoso() {
        boolean esCorrecto = true;
        for (CodigoRespuesta codigo : CodigoRespuesta.values()) {
            esCorrecto = esCorrecto && codigo.esExitoso() == (codigo == CodigoRespuesta.OK);
        }
        comprobar(esCorrecto, "esExitoso_codigosRespuesta_soloOkEsExitoso");
    }

    private void interpretarPuerto_limitesValidos_acepta() {
        comprobar(ConfiguracionEntorno.interpretarPuerto("1").obtenerValor() == 1
                && ConfiguracionEntorno.interpretarPuerto("65535").obtenerValor() == 65535,
                "interpretarPuerto_limitesValidos_acepta");
    }

    private void interpretarPuerto_valoresInvalidos_rechaza() {
        String[] puertosInvalidos = {null, "", "0", "65536", "-1", " 8443", "8443 ", "8443x", "999999"};
        boolean rechazoTodos = true;
        for (String puertoInvalido : puertosInvalidos) {
            rechazoTodos = rechazoTodos && !ConfiguracionEntorno.interpretarPuerto(puertoInvalido).esAceptado();
        }
        comprobar(rechazoTodos, "interpretarPuerto_valoresInvalidos_rechaza");
    }

    private void resultadoOperacion_aceptado_conservaEstadoYValor() {
        ResultadoOperacion<String> aceptado = ResultadoOperacion.aceptado("prueba");
        comprobar(aceptado.esAceptado() && aceptado.obtenerEstado() == ResultadoOperacion.Estado.ACEPTADO
                && "prueba".equals(aceptado.obtenerValor()), "resultado aceptado explicito");
    }

    private void resultadoOperacion_rechazado_noExponeValor() {
        ResultadoOperacion<String> rechazado = ResultadoOperacion.rechazado();
        boolean accesoRechazado = false;
        try {
            rechazado.obtenerValor();
        } catch (IllegalStateException excepcion) {
            accesoRechazado = true;
        }
        comprobar(!rechazado.esAceptado() && accesoRechazado
                && rechazado.obtenerEstado() == ResultadoOperacion.Estado.RECHAZADO, "rechazo sin valor");
    }

    private void resultadoOperacion_fallido_distingueFallo() {
        ResultadoOperacion<String> fallo = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
        comprobar(!fallo.esAceptado() && fallo.obtenerEstado() == ResultadoOperacion.Estado.FALLO_SEGURIDAD,
                "fallo de seguridad distinto de rechazo de entrada");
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
            comprobar(tramaPropia.obtenerEstado() == estadoEsperado && !tramaPropia.extraerContenido().esAceptado(),
                    nombrePrueba);
        }
    }

    private void comprobar(boolean esCorrecto, String nombrePrueba) {
        if (!esCorrecto) {
            throw new AssertionError(nombrePrueba);
        }
        pruebasAprobadas++;
    }
}
