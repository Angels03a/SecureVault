package securevault.pruebas;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.ResultadoM2m.Estado;
import securevault.common.seguridad.ResultadoM2m;
import securevault.core.seguridad.RegistroNoncesMemoria;
import securevault.proxy.seguridad.LimitadorIp;

public final class PruebasM2m {
    private static final String RAIZ = "{\"version\":1,\"requestId\":\"12345678-1234-1234-1234-123456789abc\","
            + "\"action\":\"LOGIN\",\"payload\":";
    private static final byte[] CUERPO = (RAIZ + "{}}").getBytes(StandardCharsets.UTF_8);
    private final RelojPrueba reloj = new RelojPrueba();
    private final byte[] clave = new byte[32];
    private final AutenticadorM2m autenticador;

    public PruebasM2m() {
        for (int indice = 0; indice < clave.length; indice++) {
            clave[indice] = (byte) indice;
        }
        autenticador = new AutenticadorM2m("prueba", clave, reloj);
    }

    @Test
    public void verificar_vectorExterno_acepta() throws GeneralSecurityException {
        String vector = "0000000d53562d4d324d2d5245512d76310000000670727565626100000000000003e80001020304"
                + "05060708090a0b0c0d0e0f000000027b7df27bfcbc9b2f27cdcc0aaa400126857a8b9b0d261a08b60aa974778d107b4c73";
        byte[] sobre = new byte[vector.length() / 2];
        for (int indice = 0; indice < sobre.length; indice++) {
            sobre[indice] = (byte) Integer.parseInt(vector.substring(indice * 2, indice * 2 + 2), 16);
        }
        try (ResultadoM2m resultado = autenticador.verificar(sobre, registro())) {
            assertTrue("vector externo", resultado.obtenerEstado() == Estado.ACEPTADO
                    && Arrays.equals(resultado.extraerCuerpo().obtenerValor(), new byte[]{'{', '}'}));
        }
    }

    @Test
    public void verificar_sobreValido_transfiereUnaVez() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        RegistroNoncesMemoria registro = registro();
        try (ResultadoM2m resultado = autenticador.verificar(sobre, registro)) {
            assertTrue("cuerpo exacto y transferencia unica", resultado.obtenerEstado() == Estado.ACEPTADO
                    && Arrays.equals(CUERPO, resultado.extraerCuerpo().obtenerValor())
                    && !resultado.extraerCuerpo().esAceptado());
        }
        assertTrue("replay secuencial", estado(sobre, registro) == Estado.NONCE_RECHAZADO);
        assertTrue("nuevo nonce", estado(autenticador.crearSobreAutenticado(CUERPO), registro) == Estado.ACEPTADO);
    }

    @Test
    public void verificar_manipulacion_rechaza() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        RegistroNoncesMemoria registro = registro();
        int[] posiciones = {sobre.length - 1, sobre.length - 33, 40};
        for (int posicion : posiciones) {
            byte[] alterado = sobre.clone();
            alterado[posicion] ^= 1;
            assertTrue("MAC cubre cuerpo y nonce", estado(alterado, registro) == Estado.MAC_INVALIDO);
        }
        assertTrue("MAC invalido no consume nonce", estado(sobre, registro) == Estado.ACEPTADO);
    }

    @Test
    public void verificar_formatosInvalidos_rechaza() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        assertTrue("sobre truncado",
                estado(Arrays.copyOf(sobre, sobre.length - 1), registro()) == Estado.FORMATO_INVALIDO);
        assertTrue("byte sobrante",
                estado(Arrays.copyOf(sobre, sobre.length + 1), registro()) == Estado.FORMATO_INVALIDO);
        byte[] alterado = sobre.clone();
        ByteBuffer.wrap(alterado).putInt(-1);
        assertTrue("longitud sin signo excesiva", estado(alterado, registro()) == Estado.FORMATO_INVALIDO);
        assertTrue("limite exterior",
                estado(new byte[LimitesProtocolo.MAX_BYTES_TRAMA_M2M + 1], registro()) == Estado.FORMATO_INVALIDO);
        byte[] maximo = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE];
        assertTrue("cuerpo maximo", estado(autenticador.crearSobreAutenticado(maximo), registro()) == Estado.ACEPTADO);
    }

    @Test
    public void verificar_identidadOClaveIncorrecta_rechaza() throws GeneralSecurityException {
        AutenticadorM2m otro = new AutenticadorM2m("otro", clave, reloj);
        AutenticadorM2m claveIncorrecta = new AutenticadorM2m("prueba", new byte[32], reloj);
        assertTrue("AKID desconocido",
                estado(otro.crearSobreAutenticado(CUERPO), registro()) == Estado.IDENTIDAD_INVALIDA);
        assertTrue("PSK incorrecta",
                estado(claveIncorrecta.crearSobreAutenticado(CUERPO), registro()) == Estado.MAC_INVALIDO);
    }

    @Test
    public void verificar_ventana_respetaFronteras() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        reloj.segundos.set(1060);
        assertTrue("pasado 60 segundos", estado(sobre, registro()) == Estado.ACEPTADO);
        reloj.segundos.set(1061);
        assertTrue("pasado 61 segundos", estado(sobre, registro()) == Estado.FUERA_DE_VENTANA);
        reloj.segundos.set(940);
        assertTrue("futuro 60 segundos", estado(sobre, registro()) == Estado.ACEPTADO);
        reloj.segundos.set(939);
        assertTrue("futuro 61 segundos", estado(sobre, registro()) == Estado.FUERA_DE_VENTANA);
        reloj.segundos.set(1000);
    }

    @Test
    public void verificar_replayConcurrente_aceptaUnaVez()
            throws GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        RegistroNoncesMemoria registro = registro();
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        CountDownLatch inicio = new CountDownLatch(1);
        try {
            Callable<Estado> tarea = new Callable<Estado>() {
                @Override
                public Estado call() throws InterruptedException, GeneralSecurityException {
                    inicio.await();
                    return estado(sobre, registro);
                }
            };
            Future<Estado> primero = ejecutor.submit(tarea);
            Future<Estado> segundo = ejecutor.submit(tarea);
            inicio.countDown();
            Estado primera = primero.get(5, TimeUnit.SECONDS);
            Estado segunda = segundo.get(5, TimeUnit.SECONDS);
            assertTrue("replay concurrente", (primera == Estado.ACEPTADO && segunda == Estado.NONCE_RECHAZADO)
                    || (segunda == Estado.ACEPTADO && primera == Estado.NONCE_RECHAZADO));
        } finally {
            ejecutor.shutdownNow();
        }
    }

    @Test
    public void registrar_capacidadYRetroceso_rechaza() {
        RegistroNoncesMemoria registro = new RegistroNoncesMemoria(reloj, 1);
        byte[] nonce = new byte[16];
        assertTrue("nonce futuro valido", registro.registrar("prueba", nonce, 1060));
        nonce[0] = 1;
        assertTrue("cuota sin eviccion activa", !registro.registrar("prueba", nonce, 1000));
        reloj.segundos.set(1120);
        assertTrue("retencion hasta ultimo instante valido", !registro.registrar("prueba", nonce, 1120));
        reloj.segundos.set(1126);
        assertTrue("limpieza despues del margen", registro.registrar("prueba", nonce, 1126));
        reloj.segundos.set(1125);
        assertTrue("retroceso del reloj", !registro.registrar("prueba", new byte[16], 1125));
        reloj.segundos.set(1000);
    }

    @Test
    public void interpretar_jsonValido_acepta() {
        assertTrue("metadatos de login", SolicitudTransporte.interpretar(CUERPO).esAceptado());
        assertTrue("sintaxis y pares Unicode validos",
                esJsonValido(RAIZ + "{\"a\":[true,false,-12.3e+2,{},[]],\"b\":\"\\uD83D\\uDD12\"}}"));
        String protegida = (RAIZ + "{}}").replace("\"LOGIN\"", "\"AUDIT\",\"token\":\"ficticio\"");
        assertTrue("token presente en accion protegida", esJsonValido(protegida));
        SolicitudTransporte solicitud = SolicitudTransporte.interpretar(CUERPO).obtenerValor();
        assertTrue("correlacion respuesta", solicitud.esRespuestaNoDisponible(solicitud.crearRespuestaNoDisponible()));
        assertTrue("respuesta incorrecta", !solicitud.esRespuestaNoDisponible("{}".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void interpretar_jsonInvalido_rechaza() {
        String[] invalidos = {RAIZ + "{\"a\":1,\"a\":2}}", RAIZ + "{\"a\":1,\"\\u0061\":2}}",
            RAIZ + "{\"a\":null}}", RAIZ + "{\"a\":01}}", RAIZ + "{\"a\":1.}}", RAIZ + "{\"a\":- 1}}",
            RAIZ + "{\"a\":\"\\uD800\"}}", RAIZ + "{\"a\":\"\\uDC00\"}}", RAIZ + "{\"a\":\"\\q\"}}",
            RAIZ + "{\"a\":true,}}", RAIZ + "{\"a\":[1,]}}", RAIZ + "{}}{}", RAIZ + "[]}",
            (RAIZ + "{}}").replace("\"LOGIN\"", "\"AUDIT\""),
            (RAIZ + "{}}").replace("\"LOGIN\"", "\"DESCONOCIDA\""),
            (RAIZ + "{}}").replace("\"version\":1", "\"version\":2"),
            (RAIZ + "{}}").replace("\"version\":1", "\"version\":1,\"version\":1"),
            (RAIZ + "{}}").replace("\"version\":1", "\"version\":1,\"rol\":\"admin\""),
            (RAIZ + "{}}").replace("\"LOGIN\"", "\"LOGIN\",\"token\":\"ficticio\"")};
        for (String invalido : invalidos) {
            assertTrue("JSON invalido: " + invalido, !esJsonValido(invalido));
        }
        assertTrue("UTF-8 invalido",
                !SolicitudTransporte.interpretar(new byte[]{(byte) 0xC0, (byte) 0xAF}).esAceptado());
    }

    @Test
    public void interpretar_limites_respetaFronteras() {
        StringBuilder json = new StringBuilder(RAIZ).append("{\"a\":");
        for (int indice = 0; indice < 10; indice++) {
            json.append('[');
        }
        json.append('0');
        for (int indice = 0; indice < 10; indice++) {
            json.append(']');
        }
        json.append("}}");
        assertTrue("profundidad 12", esJsonValido(json.toString()));
        assertTrue("profundidad 13", !esJsonValido(json.toString().replace("0]", "[0]]")));
        byte[] control = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL + 1];
        Arrays.fill(control, (byte) ' ');
        System.arraycopy(CUERPO, 0, control, 0, CUERPO.length);
        assertTrue("limite de control excedido", !SolicitudTransporte.interpretar(control).esAceptado());
        assertTrue("limite de control exacto",
                SolicitudTransporte.interpretar(Arrays.copyOf(control, control.length - 1)).esAceptado());
    }

    @Test
    public void admitir_rafagaYRecarga_limitaPorIp() throws UnknownHostException {
        AtomicLong nanos = new AtomicLong();
        LimitadorIp limitador = new LimitadorIp(new LongSupplier() {
            @Override
            public long getAsLong() {
                return nanos.get();
            }
        });
        InetAddress primera = InetAddress.getByName("127.0.0.1");
        InetAddress segunda = InetAddress.getByName("127.0.0.2");
        for (int indice = 0; indice < 15; indice++) {
            assertTrue("rafaga permitida", limitador.admitir(primera));
        }
        assertTrue("rafaga agotada", !limitador.admitir(primera));
        assertTrue("IP independiente", limitador.admitir(segunda));
        nanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(100));
        assertTrue("recarga de un token", limitador.admitir(primera) && !limitador.admitir(primera));
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(10));
        for (int indice = 0; indice < 15; indice++) {
            assertTrue("rafaga recargada", limitador.admitir(primera));
        }
        assertTrue("capacidad de rafaga acotada", !limitador.admitir(primera));
    }

    private RegistroNoncesMemoria registro() {
        return new RegistroNoncesMemoria(reloj, 32);
    }

    private Estado estado(byte[] sobre, RegistroNoncesMemoria registro) throws GeneralSecurityException {
        try (ResultadoM2m resultado = autenticador.verificar(sobre, registro)) {
            return resultado.obtenerEstado();
        }
    }

    private boolean esJsonValido(String json) {
        return SolicitudTransporte.interpretar(json.getBytes(StandardCharsets.UTF_8)).esAceptado();
    }

    private static final class RelojPrueba extends Clock {
        private final AtomicLong segundos = new AtomicLong(1000);

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zona) {
            return Clock.fixed(instant(), zona);
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochSecond(segundos.get());
        }
    }
}
