package securevault.pruebas;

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
import java.util.logging.Logger;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.ResultadoM2m.Estado;
import securevault.common.seguridad.ResultadoM2m;
import securevault.core.seguridad.RegistroNoncesMemoria;
import securevault.proxy.seguridad.LimitadorIp;

public final class PruebasM2m {
    private static final Logger REGISTRO = Logger.getLogger(PruebasM2m.class.getName());
    private static final String RAIZ = "{\"version\":1,\"requestId\":\"12345678-1234-1234-1234-123456789abc\","
            + "\"action\":\"LOGIN\",\"payload\":";
    private static final byte[] CUERPO = (RAIZ + "{}}").getBytes(StandardCharsets.UTF_8);
    private final RelojPrueba reloj = new RelojPrueba();
    private final byte[] clave = new byte[32];
    private final AutenticadorM2m autenticador;
    private int aprobadas;

    private PruebasM2m() {
        for (int indice = 0; indice < clave.length; indice++) {
            clave[indice] = (byte) indice;
        }
        autenticador = new AutenticadorM2m("prueba", clave, reloj);
    }

    public static void main(String[] args)
            throws GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException,
            UnknownHostException {
        new PruebasM2m().ejecutar();
    }

    private void ejecutar()
            throws GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException,
            UnknownHostException {
        verificar_vectorExterno_acepta();
        verificar_sobreValido_transfiereUnaVez();
        verificar_manipulacion_rechaza();
        verificar_formatosInvalidos_rechaza();
        verificar_identidadOClaveIncorrecta_rechaza();
        verificar_ventana_respetaFronteras();
        verificar_replayConcurrente_aceptaUnaVez();
        registrar_capacidadYRetroceso_rechaza();
        interpretar_jsonValido_acepta();
        interpretar_jsonInvalido_rechaza();
        interpretar_limites_respetaFronteras();
        admitir_rafagaYRecarga_limitaPorIp();
        REGISTRO.info("Pruebas M2M y perimetro aprobadas: " + aprobadas);
    }

    private void verificar_vectorExterno_acepta() throws GeneralSecurityException {
        String vector = "0000000d53562d4d324d2d5245512d76310000000670727565626100000000000003e80001020304"
                + "05060708090a0b0c0d0e0f000000027b7df27bfcbc9b2f27cdcc0aaa400126857a8b9b0d261a08b60aa974778d107b4c73";
        byte[] sobre = new byte[vector.length() / 2];
        for (int indice = 0; indice < sobre.length; indice++) {
            sobre[indice] = (byte) Integer.parseInt(vector.substring(indice * 2, indice * 2 + 2), 16);
        }
        try (ResultadoM2m resultado = autenticador.verificar(sobre, registro())) {
            comprobar(resultado.obtenerEstado() == Estado.ACEPTADO
                    && Arrays.equals(resultado.extraerCuerpo().obtenerValor(), new byte[]{'{', '}'}), "vector externo");
        }
    }

    private void verificar_sobreValido_transfiereUnaVez() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        RegistroNoncesMemoria registro = registro();
        try (ResultadoM2m resultado = autenticador.verificar(sobre, registro)) {
            comprobar(resultado.obtenerEstado() == Estado.ACEPTADO
                    && Arrays.equals(CUERPO, resultado.extraerCuerpo().obtenerValor())
                    && !resultado.extraerCuerpo().esAceptado(), "cuerpo exacto y transferencia unica");
        }
        comprobar(estado(sobre, registro) == Estado.NONCE_RECHAZADO, "replay secuencial");
        comprobar(estado(autenticador.crearSobreAutenticado(CUERPO), registro) == Estado.ACEPTADO, "nuevo nonce");
    }

    private void verificar_manipulacion_rechaza() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        RegistroNoncesMemoria registro = registro();
        int[] posiciones = {sobre.length - 1, sobre.length - 33, 40};
        for (int posicion : posiciones) {
            byte[] alterado = sobre.clone();
            alterado[posicion] ^= 1;
            comprobar(estado(alterado, registro) == Estado.MAC_INVALIDO, "MAC cubre cuerpo y nonce");
        }
        comprobar(estado(sobre, registro) == Estado.ACEPTADO, "MAC invalido no consume nonce");
    }

    private void verificar_formatosInvalidos_rechaza() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        comprobar(estado(Arrays.copyOf(sobre, sobre.length - 1), registro()) == Estado.FORMATO_INVALIDO,
                "sobre truncado");
        comprobar(estado(Arrays.copyOf(sobre, sobre.length + 1), registro()) == Estado.FORMATO_INVALIDO,
                "byte sobrante");
        byte[] alterado = sobre.clone();
        ByteBuffer.wrap(alterado).putInt(-1);
        comprobar(estado(alterado, registro()) == Estado.FORMATO_INVALIDO, "longitud sin signo excesiva");
        comprobar(estado(new byte[LimitesProtocolo.MAX_BYTES_TRAMA_M2M + 1], registro()) == Estado.FORMATO_INVALIDO,
                "limite exterior");
        byte[] maximo = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE];
        comprobar(estado(autenticador.crearSobreAutenticado(maximo), registro()) == Estado.ACEPTADO, "cuerpo maximo");
    }

    private void verificar_identidadOClaveIncorrecta_rechaza() throws GeneralSecurityException {
        AutenticadorM2m otro = new AutenticadorM2m("otro", clave, reloj);
        AutenticadorM2m claveIncorrecta = new AutenticadorM2m("prueba", new byte[32], reloj);
        comprobar(estado(otro.crearSobreAutenticado(CUERPO), registro()) == Estado.IDENTIDAD_INVALIDA,
                "AKID desconocido");
        comprobar(estado(claveIncorrecta.crearSobreAutenticado(CUERPO), registro()) == Estado.MAC_INVALIDO,
                "PSK incorrecta");
    }

    private void verificar_ventana_respetaFronteras() throws GeneralSecurityException {
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        reloj.segundos.set(1060);
        comprobar(estado(sobre, registro()) == Estado.ACEPTADO, "pasado 60 segundos");
        reloj.segundos.set(1061);
        comprobar(estado(sobre, registro()) == Estado.FUERA_DE_VENTANA, "pasado 61 segundos");
        reloj.segundos.set(940);
        comprobar(estado(sobre, registro()) == Estado.ACEPTADO, "futuro 60 segundos");
        reloj.segundos.set(939);
        comprobar(estado(sobre, registro()) == Estado.FUERA_DE_VENTANA, "futuro 61 segundos");
        reloj.segundos.set(1000);
    }

    private void verificar_replayConcurrente_aceptaUnaVez()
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
            comprobar((primera == Estado.ACEPTADO && segunda == Estado.NONCE_RECHAZADO)
                    || (segunda == Estado.ACEPTADO && primera == Estado.NONCE_RECHAZADO), "replay concurrente");
        } finally {
            ejecutor.shutdownNow();
        }
    }

    private void registrar_capacidadYRetroceso_rechaza() {
        RegistroNoncesMemoria registro = new RegistroNoncesMemoria(reloj, 1);
        byte[] nonce = new byte[16];
        comprobar(registro.registrar("prueba", nonce, 1060), "nonce futuro valido");
        nonce[0] = 1;
        comprobar(!registro.registrar("prueba", nonce, 1000), "cuota sin eviccion activa");
        reloj.segundos.set(1120);
        comprobar(!registro.registrar("prueba", nonce, 1120), "retencion hasta ultimo instante valido");
        reloj.segundos.set(1126);
        comprobar(registro.registrar("prueba", nonce, 1126), "limpieza despues del margen");
        reloj.segundos.set(1125);
        comprobar(!registro.registrar("prueba", new byte[16], 1125), "retroceso del reloj");
        reloj.segundos.set(1000);
    }

    private void interpretar_jsonValido_acepta() {
        comprobar(SolicitudTransporte.interpretar(CUERPO).esAceptado(), "metadatos de login");
        comprobar(esJsonValido(RAIZ + "{\"a\":[true,false,-12.3e+2,{},[]],\"b\":\"\\uD83D\\uDD12\"}}"),
                "sintaxis y pares Unicode validos");
        String protegida = (RAIZ + "{}}").replace("\"LOGIN\"", "\"AUDIT\",\"token\":\"ficticio\"");
        comprobar(esJsonValido(protegida), "token presente en accion protegida");
        SolicitudTransporte solicitud = SolicitudTransporte.interpretar(CUERPO).obtenerValor();
        comprobar(solicitud.esRespuestaNoDisponible(solicitud.crearRespuestaNoDisponible()), "correlacion respuesta");
        comprobar(!solicitud.esRespuestaNoDisponible("{}".getBytes(StandardCharsets.UTF_8)), "respuesta incorrecta");
    }

    private void interpretar_jsonInvalido_rechaza() {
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
            comprobar(!esJsonValido(invalido), "JSON invalido numero " + aprobadas);
        }
        comprobar(!SolicitudTransporte.interpretar(new byte[]{(byte) 0xC0, (byte) 0xAF}).esAceptado(),
                "UTF-8 invalido");
    }

    private void interpretar_limites_respetaFronteras() {
        StringBuilder json = new StringBuilder(RAIZ).append("{\"a\":");
        for (int indice = 0; indice < 10; indice++) {
            json.append('[');
        }
        json.append('0');
        for (int indice = 0; indice < 10; indice++) {
            json.append(']');
        }
        json.append("}}");
        comprobar(esJsonValido(json.toString()), "profundidad 12");
        comprobar(!esJsonValido(json.toString().replace("0]", "[0]]")), "profundidad 13");
        byte[] control = new byte[LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL + 1];
        Arrays.fill(control, (byte) ' ');
        System.arraycopy(CUERPO, 0, control, 0, CUERPO.length);
        comprobar(!SolicitudTransporte.interpretar(control).esAceptado(), "limite de control excedido");
        comprobar(SolicitudTransporte.interpretar(Arrays.copyOf(control, control.length - 1)).esAceptado(),
                "limite de control exacto");
    }

    private void admitir_rafagaYRecarga_limitaPorIp() throws UnknownHostException {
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
            comprobar(limitador.admitir(primera), "rafaga permitida");
        }
        comprobar(!limitador.admitir(primera), "rafaga agotada");
        comprobar(limitador.admitir(segunda), "IP independiente");
        nanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(100));
        comprobar(limitador.admitir(primera) && !limitador.admitir(primera), "recarga de un token");
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(10));
        for (int indice = 0; indice < 15; indice++) {
            comprobar(limitador.admitir(primera), "rafaga recargada");
        }
        comprobar(!limitador.admitir(primera), "capacidad de rafaga acotada");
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

    private void comprobar(boolean condicion, String nombre) {
        if (!condicion) {
            throw new AssertionError(nombre);
        }
        aprobadas++;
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
