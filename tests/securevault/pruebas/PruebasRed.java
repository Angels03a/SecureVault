package securevault.pruebas;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import org.junit.Before;
import org.junit.After;
import org.junit.Rule;
import org.junit.rules.TestName;
import java.io.Console;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Iterator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import javax.net.ssl.SSLSocket;
import securevault.client.comunicacion.ConexionProxy;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transporte.IdentidadTls;
import securevault.common.transporte.TransporteTls;

/** Pruebas de los procesos reales con certificados y PSK efimeros. */
public final class PruebasRed {
    private static final Logger REGISTRO = Logger.getLogger(PruebasRed.class.getName());
    private static final String HOST = "127.0.0.1";
    private static final String IDENTIFICADOR_CLAVE_M2M = "pruebas-red";
    private static final byte[] CUERPO = ("{\"version\":1,\"requestId\":\"12345678-1234-1234-1234-123456789abc\","
            + "\"action\":\"LOGIN\",\"payload\":{\"usuario\":\"prueba\",\"contrasena\":\"ficticia\"}}")
            .getBytes(StandardCharsets.UTF_8);
    private Path directorio;
    private String claveTls;
    private int puertoCore;
    private int puertoProxy;
    private final byte[] psk = new byte[32];
    private final byte[] claveReposo = new byte[32];
    private final byte[] claveJwtPrueba = new byte[32];
    private boolean esPruebaAutenticacion;
    private Map<String, String> configuracionFinanzas;
    private final String identificadorClaveReposo = "aes-prueba-" + java.util.UUID.randomUUID().toString();
    private AutenticadorM2m autenticador;
    private final CodificadorTramas tramas = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private Process core;
    private Process proxy;

    @Rule
    public final TestName nombrePrueba = new TestName();

    @Before
    public void preparar() throws IOException, GeneralSecurityException, InterruptedException {
        String ruta = System.getProperty("sv.test.tls.dir");
        claveTls = System.getenv("SV_TLS_TEST_PASSWORD");
        assertTrue("Se requiere base de datos de pruebas aislada",
                "securevault_pruebas".equals(System.getenv("SV_DB_SCHEMA"))
                && "sv_core_prueba".equals(System.getenv("SV_DB_USER")));
        assertTrue("Material TLS de pruebas requerido", ruta != null && claveTls != null);
        directorio = Paths.get(ruta);
        puertoCore = reservarPuerto();
        int candidato = reservarPuerto();
        while (candidato == puertoCore) {
            candidato = reservarPuerto();
        }
        puertoProxy = candidato;
        SecureRandom aleatorio = new SecureRandom();
        aleatorio.nextBytes(psk);
        aleatorio.nextBytes(claveReposo);
        aleatorio.nextBytes(claveJwtPrueba);
        autenticador = new AutenticadorM2m(IDENTIFICADOR_CLAVE_M2M, psk, Clock.systemUTC());
        core = iniciarProceso(false);
        esperarEscucha(core, puertoCore);
        proxy = iniciarProceso(true);
        esperarEscucha(proxy, puertoProxy);
        if (!esPruebaAutenticacion) {
            assertTrue("Core disponible con identidad autorizada",
                    recibeRespuesta(transporteMutuo(), puertoCore, autenticador.crearSobreAutenticado(CUERPO)));
            assertTrue("Proxy y Core disponibles mediante TLS",
                    recibeRespuesta(TransporteTls.crearCliente(certificado("proxy-server")), puertoProxy, CUERPO));
        }
    }

    @After
    public void limpiar() throws InterruptedException {
        try {
            detener(proxy);
        } finally {
            try {
                detener(core);
            } finally {
                Arrays.fill(psk, (byte) 0);
                Arrays.fill(claveReposo, (byte) 0);
                Arrays.fill(claveJwtPrueba, (byte) 0);
            }
        }
    }

    @Test
    public void intercambiar_reinicioCore_rechazaReplay()
            throws IOException, GeneralSecurityException, InterruptedException {
        assertTrue("procesos siguen disponibles", core.isAlive() && proxy.isAlive());
        byte[] sobrePersistente = autenticador.crearSobreAutenticado(CUERPO);
        assertTrue("sobre previo al reinicio", recibeRespuesta(transporteMutuo(), puertoCore, sobrePersistente));
        detener(core);
        puertoCore = reservarPuerto();
        core = iniciarProceso(false);
        esperarEscucha(core, puertoCore);
        assertTrue("replay tras reinicio real", !recibeRespuesta(transporteMutuo(), puertoCore, sobrePersistente));
        assertTrue("Core reiniciado acepta un nonce nuevo",
                recibeRespuesta(transporteMutuo(), puertoCore, autenticador.crearSobreAutenticado(CUERPO)));
    }

    @Test
    public void intercambiar_porProxy_devuelveDenegacion()
            throws IOException, GeneralSecurityException {
        ConexionProxy cliente = new ConexionProxy(TransporteTls.crearCliente(certificado("proxy-server")),
                new InetSocketAddress(HOST, puertoProxy));
        assertTrue("Cliente Proxy Core devuelve UNAVAILABLE correlacionado",
                cliente.enviar(CUERPO).obtenerValor() == CodigoRespuesta.UNAVAILABLE);
        assertTrue("nuevo sobre para mismo requestId sin efecto de negocio",
                cliente.enviar(CUERPO).obtenerValor() == CodigoRespuesta.UNAVAILABLE);
    }

    @Test
    public void enviar_certificadoNoConfiable_informaFalloSeguridad() throws IOException, GeneralSecurityException {
        ConexionProxy cliente = new ConexionProxy(TransporteTls.crearCliente(certificado("core-server")),
                new InetSocketAddress(HOST, puertoProxy));

        ResultadoOperacion<CodigoRespuesta> respuesta = cliente.enviar(CUERPO);

        assertTrue("El cliente debe distinguir el fallo TLS",
                respuesta.obtenerEstado() == ResultadoOperacion.Estado.FALLO_SEGURIDAD && !respuesta.esAceptado());
    }

    @Test
    public void intercambiar_mtlsYMac_rechazaAtaques()
            throws IOException, GeneralSecurityException {
        TransporteTls sinIdentidad = TransporteTls.crearCliente(certificado("core-server"));
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        assertTrue("Core exige mTLS", !recibeRespuesta(sinIdentidad, puertoCore, sobre));
        TransporteTls identidadAjena = TransporteTls.crearClienteMutuo(certificado("core-server"),
                identidad("outsider"));
        assertTrue("certificado ajeno rechazado", !recibeRespuesta(identidadAjena, puertoCore, sobre));
        TransporteTls autorizado = transporteMutuo();
        assertTrue("mTLS sin sobre HMAC rechazado", !recibeRespuesta(autorizado, puertoCore, CUERPO));
        byte[] alterado = sobre.clone();
        alterado[alterado.length - 1] ^= 1;
        assertTrue("MAC alterado rechazado en red", !recibeRespuesta(autorizado, puertoCore, alterado));
        assertTrue("sobre valido con identidad correcta", recibeRespuesta(autorizado, puertoCore, sobre));
        assertTrue("replay exacto rechazado en red", !recibeRespuesta(autorizado, puertoCore, sobre));
    }

    @Test
    public void intercambiar_jsonInvalido_rechaza()
            throws IOException, GeneralSecurityException {
        byte[] invalido = "{\"version\":1,\"version\":1}".getBytes(StandardCharsets.UTF_8);
        TransporteTls cliente = TransporteTls.crearCliente(certificado("proxy-server"));
        assertTrue("Proxy rechaza JSON duplicado", !recibeRespuesta(cliente, puertoProxy, invalido));
        assertTrue("Core revalida JSON autenticado por HMAC",
                !recibeRespuesta(transporteMutuo(), puertoCore, autenticador.crearSobreAutenticado(invalido)));
    }

    @Test
    public void escuchar_colaSaturada_rechazaAntesDeHandshake() throws IOException, InterruptedException {
        Thread.sleep(250);
        List<Socket> conexiones = new ArrayList<>();
        try {
            for (int indice = 0; indice < 12; indice++) {
                conexiones.add(new Socket(HOST, puertoCore));
                Thread.sleep(20);
            }
            try (Socket exceso = new Socket(HOST, puertoCore)) {
                exceso.setSoTimeout(3000);
                boolean seCerro = false;
                try {
                    // JSSE puede emitir una alerta antes de cerrar un socket sin handshake.
                    int recibido = exceso.getInputStream().read();
                    int bytes = 0;
                    while (recibido != -1 && bytes < 64) {
                        bytes++;
                        recibido = exceso.getInputStream().read();
                    }
                    seCerro = recibido == -1;
                } catch (SocketTimeoutException excepcion) {
                    seCerro = false;
                } catch (IOException excepcion) {
                    seCerro = true;
                }
                assertTrue("conexion 13 rechazada antes de handshake", seCerro);
            }
        } finally {
            for (Socket conexion : conexiones) {
                conexion.close();
            }
        }
    }

    @Test
    public void leer_traficoLento_abortaPorDeadline()
            throws IOException, GeneralSecurityException {
        TransporteTls cliente = TransporteTls.crearCliente(certificado("proxy-server"));
        ScheduledThreadPoolExecutor escritor = new ScheduledThreadPoolExecutor(1);
        try (SSLSocket conexion = cliente.conectar(new InetSocketAddress(HOST, puertoProxy))) {
            conexion.setSoTimeout(26000);
            DataOutputStream salida = new DataOutputStream(conexion.getOutputStream());
            salida.writeInt(1000);
            salida.flush();
            long inicio = System.nanoTime();
            escritor.scheduleAtFixedRate(new Runnable() {
                @Override
                public void run() {
                    escribirByte(salida);
                }
            }, 0, 1, TimeUnit.SECONDS);
            boolean seCerro = false;
            try {
                seCerro = conexion.getInputStream().read() == -1;
            } catch (SocketTimeoutException excepcion) {
                seCerro = false;
            } catch (IOException excepcion) {
                seCerro = true;
            }
            long segundos = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - inicio);
            assertTrue("deadline total pese a bytes cada segundo", seCerro && segundos >= 17 && segundos <= 24);
        } finally {
            escritor.shutdownNow();
        }
    }

    private void escribirByte(DataOutputStream salida) {
        try {
            salida.writeByte(' ');
            salida.flush();
        } catch (IOException excepcion) {
            REGISTRO.fine("Flujo de prueba cerrado");
        }
    }

    private boolean recibeRespuesta(TransporteTls transporte, int puerto, byte[] cuerpo) {
        boolean esAceptada = false;
        try (SSLSocket conexion = transporte.conectar(new InetSocketAddress(HOST, puerto))) {
            tramas.escribirTrama(conexion.getOutputStream(), cuerpo);
            try (ResultadoLecturaTrama trama = tramas.leerTrama(conexion.getInputStream())) {
                SolicitudTransporte solicitud = SolicitudTransporte.interpretar(CUERPO).obtenerValor();
                ResultadoOperacion<byte[]> contenido = trama.extraerContenido();
                if (contenido.esAceptado()) {
                    byte[] respuesta = contenido.obtenerValor();
                    try {
                        esAceptada = solicitud.esRespuestaNoDisponible(respuesta);
                    } finally {
                        Arrays.fill(respuesta, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException excepcion) {
            REGISTRO.fine("Conexion de prueba rechazada");
        }
        return esAceptada;
    }

    private TransporteTls transporteMutuo() throws IOException, GeneralSecurityException {
        return TransporteTls.crearClienteMutuo(certificado("core-server"), identidad("proxy-client"));
    }

    private IdentidadTls identidad(String nombre) throws IOException, GeneralSecurityException {
        return IdentidadTls.cargar(almacen(nombre), claveTls.toCharArray());
    }

    private Path certificado(String nombre) {
        return directorio.resolve(nombre).resolve(nombre + ".cer");
    }

    private Path almacen(String nombre) {
        return directorio.resolve(nombre).resolve(nombre + ".p12");
    }

    private Process iniciarProceso(boolean esProxy) throws IOException {
        String clase = "securevault.core.ServidorCentral";
        String etiqueta = nombrePrueba.getMethodName();
        if (etiqueta == null) {
            etiqueta = identificadorClaveReposo;
        }
        String log = "core-" + etiqueta + ".log";
        if (esProxy) {
            clase = "securevault.proxy.ProxyPerimetral";
            log = "proxy-" + etiqueta + ".log";
        }
        Path ejecutableJava = Paths.get(System.getProperty("java.home"), "bin", "java");
        ProcessBuilder constructor = new ProcessBuilder(ejecutableJava.toString(), "-cp",
                System.getProperty("java.class.path"), clase);
        Map<String, String> entorno = constructor.environment();
        Iterator<String> nombres = entorno.keySet().iterator();
        while (nombres.hasNext()) {
            if (nombres.next().toUpperCase(java.util.Locale.ROOT).startsWith("SV_")) {
                nombres.remove();
            }
        }
        entorno.put("SV_M2M_AKID", IDENTIFICADOR_CLAVE_M2M);
        entorno.put("SV_M2M_PSK_BASE64", Base64.getEncoder().encodeToString(psk));
        entorno.put("SV_CORE_PORT", Integer.toString(puertoCore));
        if (esProxy) {
            configurarProxy(entorno);
        } else {
            configurarCore(entorno);
        }
        constructor.redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(directorio.resolve(log).toFile()));
        return constructor.start();
    }

    private void configurarProxy(Map<String, String> entorno) {
        entorno.put("SV_PROXY_PORT", Integer.toString(puertoProxy));
        entorno.put("SV_PROXY_BIND", HOST);
        entorno.put("SV_PROXY_TLS_KEYSTORE", almacen("proxy-server").toString());
        entorno.put("SV_PROXY_TLS_PASSWORD", claveTls);
        entorno.put("SV_PROXY_MTLS_KEYSTORE", almacen("proxy-client").toString());
        entorno.put("SV_PROXY_MTLS_PASSWORD", claveTls);
        entorno.put("SV_CORE_TLS_CERT", certificado("core-server").toString());
    }

    private void configurarCore(Map<String, String> entorno) {
        entorno.put("SV_CORE_TLS_KEYSTORE", almacen("core-server").toString());
        entorno.put("SV_CORE_TLS_PASSWORD", claveTls);
        entorno.put("SV_PROXY_MTLS_CERT", certificado("proxy-client").toString());
        for (String nombre : new String[]{"SV_DB_SCHEMA", "SV_DB_USER", "SV_DB_PORT", "SV_DB_PASSWORD",
            "SV_DB_TRUSTSTORE", "SV_DB_TRUSTSTORE_PASSWORD"}) {
            String valor = System.getenv(nombre);
            if (valor == null) {
                throw new IllegalStateException("Falta configuracion JDBC de pruebas: " + nombre);
            }
            entorno.put(nombre, valor);
        }
        if (esPruebaAutenticacion) {
            configurarAutenticacionHumana(entorno);
        } else {
            entorno.put("SV_AES_KID", identificadorClaveReposo);
            entorno.put("SV_AES_KEY_BASE64", Base64.getEncoder().encodeToString(claveReposo));
        }
    }

    private void configurarAutenticacionHumana(Map<String, String> entorno) {
        String identificadorAes = System.getenv("SV_AES_KID");
        String claveAes = System.getenv("SV_AES_KEY_BASE64");
        if (identificadorAes == null || !identificadorAes.startsWith("sv-aes-pruebas-") || claveAes == null) {
            throw new IllegalStateException("Se requiere la clave AES existente de pruebas, no la de produccion");
        }
        entorno.put("SV_AES_KID", identificadorAes);
        entorno.put("SV_AES_KEY_BASE64", claveAes);
        entorno.put("SV_AUTH_ENABLED", "true");
        entorno.put("SV_INSTALLATION_ID", "00000000-0000-4000-8000-000000000001");
        entorno.put("SV_JWT_KEY_BASE64", Base64.getEncoder().encodeToString(claveJwtPrueba));
        if (configuracionFinanzas != null) {
            entorno.putAll(configuracionFinanzas);
        }
    }

    /** Arranque de laboratorio con registro financiero y clave de sesion sinteticos, exclusivos del Core. */
    public ConexionProxy iniciarFinanzas(Map<String, String> configuracion)
            throws IOException, GeneralSecurityException, InterruptedException {
        esPruebaAutenticacion = true;
        configuracionFinanzas = new HashMap<>(configuracion);
        ConexionProxy cliente;
        try {
            preparar();
            cliente = new ConexionProxy(TransporteTls.crearCliente(certificado("proxy-server")),
                    new InetSocketAddress(HOST, puertoProxy));
        } finally {
            configuracionFinanzas.clear();
        }
        return cliente;
    }

    /** Prueba interactiva exclusiva del laboratorio; no se ejecuta en JUnit ni se guardan credenciales. */
    public static void main(String[] argumentos) throws IOException, GeneralSecurityException, InterruptedException,
            ExecutionException, TimeoutException, SQLException {
        Console consola = System.console();
        if (consola == null) {
            throw new IllegalStateException("Ejecute desde PowerShell con consola interactiva");
        }
        PruebasRed pruebas = new PruebasRed();
        pruebas.esPruebaAutenticacion = true;
        try {
            pruebas.preparar();
            ConexionProxy cliente = new ConexionProxy(TransporteTls.crearCliente(pruebas.certificado("proxy-server")),
                    new InetSocketAddress(HOST, pruebas.puertoProxy));
            new PruebaAccesoHumano(cliente, pruebas.claveJwtPrueba).comprobar(consola);
        } finally {
            pruebas.limpiar();
        }
    }

    private void esperarEscucha(Process proceso, int puerto) throws InterruptedException {
        long inicio = System.nanoTime();
        boolean escucha = false;
        while (!escucha && proceso.isAlive() && System.nanoTime() - inicio < TimeUnit.SECONDS.toNanos(15)) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(HOST, puerto), 200);
                escucha = true;
            } catch (IOException excepcion) {
                Thread.sleep(100);
            }
        }
        if (!escucha) {
            throw new AssertionError("Proceso no inicio; consultar diagnosticos temporales");
        }
    }

    private int reservarPuerto() throws IOException {
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress(HOST, 0));
            return socket.getLocalPort();
        }
    }

    private void detener(Process proceso) throws InterruptedException {
        if (proceso != null) {
            proceso.destroy();
            try {
                if (!proceso.waitFor(3, TimeUnit.SECONDS)) {
                    proceso.destroyForcibly();
                    assertTrue("El proceso de prueba debe terminar", proceso.waitFor(3, TimeUnit.SECONDS));
                }
            } finally {
                if (proceso.isAlive()) {
                    proceso.destroyForcibly();
                }
            }
        }
    }

}
