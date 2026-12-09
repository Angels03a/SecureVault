package securevault.pruebas;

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
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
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
import securevault.common.transport.TlsIdentity;
import securevault.common.transport.TlsTransport;

/** Pruebas de los procesos reales con certificados y PSK efimeros. */
public final class PruebasRed {
    private static final Logger REGISTRO = Logger.getLogger(PruebasRed.class.getName());
    private static final String HOST = "127.0.0.1";
    private static final String AKID = "pruebas-red";
    private static final byte[] CUERPO = ("{\"version\":1,\"requestId\":\"12345678-1234-1234-1234-123456789abc\","
            + "\"action\":\"LOGIN\",\"payload\":{\"usuario\":\"prueba\",\"contrasena\":\"ficticia\"}}")
            .getBytes(StandardCharsets.UTF_8);
    private final Path directorio;
    private final String claveTls;
    private int puertoCore;
    private final int puertoProxy;
    private final byte[] psk = new byte[32];
    private final byte[] claveReposo = new byte[32];
    private final String kidReposo = "aes-prueba-" + java.util.UUID.randomUUID().toString();
    private final AutenticadorM2m autenticador;
    private final CodificadorTramas tramas = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_M2M);
    private int aprobadas;

    private PruebasRed(Path directorio, String claveTls) throws IOException {
        this.directorio = directorio;
        this.claveTls = claveTls;
        puertoCore = reservarPuerto();
        int candidato = reservarPuerto();
        while (candidato == puertoCore) {
            candidato = reservarPuerto();
        }
        puertoProxy = candidato;
        SecureRandom aleatorio = new SecureRandom();
        aleatorio.nextBytes(psk);
        aleatorio.nextBytes(claveReposo);
        autenticador = new AutenticadorM2m(AKID, psk, Clock.systemUTC());
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException, InterruptedException {
        String claveTls = System.getenv("SV_TLS_TEST_PASSWORD");
        if (!"securevault_pruebas".equals(System.getenv("SV_DB_SCHEMA"))) {
            throw new IllegalStateException("Se requiere base de datos de pruebas aislada");
        }
        if (args.length != 1 || claveTls == null) {
            throw new IllegalArgumentException("Material de prueba TLS requerido");
        }
        new PruebasRed(Paths.get(args[0]), claveTls).ejecutar();
    }

    private void ejecutar() throws IOException, GeneralSecurityException, InterruptedException {
        Process core = iniciarProceso(false);
        Process proxy = null;
        try {
            esperarEscucha(core, puertoCore);
            proxy = iniciarProceso(true);
            esperarEscucha(proxy, puertoProxy);
            intercambiar_porProxy_devuelveDenegacion();
            intercambiar_mtlsYMac_rechazaAtaques();
            intercambiar_jsonInvalido_rechaza();
            escuchar_colaSaturada_rechazaAntesDeHandshake();
            leer_traficoLento_abortaPorDeadline();
            comprobar(core.isAlive() && proxy.isAlive(), "procesos siguen disponibles");
            byte[] sobrePersistente = autenticador.crearSobreAutenticado(CUERPO);
            comprobar(recibeRespuesta(transporteMutuo(), puertoCore, sobrePersistente), "sobre previo al reinicio");
            detener(core);
            puertoCore = reservarPuerto();
            core = iniciarProceso(false);
            esperarEscucha(core, puertoCore);
            comprobar(!recibeRespuesta(transporteMutuo(), puertoCore, sobrePersistente), "replay tras reinicio real");
            comprobar(recibeRespuesta(transporteMutuo(), puertoCore, autenticador.crearSobreAutenticado(CUERPO)),
                    "Core reiniciado acepta un nonce nuevo");
            REGISTRO.info("Pruebas de red aprobadas: " + aprobadas);
        } finally {
            detener(proxy);
            detener(core);
            Arrays.fill(psk, (byte) 0);
            Arrays.fill(claveReposo, (byte) 0);
        }
    }

    private void intercambiar_porProxy_devuelveDenegacion()
            throws IOException, GeneralSecurityException {
        ConexionProxy cliente = new ConexionProxy(TlsTransport.client(certificado("proxy-server")),
                new InetSocketAddress(HOST, puertoProxy));
        comprobar(cliente.enviar(CUERPO).obtenerValor() == CodigoRespuesta.UNAVAILABLE,
                "Cliente Proxy Core devuelve UNAVAILABLE correlacionado");
        comprobar(cliente.enviar(CUERPO).obtenerValor() == CodigoRespuesta.UNAVAILABLE,
                "nuevo sobre para mismo requestId sin efecto de negocio");
    }

    private void intercambiar_mtlsYMac_rechazaAtaques()
            throws IOException, GeneralSecurityException {
        TlsTransport sinIdentidad = TlsTransport.client(certificado("core-server"));
        byte[] sobre = autenticador.crearSobreAutenticado(CUERPO);
        comprobar(!recibeRespuesta(sinIdentidad, puertoCore, sobre), "Core exige mTLS");
        TlsTransport identidadAjena = TlsTransport.mutualClient(certificado("core-server"), identidad("outsider"));
        comprobar(!recibeRespuesta(identidadAjena, puertoCore, sobre), "certificado ajeno rechazado");
        TlsTransport autorizado = transporteMutuo();
        comprobar(!recibeRespuesta(autorizado, puertoCore, CUERPO), "mTLS sin sobre HMAC rechazado");
        byte[] alterado = sobre.clone();
        alterado[alterado.length - 1] ^= 1;
        comprobar(!recibeRespuesta(autorizado, puertoCore, alterado), "MAC alterado rechazado en red");
        comprobar(recibeRespuesta(autorizado, puertoCore, sobre), "sobre valido con identidad correcta");
        comprobar(!recibeRespuesta(autorizado, puertoCore, sobre), "replay exacto rechazado en red");
    }

    private void intercambiar_jsonInvalido_rechaza()
            throws IOException, GeneralSecurityException {
        byte[] invalido = "{\"version\":1,\"version\":1}".getBytes(StandardCharsets.UTF_8);
        TlsTransport cliente = TlsTransport.client(certificado("proxy-server"));
        comprobar(!recibeRespuesta(cliente, puertoProxy, invalido), "Proxy rechaza JSON duplicado");
        comprobar(!recibeRespuesta(transporteMutuo(), puertoCore, autenticador.crearSobreAutenticado(invalido)),
                "Core revalida JSON autenticado por HMAC");
    }

    private void escuchar_colaSaturada_rechazaAntesDeHandshake() throws IOException, InterruptedException {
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
                comprobar(seCerro, "conexion 13 rechazada antes de handshake");
            }
        } finally {
            for (Socket conexion : conexiones) {
                conexion.close();
            }
        }
    }

    private void leer_traficoLento_abortaPorDeadline()
            throws IOException, GeneralSecurityException {
        TlsTransport cliente = TlsTransport.client(certificado("proxy-server"));
        ScheduledThreadPoolExecutor escritor = new ScheduledThreadPoolExecutor(1);
        try (SSLSocket conexion = cliente.connect(new InetSocketAddress(HOST, puertoProxy))) {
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
            comprobar(seCerro && segundos >= 17 && segundos <= 24, "deadline total pese a bytes cada segundo");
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

    private boolean recibeRespuesta(TlsTransport transporte, int puerto, byte[] cuerpo) {
        boolean esAceptada = false;
        try (SSLSocket conexion = transporte.connect(new InetSocketAddress(HOST, puerto))) {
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

    private TlsTransport transporteMutuo() throws IOException, GeneralSecurityException {
        return TlsTransport.mutualClient(certificado("core-server"), identidad("proxy-client"));
    }

    private TlsIdentity identidad(String nombre) throws IOException, GeneralSecurityException {
        return TlsIdentity.load(almacen(nombre), claveTls.toCharArray());
    }

    private Path certificado(String nombre) {
        return directorio.resolve(nombre).resolve(nombre + ".cer");
    }

    private Path almacen(String nombre) {
        return directorio.resolve(nombre).resolve(nombre + ".p12");
    }

    private Process iniciarProceso(boolean esProxy) throws IOException {
        String clase = "securevault.core.CoreMain";
        String log = "core.log";
        if (esProxy) {
            clase = "securevault.proxy.ProxyMain";
            log = "proxy.log";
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
        entorno.put("SV_M2M_AKID", AKID);
        entorno.put("SV_M2M_PSK_BASE64", Base64.getEncoder().encodeToString(psk));
        entorno.put("SV_CORE_PORT", Integer.toString(puertoCore));
        if (esProxy) {
            configurarProxy(entorno);
        } else {
            configurarCore(entorno);
        }
        constructor.redirectErrorStream(true).redirectOutput(directorio.resolve(log).toFile());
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
        entorno.put("SV_AES_KID", kidReposo);
        entorno.put("SV_AES_KEY_BASE64", Base64.getEncoder().encodeToString(claveReposo));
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
            if (!proceso.waitFor(3, TimeUnit.SECONDS)) {
                proceso.destroyForcibly();
                proceso.waitFor(3, TimeUnit.SECONDS);
            }
        }
    }

    private void comprobar(boolean condicion, String nombre) {
        if (!condicion) {
            throw new AssertionError(nombre);
        }
        aprobadas++;
    }
}
