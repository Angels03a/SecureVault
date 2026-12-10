package securevault.common.transporte;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import org.junit.Before;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;

public final class PruebasTls {

    private static final byte[] MENSAJE = "securevault-test".getBytes(StandardCharsets.UTF_8);
    private static final CodificadorTramas CODIFICADOR =
            new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);
    private Path directorio;
    private String contrasena;
    private TransporteTls servidor;
    private TransporteTls servidorMutuo;

    @Before
    public void preparar() throws IOException, GeneralSecurityException {
        String ruta = System.getProperty("sv.test.tls.dir");
        contrasena = System.getenv("SV_TLS_TEST_PASSWORD");
        assertTrue("Material TLS de pruebas requerido", ruta != null && contrasena != null);
        directorio = Paths.get(ruta);
        servidor = TransporteTls.crearServidor(cargarIdentidad("proxy-server"));
        servidorMutuo = TransporteTls.crearServidorMutuo(cargarIdentidad("core-server"),
                rutaCertificado("proxy-client"));
    }

    @Test
    public void intercambiar_servidorConfiable_acepta()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidor, TransporteTls.crearCliente(rutaCertificado("proxy-server")), true);
    }

    @Test
    public void intercambiar_identidadMutua_acepta()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidorMutuo, TransporteTls.crearClienteMutuo(rutaCertificado("core-server"),
                cargarIdentidad("proxy-client")), true);
    }

    @Test
    public void intercambiar_servidorNoConfiable_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidor, TransporteTls.crearCliente(rutaCertificado("core-server")), false);
    }

    @Test
    public void intercambiar_sinCertificadoCliente_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidorMutuo, TransporteTls.crearCliente(rutaCertificado("core-server")), false);
    }

    @Test
    public void intercambiar_certificadoAjeno_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidorMutuo, TransporteTls.crearClienteMutuo(rutaCertificado("core-server"),
                cargarIdentidad("outsider")), false);
    }

    @Test
    public void intercambiar_confianzaEquivocada_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        intercambiar(servidor, TransporteTls.crearCliente(rutaCertificado("wrong-san")), false);
    }

    private IdentidadTls cargarIdentidad(String nombre) throws IOException, GeneralSecurityException {
        return IdentidadTls.cargar(directorio.resolve(nombre).resolve(nombre + ".p12"), contrasena.toCharArray());
    }

    private Path rutaCertificado(String nombre) {
        return directorio.resolve(nombre).resolve(nombre + ".cer");
    }

    @Test
    public void conectar_servidorSanIncorrecto_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        TransporteTls servidorIncorrecto = TransporteTls.crearServidor(cargarIdentidad("wrong-san"));
        intercambiar(servidorIncorrecto, TransporteTls.crearCliente(rutaCertificado("wrong-san")), false);
    }

    @Test
    public void cargar_certificadoClienteComoServidor_rechaza() throws IOException {
        boolean esRechazado = false;
        try {
            TransporteTls.crearCliente(rutaCertificado("proxy-client"));
        } catch (GeneralSecurityException excepcion) {
            esRechazado = true;
        }
        assertTrue("Certificado de cliente aceptado como servidor", esRechazado);

    }

    @Test
    public void cargar_contrasenaIncorrecta_limpiaContrasena() {
        char[] contrasenaIncorrecta = "invalid-test-password".toCharArray();
        boolean esRechazado = false;
        try {
            IdentidadTls.cargar(directorio.resolve("core-server").resolve("core-server.p12"), contrasenaIncorrecta);
        } catch (IOException | GeneralSecurityException excepcion) {
            esRechazado = true;
        }
        assertTrue("Contraseña incorrecta aceptada", esRechazado);
        assertTrue("Contraseña no limpiada",
                Arrays.equals(contrasenaIncorrecta, new char[contrasenaIncorrecta.length]));

    }

    @Test
    public void conectar_traficoPlano_rechaza()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService ejecutor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket escucha = servidor.escuchar(new InetSocketAddress("127.0.0.1", 0))) {
            escucha.setSoTimeout(5000);
            Future<Boolean> resultadoServidor = ejecutor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return responderEco(servidor, escucha);
                }
            });
            try (Socket socket = new Socket("127.0.0.1", escucha.getLocalPort())) {
                socket.getOutputStream().write(MENSAJE);
                socket.getOutputStream().flush();
                socket.shutdownOutput();
            }
            assertTrue("Tráfico plano aceptado", !resultadoServidor.get(12, TimeUnit.SECONDS));

        } finally {
            ejecutor.shutdownNow();
        }
    }

    @Test
    public void conectar_handshakeInactivo_agotaTiempo()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService ejecutor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket escucha = servidor.escuchar(new InetSocketAddress("127.0.0.1", 0))) {
            escucha.setSoTimeout(5000);
            Future<Boolean> resultadoServidor = ejecutor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() throws IOException, GeneralSecurityException {
                    return seAgotoTiempoHandshake(escucha);
                }
            });
            try (Socket socket = new Socket("127.0.0.1", escucha.getLocalPort())) {
                assertTrue("Handshake inactivo sin timeout", resultadoServidor.get(12, TimeUnit.SECONDS));
            }

        } finally {
            ejecutor.shutdownNow();
        }
    }

    private boolean seAgotoTiempoHandshake(SSLServerSocket escucha) throws IOException, GeneralSecurityException {
        boolean seAgoto = false;
        try (SSLSocket socket = servidor.aceptar(escucha)) {
            comprobarSuite(socket);
        } catch (SocketTimeoutException excepcion) {
            seAgoto = true;
        }
        return seAgoto;
    }

    private void intercambiar(TransporteTls servidor, TransporteTls cliente, boolean esperaExito)
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService ejecutor = Executors.newSingleThreadExecutor();
        InetAddress direccionLocal = InetAddress.getByName("127.0.0.1");
        try (SSLServerSocket escucha = servidor.escuchar(new InetSocketAddress(direccionLocal, 0))) {
            escucha.setSoTimeout(5000);
            Future<Boolean> resultadoServidor = ejecutor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return responderEco(servidor, escucha);
                }
            });
            boolean clienteAceptado = enviar(cliente, new InetSocketAddress(direccionLocal, escucha.getLocalPort()));
            boolean servidorAceptado = resultadoServidor.get(12, TimeUnit.SECONDS);
            assertTrue("Resultado inesperado de conexión TLS",
                    clienteAceptado == esperaExito && servidorAceptado == esperaExito);

        } finally {
            ejecutor.shutdownNow();
        }
    }

    private boolean responderEco(TransporteTls servidor, SSLServerSocket escucha) {
        boolean esAceptado = false;
        try (SSLSocket socket = servidor.aceptar(escucha)) {
            comprobarSuite(socket);
            try (ResultadoLecturaTrama trama = CODIFICADOR.leerTrama(socket.getInputStream())) {
                if (trama.obtenerEstado() == ResultadoLecturaTrama.Estado.ACEPTADA) {
                    byte[] contenido = trama.extraerContenido().obtenerValor();
                    try {
                        esAceptado = Arrays.equals(MENSAJE, contenido)
                                && CODIFICADOR.escribirTrama(socket.getOutputStream(), contenido);
                    } finally {
                        Arrays.fill(contenido, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException excepcion) {
            esAceptado = false;
        }
        return esAceptado;
    }

    private boolean enviar(TransporteTls cliente, InetSocketAddress direccion) {
        boolean esAceptado = false;
        try (SSLSocket socket = cliente.conectar(direccion)) {
            comprobarSuite(socket);
            assertTrue("No se escribió trama", CODIFICADOR.escribirTrama(socket.getOutputStream(), MENSAJE));
            try (ResultadoLecturaTrama trama = CODIFICADOR.leerTrama(socket.getInputStream())) {
                if (trama.obtenerEstado() == ResultadoLecturaTrama.Estado.ACEPTADA) {
                    byte[] contenido = trama.extraerContenido().obtenerValor();
                    try {
                        esAceptado = Arrays.equals(MENSAJE, contenido);
                    } finally {
                        Arrays.fill(contenido, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException excepcion) {
            esAceptado = false;
        }
        return esAceptado;
    }

    private static void comprobarSuite(SSLSocket socket) {
        assertTrue("Protocolos débiles activos", Arrays.equals(new String[]{"TLSv1.2"}, socket.getEnabledProtocols()));
        assertTrue("Protocolo no permitido", "TLSv1.2".equals(socket.getSession().getProtocol()));
        String suite = socket.getSession().getCipherSuite();
        assertTrue("Suite no permitida", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".equals(suite)
                || "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".equals(suite));
    }

}
