package securevault.common.transport;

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
import java.util.logging.Logger;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import securevault.common.protocolo.CodificadorTramas;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoLecturaTrama;

public final class TlsTests {

    private static final Logger LOGGER = Logger.getLogger(TlsTests.class.getName());
    private static final byte[] MESSAGE = "securevault-test".getBytes(StandardCharsets.UTF_8);
    private static final CodificadorTramas CODEC = new CodificadorTramas(LimitesProtocolo.MAX_BYTES_TRAMA_CONTROL);
    private final Path directory;
    private final String password;
    private final TlsTransport server;
    private final TlsTransport mutualServer;
    private int passed;

    private TlsTests(Path directory, String password) throws IOException, GeneralSecurityException {
        this.directory = directory;
        this.password = password;
        server = TlsTransport.server(load("proxy-server"));
        mutualServer = TlsTransport.mutualServer(load("core-server"), certificate("proxy-client"));
    }

    public static void main(String[] args)
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        String password = System.getenv("SV_TLS_TEST_PASSWORD");
        if (args.length != 1 || password == null) {
            throw new IllegalArgumentException("Material de pruebas TLS requerido");
        }
        new TlsTests(Paths.get(args[0]), password).run();
    }

    private void run()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        exchange(server, TlsTransport.client(certificate("proxy-server")), true);
        exchange(mutualServer, TlsTransport.mutualClient(certificate("core-server"), load("proxy-client")), true);
        exchange(server, TlsTransport.client(certificate("core-server")), false);
        exchange(mutualServer, TlsTransport.client(certificate("core-server")), false);
        exchange(mutualServer, TlsTransport.mutualClient(certificate("core-server"), load("outsider")), false);
        exchange(server, TlsTransport.client(certificate("wrong-san")), false);
        serverCertificate_wrongSan_rejects();
        clientCertificate_wrongPurpose_rejects();
        identity_wrongPassword_clearsPassword();
        connection_plaintext_rejects();
        connection_idleHandshake_timesOut();
        LOGGER.info("Pruebas TLS aprobadas: " + passed);
    }

    private TlsIdentity load(String name) throws IOException, GeneralSecurityException {
        return TlsIdentity.load(directory.resolve(name).resolve(name + ".p12"), password.toCharArray());
    }

    private Path certificate(String name) {
        return directory.resolve(name).resolve(name + ".cer");
    }

    private void serverCertificate_wrongSan_rejects()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        TlsTransport wrongServer = TlsTransport.server(load("wrong-san"));
        exchange(wrongServer, TlsTransport.client(certificate("wrong-san")), false);
    }

    private void clientCertificate_wrongPurpose_rejects() throws IOException {
        boolean isRejected = false;
        try {
            TlsTransport.client(certificate("proxy-client"));
        } catch (GeneralSecurityException exception) {
            isRejected = true;
        }
        require(isRejected, "Certificado de cliente aceptado como servidor");
        passed++;
    }

    private void identity_wrongPassword_clearsPassword() {
        char[] wrongPassword = "invalid-test-password".toCharArray();
        boolean isRejected = false;
        try {
            TlsIdentity.load(directory.resolve("core-server").resolve("core-server.p12"), wrongPassword);
        } catch (IOException | GeneralSecurityException exception) {
            isRejected = true;
        }
        require(isRejected, "Contraseña incorrecta aceptada");
        require(Arrays.equals(wrongPassword, new char[wrongPassword.length]), "Contraseña no limpiada");
        passed++;
    }

    private void connection_plaintext_rejects()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket listener = server.listen(new InetSocketAddress("127.0.0.1", 0))) {
            listener.setSoTimeout(5000);
            Future<Boolean> serverOutcome = executor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return echo(server, listener);
                }
            });
            try (Socket socket = new Socket("127.0.0.1", listener.getLocalPort())) {
                socket.getOutputStream().write(MESSAGE);
                socket.getOutputStream().flush();
                socket.shutdownOutput();
            }
            require(!serverOutcome.get(12, TimeUnit.SECONDS), "Tráfico plano aceptado");
            passed++;
        } finally {
            executor.shutdownNow();
        }
    }

    private void connection_idleHandshake_timesOut()
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (SSLServerSocket listener = server.listen(new InetSocketAddress("127.0.0.1", 0))) {
            listener.setSoTimeout(5000);
            Future<Boolean> serverOutcome = executor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() throws IOException, GeneralSecurityException {
                    return hasHandshakeTimedOut(listener);
                }
            });
            try (Socket socket = new Socket("127.0.0.1", listener.getLocalPort())) {
                require(serverOutcome.get(12, TimeUnit.SECONDS), "Handshake inactivo sin timeout");
            }
            passed++;
        } finally {
            executor.shutdownNow();
        }
    }

    private boolean hasHandshakeTimedOut(SSLServerSocket listener) throws IOException, GeneralSecurityException {
        boolean hasTimedOut = false;
        try (SSLSocket socket = server.accept(listener)) {
            requireSuite(socket);
        } catch (SocketTimeoutException exception) {
            hasTimedOut = true;
        }
        return hasTimedOut;
    }

    private void exchange(TlsTransport endpoint, TlsTransport client, boolean expectSuccess)
            throws IOException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService executor = Executors.newSingleThreadExecutor();
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        try (SSLServerSocket listener = endpoint.listen(new InetSocketAddress(loopback, 0))) {
            listener.setSoTimeout(5000);
            Future<Boolean> serverOutcome = executor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return echo(endpoint, listener);
                }
            });
            boolean isClientAccepted = send(client, new InetSocketAddress(loopback, listener.getLocalPort()));
            boolean isServerAccepted = serverOutcome.get(12, TimeUnit.SECONDS);
            require(isClientAccepted == expectSuccess && isServerAccepted == expectSuccess,
                    "Resultado inesperado de conexión TLS");
            passed++;
        } finally {
            executor.shutdownNow();
        }
    }

    private boolean echo(TlsTransport endpoint, SSLServerSocket listener) {
        boolean isAccepted = false;
        try (SSLSocket socket = endpoint.accept(listener)) {
            requireSuite(socket);
            try (ResultadoLecturaTrama frame = CODEC.leerTrama(socket.getInputStream())) {
                if (frame.obtenerEstado() == ResultadoLecturaTrama.Estado.ACEPTADA) {
                    byte[] body = frame.extraerContenido().obtenerValor();
                    try {
                        isAccepted = Arrays.equals(MESSAGE, body) && CODEC.escribirTrama(socket.getOutputStream(), body);
                    } finally {
                        Arrays.fill(body, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException exception) {
            isAccepted = false;
        }
        return isAccepted;
    }

    private boolean send(TlsTransport client, InetSocketAddress address) {
        boolean isAccepted = false;
        try (SSLSocket socket = client.connect(address)) {
            requireSuite(socket);
            require(CODEC.escribirTrama(socket.getOutputStream(), MESSAGE), "No se escribió trama");
            try (ResultadoLecturaTrama frame = CODEC.leerTrama(socket.getInputStream())) {
                if (frame.obtenerEstado() == ResultadoLecturaTrama.Estado.ACEPTADA) {
                    byte[] body = frame.extraerContenido().obtenerValor();
                    try {
                        isAccepted = Arrays.equals(MESSAGE, body);
                    } finally {
                        Arrays.fill(body, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException exception) {
            isAccepted = false;
        }
        return isAccepted;
    }

    private static void requireSuite(SSLSocket socket) {
        require(Arrays.equals(new String[]{"TLSv1.2"}, socket.getEnabledProtocols()), "Protocolos débiles activos");
        require("TLSv1.2".equals(socket.getSession().getProtocol()), "Protocolo no permitido");
        String suite = socket.getSession().getCipherSuite();
        require("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".equals(suite)
                || "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".equals(suite), "Suite no permitida");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
