package securevault.common.transport;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

public final class TlsTransport {

    private static final String TLS_VERSION = "TLSv1.2";
    private static final String[] ALLOWED_SUITES = {
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    };
    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
    private static final int CONNECT_TIMEOUT_MS = 3000;
    private static final int READ_TIMEOUT_MS = 5000;
    private static final int HANDSHAKE_TIMEOUT_MS = 5000;
    private static final int LISTEN_BACKLOG = 16;

    private final SSLContext context;
    private final X509Certificate expectedPeer;
    private final boolean isServer;

    private TlsTransport(SSLContext context, X509Certificate expectedPeer, boolean isServer) {
        this.context = context;
        this.expectedPeer = expectedPeer;
        this.isServer = isServer;
    }

    public static TlsTransport client(Path serverCertificate) throws IOException, GeneralSecurityException {
        return create(null, readCertificate(serverCertificate, SERVER_AUTH), false);
    }

    public static TlsTransport mutualClient(Path serverCertificate, TlsIdentity identity)
            throws IOException, GeneralSecurityException {
        return create(Objects.requireNonNull(identity), readCertificate(serverCertificate, SERVER_AUTH), false);
    }

    public static TlsTransport server(TlsIdentity identity) throws IOException, GeneralSecurityException {
        return create(Objects.requireNonNull(identity), null, true);
    }

    public static TlsTransport mutualServer(TlsIdentity identity, Path clientCertificate)
            throws IOException, GeneralSecurityException {
        return create(Objects.requireNonNull(identity), readCertificate(clientCertificate, CLIENT_AUTH), true);
    }

    private static TlsTransport create(TlsIdentity identity, X509Certificate peer, boolean isServer)
            throws IOException, GeneralSecurityException {
        KeyManager[] keyManagers = null;
        TrustManager[] trustManagers = null;
        if (identity != null) {
            keyManagers = identity.getKeyManagers();
        }
        if (peer != null) {
            trustManagers = createTrustManagers(peer);
        }
        SSLContext context = SSLContext.getInstance(TLS_VERSION);
        context.init(keyManagers, trustManagers, null);
        return new TlsTransport(context, peer, isServer);
    }

    private static X509Certificate readCertificate(Path path, String purpose)
            throws IOException, GeneralSecurityException {
        X509Certificate certificate;
        try (InputStream input = Files.newInputStream(path)) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            certificate = (X509Certificate) factory.generateCertificate(input);
            TlsIdentity.validateCertificate(certificate);
            List<String> purposes = certificate.getExtendedKeyUsage();
            if (purposes == null || !purposes.contains(purpose)) {
                throw new CertificateException("Propósito de certificado TLS inválido");
            }
            if (input.read() != -1) {
                throw new CertificateException("Se requiere un certificado final exclusivo");
            }
        }
        return certificate;
    }

    private static TrustManager[] createTrustManagers(X509Certificate peer)
            throws IOException, GeneralSecurityException {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);
        trustStore.setCertificateEntry("expected-peer", peer);
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(trustStore);
        return factory.getTrustManagers();
    }

    public SSLSocket connect(InetSocketAddress address) throws IOException, GeneralSecurityException {
        return connect(address, new Socket(), null);
    }

    /** Permite al consumidor cerrar el TCP saliente si vence su plazo total. */
    public SSLSocket connect(InetSocketAddress address, Socket connection, ScheduledExecutorService temporizador)
            throws IOException, GeneralSecurityException {
        SSLSocket securedSocket = null;
        try {
            if (isServer) {
                throw new IllegalStateException("Transporte configurado como servidor");
            }
            validateServerSan(address.getHostString());
            connection.connect(address, CONNECT_TIMEOUT_MS);
            securedSocket = (SSLSocket) context.getSocketFactory().createSocket(
                    connection, address.getHostString(), address.getPort(), true);
            configureSocket(securedSocket, true);
            autenticarConPlazo(securedSocket, connection, temporizador);
        } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
            if (securedSocket != null) {
                cerrarTrasFallo(securedSocket, excepcion);
            } else {
                cerrarTrasFallo(connection, excepcion);
            }
            throw excepcion;
        }
        return securedSocket;
    }

    private void validateServerSan(String host) throws GeneralSecurityException {
        int expectedType = 2;
        if (host.matches("[0-9.]+") || host.contains(":")) {
            expectedType = 7;
        }
        Collection<List<?>> alternativeNames = expectedPeer.getSubjectAlternativeNames();
        boolean hasExpectedType = false;
        if (alternativeNames != null) {
            for (List<?> alternativeName : alternativeNames) {
                if (Integer.valueOf(expectedType).equals(alternativeName.get(0))) {
                    hasExpectedType = true;
                }
            }
        }
        if (!hasExpectedType) {
            throw new CertificateException("Certificado sin SAN adecuado al destino");
        }
    }

    public SSLServerSocket listen(InetSocketAddress address) throws IOException {
        if (!isServer) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory().createServerSocket();
        try {
            listener.setEnabledProtocols(new String[]{TLS_VERSION});
            listener.setEnabledCipherSuites(selectSuites(listener.getSupportedCipherSuites()));
            listener.setNeedClientAuth(expectedPeer != null);
            listener.bind(address, LISTEN_BACKLOG);
        } catch (IOException | RuntimeException excepcion) {
            cerrarTrasFallo(listener, excepcion);
            throw excepcion;
        }
        return listener;
    }

    /**
     * Accepts a TCP connection; the caller must limit concurrent handshakes and close rejected connections.
     */
    public SSLSocket accept(SSLServerSocket listener) throws IOException, GeneralSecurityException {
        if (!isServer) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        SSLSocket securedSocket = (SSLSocket) listener.accept();
        try {
            autenticarAceptado(securedSocket, null);
        } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
            cerrarTrasFallo(securedSocket, excepcion);
            throw excepcion;
        }
        return securedSocket;
    }

    /** Autentica un socket TCP ya admitido por el limite de concurrencia. */
    public void autenticarAceptado(SSLSocket socket, ScheduledExecutorService temporizador)
            throws IOException, GeneralSecurityException {
        if (!isServer) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        configureSocket(socket, false);
        autenticarConPlazo(socket, socket, temporizador);
    }

    private void autenticarConPlazo(SSLSocket socket, Socket conexion, ScheduledExecutorService temporizador)
            throws IOException, GeneralSecurityException {
        ScheduledFuture<?> vencimiento = null;
        if (temporizador != null) {
            vencimiento = temporizador.schedule(new Runnable() {
                @Override
                public void run() {
                    PlazoConexion.cerrarSocket(conexion);
                }
            },
                    HANDSHAKE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        }
        try {
            authenticate(socket);
        } finally {
            if (vencimiento != null) {
                vencimiento.cancel(false);
            }
        }
    }

    /** El cierre de un recurso no debe sustituir la excepcion que causo el fallo. */
    private static void cerrarTrasFallo(Closeable recurso, Exception causa) {
        try {
            recurso.close();
        } catch (IOException | RuntimeException falloCierre) {
            if (causa != falloCierre) {
                causa.addSuppressed(falloCierre);
            }
        }
    }

    private void configureSocket(SSLSocket socket, boolean isClient) throws IOException {
        socket.setUseClientMode(isClient);
        socket.setEnabledProtocols(new String[]{TLS_VERSION});
        socket.setEnabledCipherSuites(selectSuites(socket.getSupportedCipherSuites()));
        SSLParameters parameters = socket.getSSLParameters();
        if (isClient) {
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
        } else {
            parameters.setNeedClientAuth(expectedPeer != null);
        }
        socket.setSSLParameters(parameters);
        socket.setSoTimeout(READ_TIMEOUT_MS);
    }

    private static String[] selectSuites(String[] supportedSuites) throws SSLException {
        List<String> supported = Arrays.asList(supportedSuites);
        List<String> selected = new ArrayList<>();
        for (String allowedSuite : ALLOWED_SUITES) {
            if (supported.contains(allowedSuite)) {
                selected.add(allowedSuite);
            }
        }
        if (selected.isEmpty()) {
            throw new SSLException("No hay suites TLS permitidas disponibles");
        }
        return selected.toArray(new String[selected.size()]);
    }

    private void authenticate(SSLSocket socket) throws IOException, GeneralSecurityException {
        socket.startHandshake();
        SSLSession session = socket.getSession();
        if (expectedPeer != null) {
            Certificate[] chain = session.getPeerCertificates();
            if (chain.length == 0 || !expectedPeer.equals(chain[0])) {
                throw new SSLException("Identidad TLS no autorizada");
            }
            expectedPeer.checkValidity();
        }
    }
}
