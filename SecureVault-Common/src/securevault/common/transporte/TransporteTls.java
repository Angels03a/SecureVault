package securevault.common.transporte;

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

public final class TransporteTls {

    private static final String VERSION_TLS = "TLSv1.2";
    private static final String[] SUITES_PERMITIDAS = {
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    };
    private static final String AUTENTICACION_SERVIDOR = "1.3.6.1.5.5.7.3.1";
    private static final String AUTENTICACION_CLIENTE = "1.3.6.1.5.5.7.3.2";
    private static final int TIEMPO_CONEXION_MS = 3000;
    private static final int TIEMPO_LECTURA_MS = 5000;
    private static final int TIEMPO_HANDSHAKE_MS = 5000;
    private static final int ESPERA_CORE_MS = 12000;
    private static final int ESPERA_CLIENTE_MS = 16000;
    private static final int MAX_CONEXIONES_PENDIENTES = 16;

    private final SSLContext contextoTls;
    private final X509Certificate certificadoEsperado;
    private final boolean esServidor;

    private TransporteTls(SSLContext contextoTls, X509Certificate certificadoEsperado, boolean esServidor) {
        this.contextoTls = contextoTls;
        this.certificadoEsperado = certificadoEsperado;
        this.esServidor = esServidor;
    }

    public static TransporteTls crearCliente(Path certificadoServidor) throws IOException, GeneralSecurityException {
        return crear(null, leerCertificado(certificadoServidor, AUTENTICACION_SERVIDOR), false);
    }

    public static TransporteTls crearClienteMutuo(Path certificadoServidor, IdentidadTls identidad)
            throws IOException, GeneralSecurityException {
        return crear(Objects.requireNonNull(identidad),
                leerCertificado(certificadoServidor, AUTENTICACION_SERVIDOR), false);
    }

    public static TransporteTls crearServidor(IdentidadTls identidad) throws IOException, GeneralSecurityException {
        return crear(Objects.requireNonNull(identidad), null, true);
    }

    public static TransporteTls crearServidorMutuo(IdentidadTls identidad, Path certificadoCliente)
            throws IOException, GeneralSecurityException {
        return crear(Objects.requireNonNull(identidad),
                leerCertificado(certificadoCliente, AUTENTICACION_CLIENTE), true);
    }

    private static TransporteTls crear(IdentidadTls identidad, X509Certificate certificadoPar, boolean esServidor)
            throws IOException, GeneralSecurityException {
        KeyManager[] gestoresClaves = null;
        TrustManager[] gestoresConfianza = null;
        if (identidad != null) {
            gestoresClaves = identidad.obtenerGestoresClaves();
        }
        if (certificadoPar != null) {
            gestoresConfianza = crearGestoresConfianza(certificadoPar);
        }
        SSLContext contextoTls = SSLContext.getInstance(VERSION_TLS);
        contextoTls.init(gestoresClaves, gestoresConfianza, null);
        return new TransporteTls(contextoTls, certificadoPar, esServidor);
    }

    private static X509Certificate leerCertificado(Path rutaCertificado, String proposito)
            throws IOException, GeneralSecurityException {
        X509Certificate certificado;
        try (InputStream entrada = Files.newInputStream(rutaCertificado)) {
            CertificateFactory fabrica = CertificateFactory.getInstance("X.509");
            certificado = (X509Certificate) fabrica.generateCertificate(entrada);
            IdentidadTls.validarCertificado(certificado);
            List<String> propositos = certificado.getExtendedKeyUsage();
            if (propositos == null || !propositos.contains(proposito)) {
                throw new CertificateException("Propósito de certificado TLS inválido");
            }
            if (entrada.read() != -1) {
                throw new CertificateException("Se requiere un certificado final exclusivo");
            }
        }
        return certificado;
    }

    private static TrustManager[] crearGestoresConfianza(X509Certificate certificadoPar)
            throws IOException, GeneralSecurityException {
        KeyStore almacenConfianza = KeyStore.getInstance("PKCS12");
        almacenConfianza.load(null, null);
        almacenConfianza.setCertificateEntry("expected-peer", certificadoPar);
        TrustManagerFactory fabrica = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        fabrica.init(almacenConfianza);
        return fabrica.getTrustManagers();
    }

    public SSLSocket conectar(InetSocketAddress direccion) throws IOException, GeneralSecurityException {
        return conectar(direccion, new Socket(), null);
    }

    /** Permite al consumidor cerrar el TCP saliente si vence su plazo total. */
    public SSLSocket conectar(InetSocketAddress direccion, Socket conexionTcp,
            ScheduledExecutorService temporizador)
            throws IOException, GeneralSecurityException {
        SSLSocket socketTls = null;
        try {
            if (esServidor) {
                throw new IllegalStateException("Transporte configurado como servidor");
            }
            validarSanServidor(direccion.getHostString());
            conexionTcp.connect(direccion, TIEMPO_CONEXION_MS);
            socketTls = (SSLSocket) contextoTls.getSocketFactory().createSocket(
                    conexionTcp, direccion.getHostString(), direccion.getPort(), true);
            configurarSocket(socketTls, true);
            autenticarConPlazo(socketTls, conexionTcp, temporizador);
        } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
            if (socketTls != null) {
                cerrarTrasFallo(socketTls, excepcion);
            } else {
                cerrarTrasFallo(conexionTcp, excepcion);
            }
            throw excepcion;
        }
        return socketTls;
    }

    private void validarSanServidor(String hostDestino) throws GeneralSecurityException {
        int tipoEsperado = 2;
        if (hostDestino.matches("[0-9.]+") || hostDestino.contains(":")) {
            tipoEsperado = 7;
        }
        Collection<List<?>> nombresAlternativos = certificadoEsperado.getSubjectAlternativeNames();
        boolean tieneTipoEsperado = false;
        if (nombresAlternativos != null) {
            for (List<?> nombreAlternativo : nombresAlternativos) {
                if (Integer.valueOf(tipoEsperado).equals(nombreAlternativo.get(0))) {
                    tieneTipoEsperado = true;
                }
            }
        }
        if (!tieneTipoEsperado) {
            throw new CertificateException("Certificado sin SAN adecuado al destino");
        }
    }

    public SSLServerSocket escuchar(InetSocketAddress direccion) throws IOException {
        if (!esServidor) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        SSLServerSocket socketServidor = (SSLServerSocket) contextoTls.getServerSocketFactory().createServerSocket();
        try {
            socketServidor.setEnabledProtocols(new String[]{VERSION_TLS});
            socketServidor.setEnabledCipherSuites(
                    seleccionarSuites(socketServidor.getSupportedCipherSuites()));
            socketServidor.setNeedClientAuth(certificadoEsperado != null);
            socketServidor.bind(direccion, MAX_CONEXIONES_PENDIENTES);
        } catch (IOException | RuntimeException excepcion) {
            cerrarTrasFallo(socketServidor, excepcion);
            throw excepcion;
        }
        return socketServidor;
    }

    /**
     * Acepta una conexion TCP; el consumidor debe limitar negociaciones concurrentes y cerrar las rechazadas.
     */
    public SSLSocket aceptar(SSLServerSocket socketServidor) throws IOException, GeneralSecurityException {
        if (!esServidor) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        SSLSocket socketTls = (SSLSocket) socketServidor.accept();
        try {
            autenticarAceptado(socketTls, null);
        } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
            cerrarTrasFallo(socketTls, excepcion);
            throw excepcion;
        }
        return socketTls;
    }

    /** Autentica un socket TCP ya admitido por el limite de concurrencia. */
    public void autenticarAceptado(SSLSocket socket, ScheduledExecutorService temporizador)
            throws IOException, GeneralSecurityException {
        if (!esServidor) {
            throw new IllegalStateException("Transporte configurado como cliente");
        }
        configurarSocket(socket, false);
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
                    TIEMPO_HANDSHAKE_MS, TimeUnit.MILLISECONDS);
        }
        try {
            autenticar(socket);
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

    private void configurarSocket(SSLSocket socket, boolean esCliente) throws IOException {
        socket.setUseClientMode(esCliente);
        socket.setEnabledProtocols(new String[]{VERSION_TLS});
        socket.setEnabledCipherSuites(seleccionarSuites(socket.getSupportedCipherSuites()));
        SSLParameters parametrosTls = socket.getSSLParameters();
        if (esCliente) {
            parametrosTls.setEndpointIdentificationAlgorithm("HTTPS");
        } else {
            parametrosTls.setNeedClientAuth(certificadoEsperado != null);
        }
        socket.setSSLParameters(parametrosTls);
        socket.setSoTimeout(TIEMPO_LECTURA_MS);
    }

    /** Solo para esperar una respuesta de auditoria; no cambia handshake, entrada ni plazo absoluto. */
    public static void ampliarEsperaAuditoria(SSLSocket socket, boolean esClienteVisual) throws IOException {
        int espera = ESPERA_CORE_MS;
        if (esClienteVisual) {
            espera = ESPERA_CLIENTE_MS;
        }
        socket.setSoTimeout(espera);
    }

    private static String[] seleccionarSuites(String[] suitesSoportadas) throws SSLException {
        List<String> soportadas = Arrays.asList(suitesSoportadas);
        List<String> seleccionadas = new ArrayList<String>();
        for (String suitePermitida : SUITES_PERMITIDAS) {
            if (soportadas.contains(suitePermitida)) {
                seleccionadas.add(suitePermitida);
            }
        }
        if (seleccionadas.isEmpty()) {
            throw new SSLException("No hay suites TLS permitidas disponibles");
        }
        return seleccionadas.toArray(new String[seleccionadas.size()]);
    }

    private void autenticar(SSLSocket socket) throws IOException, GeneralSecurityException {
        socket.startHandshake();
        SSLSession sesionTls = socket.getSession();
        if (certificadoEsperado != null) {
            Certificate[] cadenaCertificados = sesionTls.getPeerCertificates();
            if (cadenaCertificados.length == 0 || !certificadoEsperado.equals(cadenaCertificados[0])) {
                throw new SSLException("Identidad TLS no autorizada");
            }
            certificadoEsperado.checkValidity();
        }
    }
}
