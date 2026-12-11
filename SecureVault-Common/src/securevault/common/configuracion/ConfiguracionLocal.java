package securevault.common.configuracion;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.File;
import java.util.logging.Logger;
import java.util.logging.Level;
import securevault.common.transporte.DiagnosticoFallo;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.Properties;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.JOptionPane;
import javax.swing.JPasswordField;

/** Configuracion por proceso, fuera de Git; los secretos de servidor se abren con una clave de custodia. */
public final class ConfiguracionLocal {
    private static final Logger REGISTRO = Logger.getLogger(ConfiguracionLocal.class.getName());
    private static final int VERSION = 1;
    private static final int BYTES_SAL = 16;
    private static final int BYTES_IV = 12;
    private static final int ITERACIONES = 600000;
    private static final int MAX_BYTES = 65536;
    private static final int CABECERA = Integer.BYTES + BYTES_SAL + BYTES_IV;
    private static final int BYTES_TAG = 16;
    private static final String[] VARIABLES_CHECKPOINT = {"SV_CHECKPOINT_DIR", "SV_CHECKPOINT_KEY_FILE",
        "SV_CHECKPOINT_KID"};

    private ConfiguracionLocal() {
    }

    public enum Componente {
        CORE("core", "SV_CORE_TLS_KEYSTORE", new String[]{"SV_CORE_PORT", "SV_CORE_TLS_KEYSTORE",
            "SV_CORE_TLS_PASSWORD", "SV_PROXY_MTLS_CERT", "SV_M2M_AKID", "SV_M2M_PSK_BASE64",
            "SV_DB_SCHEMA", "SV_DB_USER", "SV_DB_PORT", "SV_DB_PASSWORD", "SV_DB_TRUSTSTORE",
            "SV_DB_TRUSTSTORE_PASSWORD", "SV_AES_KID", "SV_AES_KEY_BASE64", "SV_INSTALLATION_ID",
            "SV_JWT_KEY_BASE64", "SV_AUTH_ENABLED", "SV_FINANCE_ENABLED", "SV_AUDIT_ENABLED",
            "SV_CHECKPOINT_ENABLED", "SV_FIRMA_RAIZ_SPKI", "SV_FIRMA_ANCLA", "SV_FIRMA_MANIFIESTO"}),
        PROXY("proxy", "SV_PROXY_TLS_KEYSTORE", new String[]{"SV_CORE_PORT", "SV_PROXY_PORT", "SV_PROXY_BIND",
            "SV_PROXY_TLS_KEYSTORE", "SV_PROXY_TLS_PASSWORD", "SV_PROXY_MTLS_KEYSTORE", "SV_PROXY_MTLS_PASSWORD",
            "SV_CORE_TLS_CERT", "SV_M2M_AKID", "SV_M2M_PSK_BASE64"}),
        CLIENTE("cliente", "SV_PROXY_HOST", new String[]{"SV_PROXY_HOST", "SV_PROXY_PORT", "SV_PROXY_TLS_CERT"});

        private final String nombre;
        private final String variablePrincipal;
        private final String[] variables;

        Componente(String nombre, String variablePrincipal, String[] variables) {
            this.nombre = nombre;
            this.variablePrincipal = variablePrincipal;
            this.variables = variables;
        }
    }

    public static Path directorio() {
        String local = System.getenv("LOCALAPPDATA");
        if (local == null || local.trim().isEmpty()) {
            throw new ExcepcionConfiguracionInvalida("LOCALAPPDATA no disponible para la configuracion local");
        }
        return Paths.get(local, "SecureVault", "Configuracion").toAbsolutePath().normalize();
    }

    /** El cliente solo recibe datos publicos. Las pruebas conservan su entorno explicito. */
    public static void cargarCliente() throws IOException {
        if (System.getenv(Componente.CLIENTE.variablePrincipal) == null) {
            ConfiguracionEntorno.instalar(leerCliente());
        }
    }

    /** NetBeans inicia un lanzador; el proceso servidor recibe solamente su propio entorno. */
    public static boolean ejecutarServidor(Componente componente, Class<?> clase)
            throws IOException, GeneralSecurityException {
        if (componente == Componente.CLIENTE) {
            throw new IllegalArgumentException("Se requiere un componente servidor");
        }
        boolean esLanzador = System.getenv(componente.variablePrincipal) == null;
        if (esLanzador) {
            Properties propiedades = abrirCustodia(componente);
            try {
                validar(propiedades, componente);
                ejecutarProceso(propiedades, clase);
            } finally {
                propiedades.clear();
            }
        }
        return esLanzador;
    }

    private static void ejecutarProceso(Properties propiedades, Class<?> clase) throws IOException {
        String ejecutable = "java";
        if (File.separatorChar == '\\') {
            ejecutable = "java.exe";
        }
        ProcessBuilder lanzador = new ProcessBuilder(Paths.get(System.getProperty("java.home"), "bin", ejecutable)
                .toString(), "-cp", System.getProperty("java.class.path"), clase.getName());
        Map<String, String> entorno = lanzador.environment();
        List<String> nombres = new ArrayList<String>(entorno.keySet());
        for (String nombre : nombres) {
            if (nombre.startsWith("SV_")) {
                entorno.remove(nombre);
            }
        }
        for (String nombre : propiedades.stringPropertyNames()) {
            entorno.put(nombre, propiedades.getProperty(nombre));
        }
        entorno.put("SV_LANZADO_LOCAL", "true");
        Process proceso;
        try {
            proceso = lanzador.redirectOutput(ProcessBuilder.Redirect.INHERIT)
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        } finally {
            entorno.clear();
            propiedades.clear();
        }
        esperarServidor(proceso);
    }

    private static void esperarServidor(final Process proceso) throws IOException {
        Thread cierre = new Thread(new Runnable() {
            @Override
            public void run() {
                detenerServidor(proceso);
            }
        }, "securevault-cierre-servidor");
        Runtime.getRuntime().addShutdownHook(cierre);
        try {
            if (proceso.waitFor() != 0) {
                throw new IOException("El proceso servidor finalizo sin confirmacion");
            }
        } catch (InterruptedException excepcion) {
            Thread.currentThread().interrupt();
            throw new IOException("Espera del servidor interrumpida", excepcion);
        } finally {
            detenerServidor(proceso);

        }
    }

    /** Si el IDE termina el lanzador, la tuberia se cierra y el servidor hijo tambien termina. */
    public static void vigilarLanzador() {
        if ("true".equals(System.getenv("SV_LANZADO_LOCAL"))) {
            Thread vigilancia = new Thread(new Runnable() {
                @Override
                public void run() {
                    vigilarEntrada();
                }
            }, "securevault-vigilancia-lanzador");
            vigilancia.setDaemon(true);
            vigilancia.start();
        }
    }

    private static void vigilarEntrada() {
        try {
            while (System.in.read() != -1) {
                // La tuberia privada solo indica la vida del lanzador.
            }
        } catch (IOException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Conexion con lanzador cerrada", excepcion);
        }
        REGISTRO.info("Lanzador local finalizado; se detiene el servidor");
        System.exit(0);
    }

    private static void detenerServidor(Process proceso) {
        proceso.destroy();
        try {
            if (!proceso.waitFor(2, TimeUnit.SECONDS)) {
                proceso.destroyForcibly();
            }
        } catch (InterruptedException excepcion) {
            proceso.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }

    private static Properties leerCliente() throws IOException {
        Properties propiedades = interpretar(leerAcotado(directorio().resolve("cliente.properties")));
        validar(propiedades, Componente.CLIENTE);
        if (!"proxy.cer".equals(propiedades.getProperty("SV_PROXY_TLS_CERT"))) {
            throw new ExcepcionConfiguracionInvalida("El certificado publico debe ser proxy.cer en Configuracion");
        }
        propiedades.setProperty("SV_PROXY_TLS_CERT", directorio().resolve("proxy.cer").toString());
        return propiedades;
    }

    private static Properties abrirCustodia(Componente componente) throws IOException, GeneralSecurityException {
        char[] contrasena = solicitarClave(componente);
        try {
            return descifrar(leerAcotado(directorio().resolve(componente.nombre + ".secrets")), contrasena,
                    componente);
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static char[] solicitarClave(Componente componente) {
        JPasswordField campo = new JPasswordField(24);
        int opcion = JOptionPane.showConfirmDialog(null, new Object[]{"Contraseña de configuración de "
            + componente.nombre + ":", campo}, "SecureVault — Abrir configuración", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);
        char[] contrasena = campo.getPassword();
        campo.setText("");
        if (opcion != JOptionPane.OK_OPTION || contrasena.length < 16) {
            Arrays.fill(contrasena, '\0');
            throw new ExcepcionConfiguracionInvalida("Apertura de configuracion cancelada o clave invalida");
        }
        return contrasena;
    }

    /** Herramienta administrativa: toma solo las variables previstas del entorno, sin exponer sus valores. */
    public static void guardarDesdeEntorno(Componente componente, char[] contrasena)
            throws IOException, GeneralSecurityException {
        if (componente == Componente.CLIENTE || contrasena == null || contrasena.length < 16) {
            throw new IllegalArgumentException(
                    "Custodia de servidor y contrasena de al menos 16 caracteres requeridas");
        }
        Properties propiedades = new Properties();
        for (String variable : componente.variables) {
            propiedades.setProperty(variable, ConfiguracionEntorno.obtenerValorObligatorio(variable));
        }
        if (componente == Componente.CORE && "true".equals(propiedades.getProperty("SV_CHECKPOINT_ENABLED"))) {
            for (String variable : VARIABLES_CHECKPOINT) {
                propiedades.setProperty(variable, ConfiguracionEntorno.obtenerValorObligatorio(variable));
            }
        }
        validar(propiedades, componente);
        byte[] sobre = cifrar(propiedades, contrasena, componente);
        try {
            Files.write(directorio().resolve(componente.nombre + ".secrets"), sobre, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        } finally {
            Arrays.fill(sobre, (byte) 0);
            propiedades.clear();
        }
    }

    private static void validar(Properties propiedades, Componente componente) {
        int esperadas = componente.variables.length;
        if (componente == Componente.CORE && "true".equals(propiedades.getProperty("SV_CHECKPOINT_ENABLED"))) {
            esperadas += VARIABLES_CHECKPOINT.length;
            exigirVariables(propiedades, VARIABLES_CHECKPOINT);
        }
        if (propiedades.size() != esperadas) {
            throw new ExcepcionConfiguracionInvalida("Conjunto de configuracion local incompleto o inesperado");
        }
        exigirVariables(propiedades, componente.variables);
    }

    private static void exigirVariables(Properties propiedades, String[] variables) {
        for (String variable : variables) {
            String valor = propiedades.getProperty(variable);
            if (valor == null || valor.trim().isEmpty()) {
                throw new ExcepcionConfiguracionInvalida("Falta configuracion local: " + variable);
            }
        }
    }

    static byte[] cifrar(Properties propiedades, char[] contrasena, Componente componente)
            throws IOException, GeneralSecurityException {
        byte[] sal = new byte[BYTES_SAL];
        byte[] iv = new byte[BYTES_IV];
        SecureRandom generador = new SecureRandom();
        generador.nextBytes(sal);
        generador.nextBytes(iv);
        byte[] claro = serializar(propiedades);
        try {
            Cipher cifrador = preparar(Cipher.ENCRYPT_MODE, contrasena, sal, iv);
            cifrador.updateAAD(componente.nombre.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            byte[] contenido = cifrador.doFinal(claro);
            if (contenido.length + CABECERA > MAX_BYTES) {
                throw new IOException("Configuracion local demasiado grande");
            }
            return ByteBuffer.allocate(CABECERA + contenido.length).putInt(VERSION).put(sal).put(iv)
                    .put(contenido).array();
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
    }

    static Properties descifrar(byte[] sobre, char[] contrasena, Componente componente)
            throws IOException, GeneralSecurityException {
        if (sobre.length < CABECERA + BYTES_TAG || sobre.length > MAX_BYTES) {
            throw new IOException("Tamano de custodia invalido");
        }
        ByteBuffer lector = ByteBuffer.wrap(sobre);
        if (lector.getInt() != VERSION) {
            throw new IOException("Version de custodia no admitida");
        }
        byte[] sal = new byte[BYTES_SAL];
        byte[] iv = new byte[BYTES_IV];
        lector.get(sal).get(iv);
        Cipher cifrador = preparar(Cipher.DECRYPT_MODE, contrasena, sal, iv);
        cifrador.updateAAD(componente.nombre.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        byte[] claro = cifrador.doFinal(sobre, CABECERA, sobre.length - CABECERA);
        return interpretar(claro);
    }

    // Modo, secreto de apertura, sal e IV son parametros independientes exigidos por JCA.
    private static Cipher preparar(int modo, char[] contrasena, byte[] sal, byte[] iv)
            throws GeneralSecurityException {
        PBEKeySpec derivacion = new PBEKeySpec(contrasena, sal, ITERACIONES, 256);
        Cipher cifrador;
        try {
            byte[] clave = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(derivacion)
                    .getEncoded();
            try {
                cifrador = Cipher.getInstance("AES/GCM/NoPadding");
                cifrador.init(modo, new SecretKeySpec(clave, "AES"), new GCMParameterSpec(128, iv));
            } finally {
                Arrays.fill(clave, (byte) 0);
            }
        } finally {
            derivacion.clearPassword();
        }
        return cifrador;
    }

    private static byte[] serializar(Properties propiedades) throws IOException {
        byte[] contenido;
        try (SalidaProtegida salida = new SalidaProtegida()) {
            propiedades.store(salida, null);
            contenido = salida.toByteArray();
        }
        return contenido;
    }

    private static Properties interpretar(byte[] claro) throws IOException {
        Properties propiedades = new Properties();
        try (ByteArrayInputStream entrada = new ByteArrayInputStream(claro)) {
            propiedades.load(entrada);
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
        return propiedades;
    }

    private static final class SalidaProtegida extends ByteArrayOutputStream {
        @Override
        public void close() {
            Arrays.fill(buf, (byte) 0);
            reset();
        }
    }

    private static byte[] leerAcotado(Path archivo) throws IOException {
        if (!Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Archivo de configuracion local ausente");
        }
        byte[] buffer = new byte[MAX_BYTES + 1];
        byte[] contenido;
        try (InputStream entrada = Files.newInputStream(archivo, LinkOption.NOFOLLOW_LINKS)) {
            int total = 0;
            int cantidad = entrada.read(buffer);
            while (cantidad > 0 && total + cantidad < buffer.length) {
                total += cantidad;
                cantidad = entrada.read(buffer, total, buffer.length - total);
            }
            if (cantidad > 0 || total == 0) {
                throw new IOException("Tamano de configuracion local invalido");
            }
            contenido = Arrays.copyOf(buffer, total);
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
        return contenido;
    }
}
