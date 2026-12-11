package securevault.core.persistencia;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLInvalidAuthorizationSpecException;
import java.sql.SQLNonTransientConnectionException;
import java.sql.SQLNonTransientException;
import java.sql.SQLSyntaxErrorException;
import java.sql.SQLTimeoutException;
import java.sql.SQLTransactionRollbackException;
import java.sql.SQLTransientConnectionException;
import java.sql.Statement;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.transporte.DiagnosticoFallo;

/** Configuracion exclusiva del Core; nunca acepta destinos JDBC de una solicitud. */
public final class ConexionesMysql {
    private static final Logger REGISTRO = Logger.getLogger(ConexionesMysql.class.getName());
    private final AtomicLong ultimoAviso = new AtomicLong(Long.MIN_VALUE);
    private final AtomicLong ultimoFalloGrave = new AtomicLong(Long.MIN_VALUE);
    private final String url;
    private final Properties propiedades;

    private ConexionesMysql(String esquema, int puerto, Properties propiedades) {
        url = "jdbc:mysql://127.0.0.1:" + puerto + "/" + esquema;
        this.propiedades = propiedades;
    }

    public static ConexionesMysql cargar() {
        String esquema = ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_SCHEMA");
        String usuario = ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_USER");
        boolean esProduccion = "securevault".equals(esquema) && "sv_core".equals(usuario);
        boolean esPrueba = "securevault_pruebas".equals(esquema) && "sv_core_prueba".equals(usuario);
        boolean esDemostracion = "securevault_demo".equals(esquema) && "sv_core_demo".equals(usuario);
        if (!esProduccion && !esPrueba && !esDemostracion) {
            throw new ExcepcionConfiguracionInvalida("Cuenta o esquema de Core invalido");
        }
        int puerto = ConfiguracionEntorno.obtenerPuertoObligatorio("SV_DB_PORT");
        return new ConexionesMysql(esquema, puerto, propiedades(usuario));
    }

    static Properties propiedades(String usuario) {
        Path confianza = Paths.get(ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_TRUSTSTORE"));
        if (!Files.isRegularFile(confianza)) {
            throw new ExcepcionConfiguracionInvalida("Almacen de confianza MySQL no disponible");
        }
        Properties propiedades = new Properties();
        propiedades.setProperty("user", usuario);
        propiedades.setProperty("password", ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_PASSWORD"));
        propiedades.setProperty("sslMode", "VERIFY_CA");
        propiedades.setProperty("tlsVersions", "TLSv1.2");
        propiedades.setProperty("trustCertificateKeyStoreUrl", confianza.toAbsolutePath().toUri().toString());
        propiedades.setProperty("trustCertificateKeyStoreType", "PKCS12");
        propiedades.setProperty("trustCertificateKeyStorePassword",
                ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_TRUSTSTORE_PASSWORD"));
        propiedades.setProperty("fallbackToSystemTrustStore", "false");
        propiedades.setProperty("allowPublicKeyRetrieval", "false");
        propiedades.setProperty("allowLoadLocalInfile", "false");
        propiedades.setProperty("allowMultiQueries", "false");
        propiedades.setProperty("useServerPrepStmts", "true");
        propiedades.setProperty("connectTimeout", "3000");
        propiedades.setProperty("socketTimeout", "5000");
        propiedades.setProperty("autoReconnect", "false");
        propiedades.setProperty("paranoid", "true");
        return propiedades;
    }

    public Connection abrir() throws SQLException {
        Connection conexion = DriverManager.getConnection(url, propiedades);
        try (Statement consulta = conexion.createStatement()) {
            consulta.execute("SET SESSION innodb_lock_wait_timeout=3");
        } catch (SQLException | RuntimeException excepcion) {
            try {
                conexion.close();
            } catch (SQLException falloCierre) {
                excepcion.addSuppressed(falloCierre);
            }
            throw excepcion;
        }
        return conexion;
    }

    public void verificar() throws SQLException {
        try (Connection conexion = abrir(); Statement consulta = conexion.createStatement();
                ResultSet filas = consulta.executeQuery("SELECT CURRENT_USER()")) {
            String esperada = propiedades.getProperty("user") + "@127.0.0.1";
            if (!filas.next() || !esperada.equals(filas.getString(1))) {
                throw new SQLInvalidAuthorizationSpecException("Identidad JDBC inesperada", "28000");
            }
            verificarEscucha(consulta);
            verificarControl(consulta, "SELECT id FROM control_nonces WHERE id=1");
            verificarControl(consulta, "SELECT id FROM control_iv WHERE id=1");
        }
    }

    private void verificarEscucha(Statement consulta) throws SQLException {
        try (ResultSet filas = consulta.executeQuery("SELECT @@GLOBAL.bind_address")) {
            if (!filas.next() || !"127.0.0.1".equals(filas.getString(1))) {
                throw new SQLNonTransientConnectionException("MySQL debe escuchar exclusivamente en 127.0.0.1");
            }
        }
    }

    /** Diagnostico agregado para evitar que un fallo repetido sature el registro. */
    void notificarFallo(SQLException excepcion) {
        String categoria = describirFallo(excepcion);
        Level nivel = Level.WARNING;
        AtomicLong ultimoRegistro = ultimoAviso;
        if ("Fallo JDBC no clasificado".equals(categoria) || excepcion.getSuppressed().length > 0) {
            nivel = Level.SEVERE;
            ultimoRegistro = ultimoFalloGrave;
        }
        long ahora = System.nanoTime();
        long anterior = ultimoRegistro.get();
        if ((anterior == Long.MIN_VALUE || ahora - anterior >= TimeUnit.SECONDS.toNanos(30))
                && ultimoRegistro.compareAndSet(anterior, ahora)) {
            DiagnosticoFallo.registrar(REGISTRO, nivel, categoria
                    + "; operacion rechazada (codigo " + excepcion.getErrorCode() + ")", excepcion);
        }
    }

    /** Devuelve solo una categoria fija: nunca SQL, credenciales ni mensajes del driver. */
    public static String describirFallo(SQLException excepcion) {
        String motivo = clasificarTipo(excepcion);
        if (motivo == null) {
            motivo = clasificarEstado(excepcion.getSQLState(), excepcion.getErrorCode());
        }
        return motivo;
    }

    private static String clasificarTipo(SQLException excepcion) {
        String motivo = null;
        if (excepcion instanceof SQLInvalidAuthorizationSpecException) {
            motivo = "Autenticacion JDBC rechazada";
        } else if (excepcion instanceof SQLTimeoutException) {
            motivo = "Tiempo de espera JDBC agotado";
        } else if (excepcion instanceof SQLTransactionRollbackException) {
            motivo = "Transaccion JDBC revertida";
        } else if (excepcion instanceof SQLIntegrityConstraintViolationException) {
            motivo = "Restriccion de integridad SQL incumplida";
        } else if (excepcion instanceof SQLSyntaxErrorException) {
            motivo = "Sentencia SQL o permiso invalido";
        } else if (excepcion instanceof SQLTransientConnectionException
                || excepcion instanceof SQLNonTransientConnectionException) {
            motivo = "Conexion JDBC no disponible o rechazada";
        }
        return motivo;
    }

    private static String clasificarEstado(String estado, int codigo) {
        String motivo = "Fallo JDBC no clasificado";
        if ("28000".equals(estado)) {
            motivo = "Autenticacion JDBC rechazada";
        } else if (codigo == 1205) {
            motivo = "Tiempo de espera JDBC agotado";
        } else if ("40001".equals(estado)) {
            motivo = "Transaccion JDBC revertida";
        } else if ("23000".equals(estado)) {
            motivo = "Restriccion de integridad SQL incumplida";
        } else if ("42000".equals(estado)) {
            motivo = "Sentencia SQL o permiso invalido";
        } else if (estado != null && estado.startsWith("08")) {
            motivo = "Conexion JDBC no disponible o rechazada";
        }
        return motivo;
    }

    /** Conserva el fallo original aun cuando tambien falle el rollback. */
    void revertir(Connection conexion, Exception causa) {
        try {
            conexion.rollback();
        } catch (SQLException falloRollback) {
            causa.addSuppressed(falloRollback);
        }
    }

    private void verificarControl(Statement consulta, String sqlFijo) throws SQLException {
        try (ResultSet filas = consulta.executeQuery(sqlFijo)) {
            if (!filas.next()) {
                throw new SQLNonTransientException("Control de persistencia ausente");
            }
        }
    }
}
