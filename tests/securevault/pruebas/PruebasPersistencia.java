package securevault.pruebas;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.logging.Logger;
import securevault.core.persistencia.ConexionesMysql;
import securevault.core.persistencia.RegistroIvJdbc;
import securevault.core.persistencia.RegistroNoncesJdbc;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Solo ejecutar contra un esquema desechable, con la cuenta runtime de pruebas. */
public final class PruebasPersistencia {
    private static final Logger REGISTRO = Logger.getLogger(PruebasPersistencia.class.getName());
    private final SecureRandom aleatorio = new SecureRandom();
    private final ConexionesMysql conexiones;
    private int aprobadas;

    private PruebasPersistencia(ConexionesMysql conexiones) {
        this.conexiones = conexiones;
    }

    public static void main(String[] args)
            throws SQLException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        if (args.length == 1 && "diagnostico".equals(args[0])) {
            new PruebasPersistencia(null).ejecutarDiagnosticos();
        } else {
            if (!"securevault_pruebas".equals(System.getenv("SV_DB_SCHEMA"))) {
                throw new IllegalStateException("Las pruebas JDBC requieren el esquema aislado");
            }
            PruebasPersistencia pruebas = new PruebasPersistencia(ConexionesMysql.cargar());
            if (args.length == 1 && "fallo".equals(args[0])) {
                pruebas.ejecutarFalloConexion();
            } else {
                pruebas.ejecutar();
            }
        }
    }

    private void ejecutarDiagnosticos() {
        comprobar("Autenticacion JDBC rechazada".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLInvalidAuthorizationSpecException("secreto de prueba"))), "autenticacion JDBC");
        comprobar("Tiempo de espera JDBC agotado".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLTimeoutException())), "timeout JDBC");
        comprobar("Transaccion JDBC revertida".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLTransactionRollbackException())), "transaccion JDBC");
        comprobar("Restriccion de integridad SQL incumplida".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLIntegrityConstraintViolationException())), "integridad JDBC");
        comprobar("Sentencia SQL o permiso invalido".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLSyntaxErrorException())), "permiso JDBC");
        comprobar("Conexion JDBC no disponible o rechazada".equals(ConexionesMysql.describirFallo(
                new SQLException("secreto de prueba", "08001"))), "estado SQL de conexion");
        comprobar("Fallo JDBC no clasificado".equals(ConexionesMysql.describirFallo(
                new SQLException("secreto de prueba"))), "fallo JDBC inesperado sin mensaje sensible");
        REGISTRO.info("Pruebas de diagnostico aprobadas: " + aprobadas);
    }

    private void ejecutarFalloConexion() {
        RegistroNoncesJdbc nonces = new RegistroNoncesJdbc(conexiones, Clock.systemUTC());
        RegistroIvJdbc iv = new RegistroIvJdbc(conexiones);
        String kid = UUID.randomUUID().toString();
        comprobar(!nonces.registrar(kid, aleatorio(16), Instant.now().getEpochSecond()),
                "sin acceso JDBC no se acepta nonce");
        comprobar(!iv.reservar(kid, aleatorio(32), aleatorio(12)), "sin acceso JDBC no se reserva IV");
        REGISTRO.info("Pruebas de fallo de persistencia aprobadas: " + aprobadas);
    }

    private void ejecutar()
            throws SQLException, GeneralSecurityException, InterruptedException, ExecutionException, TimeoutException {
        conexiones.verificar();
        comprobar(true, "conexion con cuenta runtime");
        comprobar(consultarRoles() == 3, "roles de instalacion");
        registrar_reinicioYVentana_rechazaReplay();
        registrar_concurrencia_admiteUno();
        reservar_ivYClave_rechazaReutilizacion();
        cifrar_reservaReal_recuperaContenido();
        verificarPrivilegios();
        REGISTRO.info("Pruebas de persistencia aprobadas: " + aprobadas);
    }

    private int consultarRoles() throws SQLException {
        int total = 0;
        try (Connection conexion = conexiones.abrir();
                PreparedStatement consulta = conexion.prepareStatement("SELECT COUNT(*) FROM roles");
                ResultSet filas = consulta.executeQuery()) {
            if (filas.next()) {
                total = filas.getInt(1);
            }
        }
        return total;
    }

    private void registrar_reinicioYVentana_rechazaReplay() {
        long ahora = Instant.now().getEpochSecond();
        Clock reloj = Clock.fixed(Instant.ofEpochSecond(ahora), ZoneOffset.UTC);
        RegistroNoncesJdbc registro = new RegistroNoncesJdbc(conexiones, reloj);
        byte[] nonce = aleatorio(16);
        String kid = UUID.randomUUID().toString();
        comprobar(registro.registrar(kid, nonce, ahora + 60), "frontera futura valida");
        comprobar(!new RegistroNoncesJdbc(conexiones, reloj).registrar(kid, nonce, ahora + 60),
                "replay con nuevo repositorio y nueva conexion");
        comprobar(!registro.registrar(kid, aleatorio(16), ahora + 61), "futuro fuera de ventana");
        comprobar(!registro.registrar(kid, aleatorio(16), ahora - 61), "pasado fuera de ventana");
        Clock anterior = Clock.fixed(Instant.ofEpochSecond(ahora - 1), ZoneOffset.UTC);
        comprobar(!new RegistroNoncesJdbc(conexiones, anterior).registrar(kid, aleatorio(16), ahora),
                "retroceso de reloj durable");
    }

    private void registrar_concurrencia_admiteUno() throws InterruptedException, ExecutionException, TimeoutException {
        RegistroNoncesJdbc registro = new RegistroNoncesJdbc(conexiones, Clock.systemUTC());
        String kid = UUID.randomUUID().toString();
        byte[] nonce = aleatorio(16);
        long ahora = Instant.now().getEpochSecond();
        ExecutorService trabajadores = Executors.newFixedThreadPool(4);
        try {
            Callable<Boolean> tarea = new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return registro.registrar(kid, nonce, ahora);
                }
            };
            Future<Boolean> primero = trabajadores.submit(tarea);
            Future<Boolean> segundo = trabajadores.submit(tarea);
            comprobar(primero.get(20, TimeUnit.SECONDS) ^ segundo.get(20, TimeUnit.SECONDS),
                    "exactamente un registro concurrente");
        } finally {
            trabajadores.shutdownNow();
        }
    }

    private void reservar_ivYClave_rechazaReutilizacion() throws GeneralSecurityException {
        RegistroIvJdbc registro = new RegistroIvJdbc(conexiones);
        String kid = UUID.randomUUID().toString();
        byte[] huella = MessageDigest.getInstance("SHA-256").digest(aleatorio(32));
        byte[] iv = aleatorio(12);
        comprobar(registro.reservar(kid, huella, iv), "reserva IV persistente");
        comprobar(!new RegistroIvJdbc(conexiones).reservar(kid, huella, iv), "IV repetido");
        comprobar(!registro.reservar(kid, aleatorio(32), aleatorio(12)), "KID con otra clave");
        comprobar(!registro.reservar(UUID.randomUUID().toString(), huella, aleatorio(12)), "misma clave con otro KID");
        comprobar(registro.reservar(kid, huella, aleatorio(12)), "IV distinto");
    }

    private void cifrar_reservaReal_recuperaContenido() throws GeneralSecurityException, SQLException {
        byte[] clave = aleatorio(32);
        String kid = UUID.randomUUID().toString();
        UUID fila = UUID.randomUUID();
        byte[] claro = "dato ficticio".getBytes(StandardCharsets.UTF_8);
        try {
            CifradoReposo cifrado = new CifradoReposo(kid, clave, new RegistroIvJdbc(conexiones));
            byte[] sobre = cifrado.cifrar(CampoCifrado.BENEFICIARIO, fila, claro).obtenerValor();
            byte[] almacenado = persistirYLeer(fila, sobre);
            comprobar(Arrays.equals(sobre, almacenado), "MySQL conserva sobre cifrado exacto");
            comprobar(!Arrays.equals(claro, almacenado), "MySQL no almacena texto claro de prueba");
            CifradoReposo nuevo = new CifradoReposo(kid, clave, new RegistroIvJdbc(conexiones));
            comprobar(Arrays.equals(claro, nuevo.descifrar(CampoCifrado.BENEFICIARIO, fila, almacenado).obtenerValor()),
                    "cifrado con reserva real y reconstruccion del servicio");
            comprobar(!nuevo.descifrar(CampoCifrado.MONTO, fila, almacenado).esAceptado(), "AAD con campo cambiado");
        } finally {
            Arrays.fill(clave, (byte) 0);
            Arrays.fill(claro, (byte) 0);
        }
    }

    private byte[] persistirYLeer(UUID fila, byte[] sobre) throws SQLException {
        byte[] contenido = null;
        try (Connection conexion = conexiones.abrir(); PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO pruebas_cifrado(id,contenido) VALUES (?,?)");
                PreparedStatement consulta = conexion.prepareStatement(
                        "SELECT contenido FROM pruebas_cifrado WHERE id=?")) {
            insercion.setString(1, fila.toString());
            insercion.setBytes(2, sobre);
            if (insercion.executeUpdate() == 1) {
                consulta.setString(1, fila.toString());
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next()) {
                        contenido = filas.getBytes(1);
                    }
                }
            }
        }
        return contenido;
    }

    private void verificarPrivilegios() throws SQLException {
        comprobar(esDenegada("UPDATE bitacora_seguridad SET motivo='prueba' WHERE 1=0"), "sin UPDATE bitacora");
        comprobar(esDenegada("DELETE FROM bitacora_seguridad WHERE 1=0"), "sin DELETE bitacora");
        comprobar(esDenegada("DELETE FROM nonce_m2m WHERE 1=0"), "sin DELETE nonces");
        comprobar(esDenegada("DELETE FROM iv_reposo WHERE 1=0"), "sin DELETE IV");
        comprobar(esDenegada("UPDATE usuarios SET activo=1 WHERE 1=0"), "sin cambiar estado de usuario");
        comprobar(esDenegada("UPDATE ordenes SET monto_cifrado='x' WHERE 1=0"), "orden original inmutable");
        comprobar(esDenegada("UPDATE roles SET nombre='prueba' WHERE 1=0"), "roles solo lectura");
        comprobar(esDenegada("CREATE TABLE prueba_ddl (id INT)"), "sin DDL");
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT COUNT(*) FROM roles WHERE nombre=?")) {
            consulta.setString(1, "' OR 1=1 -- ");
            try (ResultSet filas = consulta.executeQuery()) {
                comprobar(filas.next() && filas.getInt(1) == 0, "entrada parametrizada no cambia SQL");
            }
        }
    }

    private boolean esDenegada(String sql) throws SQLException {
    final int ACCESO_ESQUEMA_DENEGADO = 1044;
    final int ACCESO_TABLA_DENEGADO = 1142;
    final int ACCESO_COLUMNA_DENEGADO = 1143;

    boolean denegada = false;

    try (Connection conexion = conexiones.abrir();
            PreparedStatement consulta = conexion.prepareStatement(sql)) {
        consulta.execute();
    } catch (SQLException excepcion) {
        int codigoError = excepcion.getErrorCode();

        if (codigoError == ACCESO_ESQUEMA_DENEGADO
                || codigoError == ACCESO_TABLA_DENEGADO
                || codigoError == ACCESO_COLUMNA_DENEGADO) {
            denegada = true;
        } else {
            throw excepcion;
        }
    }

    return denegada;
}

    private byte[] aleatorio(int longitud) {
        byte[] bytes = new byte[longitud];
        aleatorio.nextBytes(bytes);
        return bytes;
    }

    private void comprobar(boolean condicion, String nombre) {
        if (!condicion) {
            throw new AssertionError(nombre);
        }
        aprobadas++;
    }
}
