package securevault.core.persistencia;

import java.io.Console;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.ResultSet;
import java.time.Clock;
import java.util.Arrays;
import java.util.Properties;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.DerivadorContrasenas;
import securevault.core.seguridad.VerificadorTotp;

/** Herramienta administrativa separada del Core operativo. Requiere una consola privada. */
public final class AprovisionamientoUsuario {
    private static final Logger REGISTRO = Logger.getLogger(AprovisionamientoUsuario.class.getName());
    private static final String ALFABETO_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String SQL_INSERTAR = "INSERT INTO usuarios(id,nombre_usuario,rol_id,activo,"
            + "sal_contrasena,hash_contrasena,iteraciones_pbkdf2,version_derivacion_contrasena,semilla_totp_cifrada,"
            + "ultimo_intervalo_totp_aceptado) "
            + "SELECT ?,?,id,TRUE,?,?,?,?,?,? FROM roles WHERE nombre=?";

    private AprovisionamientoUsuario() {
    }

    public static void main(String[] argumentos) {
        Console consola = System.console();
        boolean creado = false;
        if (consola != null) {
            try {
                creado = solicitarUsuario(consola, obtenerIdentificador(argumentos), argumentos.length == 1);
            } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
                DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Aprovisionamiento no confirmado", excepcion);
            }
        }
        if (!creado) {
            REGISTRO.warning("No se confirmo el alta; requiere consola y revision administrativa");
            System.exit(1);
        }
    }

    private static UUID obtenerIdentificador(String[] argumentos) {
        UUID identificador = UUID.randomUUID();
        if (argumentos.length == 1 && "securevault_demo".equals(
                ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_SCHEMA"))) {
            identificador = UUID.fromString(argumentos[0]);
        } else if (argumentos.length != 0) {
            throw new IllegalArgumentException(
                    "Solo se conserva una identidad explicita en el esquema de demostracion");
        }
        return identificador;
    }

    private static boolean solicitarUsuario(Console consola, UUID identificador, boolean esConservada)
            throws SQLException, GeneralSecurityException {
        String usuario = consola.readLine("Nombre de usuario (ASCII, 3-64 caracteres): ");
        String rol = consola.readLine("Rol (OPERADOR, SUPERVISOR, AUDITOR): ");
        boolean creado = false;
        if (usuario != null && usuario.matches("[A-Za-z0-9._-]{3,64}")
                && ("OPERADOR".equals(rol) || "SUPERVISOR".equals(rol) || "AUDITOR".equals(rol))) {
            char[] contrasena = consola.readPassword("Contrasena nueva (15-128 caracteres): ");
            char[] confirmacion = consola.readPassword("Confirmar contrasena: ");
            try {
                if (contrasena != null && contrasena.length >= 15 && contrasena.length <= 128
                        && Arrays.equals(contrasena, confirmacion)) {
                    limpiar(confirmacion);
                    IdentidadAlta identidad = new IdentidadAlta(identificador, usuario, rol, esConservada);
                    creado = prepararAlta(consola, identidad, contrasena);
                }
            } finally {
                limpiar(contrasena);
                limpiar(confirmacion);
            }
        }
        return creado;
    }

    private static boolean prepararAlta(Console consola, IdentidadAlta identidad, char[] contrasena)
            throws SQLException, GeneralSecurityException {
        ConexionesMysql conexiones = ConexionesMysql.cargar();
        conexiones.verificar();
        CifradoReposo cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        DerivadorContrasenas derivador = new DerivadorContrasenas();
        VerificadorTotp totp = new VerificadorTotp(Clock.systemUTC());
        byte[] sal = derivador.generarSal();
        byte[] semilla = totp.generarSemilla();
        boolean creado = false;
        try {
            ResultadoOperacion<byte[]> hash = derivador.derivar(contrasena, sal,
                    DerivadorContrasenas.ITERACIONES_PBKDF2);
            limpiar(contrasena);
            if (hash.esAceptado()) {
                try {
                    ResultadoOperacion<byte[]> sobre = cifrado.cifrar(CampoCifrado.SEMILLA_TOTP,
                            identidad.identificador, semilla);
                    if (sobre.esAceptado()) {
                        ResultadoOperacion<Long> intervalo = confirmarAutenticador(consola, semilla, totp);
                        if (intervalo.esAceptado()) {
                            creado = insertar(consola, new AltaUsuario(identidad, sal,
                                    hash.obtenerValor(), sobre.obtenerValor(), intervalo.obtenerValor()));
                        }
                    }
                } finally {
                    Arrays.fill(hash.obtenerValor(), (byte) 0);
                }
            }
        } finally {
            Arrays.fill(sal, (byte) 0);
            Arrays.fill(semilla, (byte) 0);
        }
        return creado;
    }

    private static ResultadoOperacion<Long> confirmarAutenticador(Console consola, byte[] semilla, VerificadorTotp totp)
            throws GeneralSecurityException {
        char[] base32 = codificarSemilla(semilla);
        try {
            consola.printf("Importar manualmente en un autenticador independiente (TOTP, SHA1, 6 digitos, 30 s):%n");
            consola.writer().write(base32);
            consola.printf("%nNo fotografiar, copiar ni registrar esta semilla.%n");
        } finally {
            limpiar(base32);
        }
        char[] codigo = consola.readPassword("Codigo generado por el autenticador: ");
        ResultadoOperacion<Long> confirmado;
        try {
            confirmado = totp.verificar(semilla, codigo, -1);
        } finally {
            limpiar(codigo);
        }
        return confirmado;
    }

    private static char[] codificarSemilla(byte[] semilla) {
        char[] base32 = new char[semilla.length * Byte.SIZE / 5];
        int acumulado = 0;
        int bits = 0;
        int posicion = 0;
        for (byte valor : semilla) {
            acumulado = (acumulado << Byte.SIZE) | (valor & 0xff);
            bits += Byte.SIZE;
            while (bits >= 5) {
                bits -= 5;
                base32[posicion++] = ALFABETO_BASE32.charAt((acumulado >>> bits) & 31);
            }
        }
        return base32;
    }

    private static boolean insertar(Console consola, AltaUsuario alta) throws SQLException {
        String esquema = ConfiguracionEntorno.obtenerValorObligatorio("SV_DB_SCHEMA");
        int puerto = ConfiguracionEntorno.obtenerPuertoObligatorio("SV_DB_PORT");
        Properties propiedades = ConexionesMysql.propiedades("root");
        char[] claveAdministrativa = consola.readPassword("Contrasena administrativa de MySQL: ");
        boolean creado = false;
        try {
            if (claveAdministrativa != null && claveAdministrativa.length > 0) {
                // JDBC exige String para esta propiedad; limitar su vida y no registrar su valor.
                propiedades.setProperty("password", new String(claveAdministrativa));
                try (Connection conexion = DriverManager.getConnection(
                        "jdbc:mysql://127.0.0.1:" + puerto + "/" + esquema, propiedades);
                        PreparedStatement insercion = conexion.prepareStatement(SQL_INSERTAR)) {
                    if (alta.identidad.coincideOrigen(conexion)) {
                        alta.vincular(insercion);
                        creado = insercion.executeUpdate() == 1;
                    } else {
                        consola.printf("La identidad conservada no coincide con el usuario activo de pruebas.%n");
                    }
                }
            }
        } finally {
            propiedades.clear();
            limpiar(claveAdministrativa);
        }
        if (creado) {
            consola.printf("Usuario creado. No se ha emitido un token de acceso.%n");
        }
        return creado;
    }

    private static void limpiar(char[] secreto) {
        if (secreto != null) {
            Arrays.fill(secreto, '\0');
        }
    }

    private static final class IdentidadAlta {
        private final UUID identificador;
        private final String usuario;
        private final String rol;
        private final boolean esConservada;

        IdentidadAlta(UUID identificador, String usuario, String rol, boolean esConservada) {
            this.identificador = identificador;
            this.usuario = usuario;
            this.rol = rol;
            this.esConservada = esConservada;
        }

        boolean coincideOrigen(Connection conexion) throws SQLException {
            boolean coincide = !esConservada;
            if (esConservada) {
                try (PreparedStatement consulta = conexion.prepareStatement(
                        "SELECT 1 FROM securevault_pruebas.usuarios u INNER JOIN securevault_pruebas.roles r "
                        + "ON u.rol_id=r.id WHERE u.id=? AND u.nombre_usuario=? AND r.nombre=? AND u.activo=TRUE")) {
                    consulta.setString(1, identificador.toString());
                    consulta.setString(2, usuario);
                    consulta.setString(3, rol);
                    try (ResultSet filas = consulta.executeQuery()) {
                        coincide = filas.next();
                    }
                }
            }
            return coincide;
        }
    }

    private static final class AltaUsuario {
        private final IdentidadAlta identidad;
        private final byte[] sal;
        private final byte[] hash;
        private final byte[] semillaCifrada;
        private final long intervaloAceptado;

        AltaUsuario(IdentidadAlta identidad, byte[] sal, byte[] hash,
                byte[] semillaCifrada, long intervaloAceptado) {
            this.identidad = identidad;
            this.sal = sal;
            this.hash = hash;
            this.semillaCifrada = semillaCifrada;
            this.intervaloAceptado = intervaloAceptado;
        }

        void vincular(PreparedStatement insercion) throws SQLException {
            insercion.setString(1, identidad.identificador.toString());
            insercion.setString(2, identidad.usuario);
            insercion.setBytes(3, sal);
            insercion.setBytes(4, hash);
            insercion.setInt(5, DerivadorContrasenas.ITERACIONES_PBKDF2);
            insercion.setInt(6, DerivadorContrasenas.VERSION_DERIVACION);
            insercion.setBytes(7, semillaCifrada);
            insercion.setLong(8, intervaloAceptado);
            insercion.setString(9, identidad.rol);
        }
    }
}
