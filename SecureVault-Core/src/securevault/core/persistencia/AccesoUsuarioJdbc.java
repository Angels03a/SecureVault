package securevault.core.persistencia;

import java.security.GeneralSecurityException;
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
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.DerivadorContrasenas;
import securevault.core.seguridad.VerificadorTotp;

/**
 * Acceso interno bajo transaccion del llamador. Bloquea primero al usuario, luego su cuota y verificaciones.
 * No confirma transacciones ni acredita una sesion; el servicio debe registrar el evento antes del commit.
 */
final class AccesoUsuarioJdbc {
    private final Connection conexion;
    private final UUID identificadorUsuario;
    private final SecureRandom generadorSeguro = new SecureRandom();

    private AccesoUsuarioJdbc(Connection conexion, UUID identificadorUsuario) {
        this.conexion = conexion;
        this.identificadorUsuario = identificadorUsuario;
    }

    static ResultadoOperacion<AccesoUsuarioJdbc> bloquearUsuario(Connection conexion, UUID identificadorUsuario)
            throws SQLException {
        exigirTransaccion(conexion);
        ResultadoOperacion<AccesoUsuarioJdbc> acceso = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT activo FROM usuarios WHERE id=? FOR UPDATE")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next() && filas.getBoolean("activo")) {
                    acceso = ResultadoOperacion.aceptado(new AccesoUsuarioJdbc(conexion, identificadorUsuario));
                }
            }
        }
        return acceso;
    }

    static ResultadoOperacion<AccesoUsuarioJdbc> bloquearPorNombre(Connection conexion, String nombreUsuario)
            throws SQLException {
        exigirTransaccion(conexion);
        ResultadoOperacion<AccesoUsuarioJdbc> acceso = ResultadoOperacion.rechazado();
        if (nombreUsuario != null && nombreUsuario.matches("[A-Za-z0-9._-]{3,64}")) {
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT id,activo FROM usuarios WHERE nombre_usuario=? FOR UPDATE")) {
                consulta.setString(1, nombreUsuario);
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next() && filas.getBoolean("activo")) {
                        acceso = ResultadoOperacion.aceptado(new AccesoUsuarioJdbc(conexion,
                                UUID.fromString(filas.getString("id"))));
                    }
                }
            }
        }
        return acceso;
    }

    UUID obtenerIdentificadorUsuario() {
        return identificadorUsuario;
    }

    /** Consulta el rol vigente despues de bloquear la cuenta en la transaccion del llamador. */
    String consultarRol() throws SQLException {
        exigirTransaccion(conexion);
        String rol;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT r.nombre FROM usuarios u INNER JOIN roles r ON u.rol_id=r.id WHERE u.id=?")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (!filas.next()) {
                    throw new SQLException("Rol de cuenta bloqueada ausente");
                }
                rol = filas.getString(1);
            }
        }
        return rol;
    }

    /** Consume y limpia la contrasena; solo se leen sus columnas, no la semilla. */
    boolean verificarContrasena(CredencialLecturaUnica contrasena, DerivadorContrasenas derivador)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<char[]> lectura = contrasena.consumir();
        boolean coincide = false;
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                exigirTransaccion(conexion);
                coincide = consultarHash(caracteres, derivador);
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return coincide;
    }

    private boolean consultarHash(char[] contrasena, DerivadorContrasenas derivador)
            throws SQLException, GeneralSecurityException {
        boolean coincide = false;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT sal_contrasena,hash_contrasena,iteraciones_pbkdf2,version_derivacion_contrasena "
                + "FROM usuarios WHERE id=? FOR UPDATE")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    coincide = comprobarHash(filas, contrasena, derivador);
                }
            }
        }
        return coincide;
    }

    private boolean comprobarHash(ResultSet filas, char[] contrasena, DerivadorContrasenas derivador)
            throws SQLException, GeneralSecurityException {
        int iteraciones = filas.getInt("iteraciones_pbkdf2");
        int version = filas.getInt("version_derivacion_contrasena");
        if (!derivador.esConfiguracionValida(version, iteraciones)) {
            throw new GeneralSecurityException("Politica de derivacion almacenada invalida");
        }
        byte[] sal = filas.getBytes("sal_contrasena");
        byte[] hashAlmacenado = filas.getBytes("hash_contrasena");
        boolean coincide = false;
        try {
            ResultadoOperacion<byte[]> hash = derivador.derivar(contrasena, sal, iteraciones);
            if (hash.esAceptado()) {
                byte[] hashCalculado = hash.obtenerValor();
                try {
                    coincide = derivador.coincideHash(hashCalculado, hashAlmacenado);
                } finally {
                    Arrays.fill(hashCalculado, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(sal, (byte) 0);
            Arrays.fill(hashAlmacenado, (byte) 0);
        }
        return coincide;
    }

    /** Consume el codigo; solo consulta semilla e intervalo de la cuenta bloqueada. No consume el intervalo. */
    ResultadoOperacion<Long> verificarCodigoTotp(CredencialLecturaUnica codigo, CifradoReposo cifrado, long instante)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<char[]> lectura = codigo.consumir();
        ResultadoOperacion<Long> intervalo = ResultadoOperacion.rechazado();
        if (lectura.esAceptado()) {
            char[] caracteres = lectura.obtenerValor();
            try {
                exigirTransaccion(conexion);
                intervalo = consultarSemilla(caracteres, cifrado, instante);
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return intervalo;
    }

    private ResultadoOperacion<Long> consultarSemilla(char[] codigo, CifradoReposo cifrado, long instante)
            throws SQLException, GeneralSecurityException {
        ResultadoOperacion<Long> intervalo = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT semilla_totp_cifrada,ultimo_intervalo_totp_aceptado FROM usuarios WHERE id=? FOR UPDATE")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    intervalo = descifrarYVerificar(filas, codigo, cifrado, instante);
                }
            }
        }
        return intervalo;
    }

    // Cuatro parametros: fila JDBC, codigo, cifrador e instante; evita un contenedor artificial de secretos.
    private ResultadoOperacion<Long> descifrarYVerificar(ResultSet filas, char[] codigo, CifradoReposo cifrado,
            long instante) throws SQLException, GeneralSecurityException {
        long ultimoIntervalo = filas.getLong("ultimo_intervalo_totp_aceptado");
        if (filas.wasNull()) {
            ultimoIntervalo = -1;
        }
        byte[] sobre = filas.getBytes("semilla_totp_cifrada");
        ResultadoOperacion<Long> intervalo = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
        try {
            ResultadoOperacion<byte[]> semilla = cifrado.descifrar(CampoCifrado.SEMILLA_TOTP,
                    identificadorUsuario, sobre);
            if (semilla.esAceptado()) {
                byte[] contenidoClaro = semilla.obtenerValor();
                try {
                    Clock reloj = Clock.fixed(Instant.ofEpochSecond(instante), ZoneOffset.UTC);
                    intervalo = new VerificadorTotp(reloj).verificar(contenidoClaro, codigo, ultimoIntervalo);
                } finally {
                    Arrays.fill(contenidoClaro, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(sobre, (byte) 0);
        }
        return intervalo;
    }

    // Lectura sin bloqueo: el llamador debe bloquear al usuario y releer la verificacion antes de usarla.
    static ResultadoOperacion<UUID> buscarUsuarioPorVerificacion(Connection conexion, String identificador)
            throws SQLException {
        exigirTransaccion(conexion);
        ResultadoOperacion<UUID> usuario = ResultadoOperacion.rechazado();
        if (VerificacionMfaAcceso.esIdentificadorValido(identificador)) {
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT usuario_id FROM verificaciones_mfa_acceso WHERE id=?")) {
                consulta.setString(1, identificador);
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next()) {
                        usuario = ResultadoOperacion.aceptado(UUID.fromString(filas.getString(1)));
                    }
                }
            }
        }
        return usuario;
    }

    ControlIntentosAcceso consultarControl(long instante) throws SQLException {
        exigirTransaccion(conexion);
        ResultadoOperacion<ControlIntentosAcceso> encontrado = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT inicio_ventana_utc,intentos_contrasena_fallidos,intentos_mfa_fallidos "
                + "FROM control_intentos_acceso WHERE usuario_id=? FOR UPDATE")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    encontrado = ResultadoOperacion.aceptado(
                            new ControlIntentosAcceso(filas.getLong(1), filas.getInt(2), filas.getInt(3)));
                }
            }
        }
        ControlIntentosAcceso control;
        if (encontrado.esAceptado()) {
            control = encontrado.obtenerValor();
        } else {
            control = insertarControl(instante);
        }
        ControlIntentosAcceso controlVigente = control.actualizarVentana(instante);
        if (controlVigente != control) {
            guardarControl(controlVigente);
        }
        return controlVigente;
    }

    private ControlIntentosAcceso insertarControl(long instante) throws SQLException {
        ControlIntentosAcceso control = new ControlIntentosAcceso(instante, 0, 0);
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO control_intentos_acceso(usuario_id,inicio_ventana_utc) VALUES (?,?)")) {
            insercion.setString(1, identificadorUsuario.toString());
            insercion.setLong(2, instante);
            exigirUnaFila(insercion.executeUpdate());
        }
        return control;
    }

    private void guardarControl(ControlIntentosAcceso control) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE control_intentos_acceso SET inicio_ventana_utc=?,intentos_contrasena_fallidos=?,"
                + "intentos_mfa_fallidos=? WHERE usuario_id=?")) {
            actualizacion.setLong(1, control.obtenerInicioVentana());
            actualizacion.setInt(2, control.obtenerFallosContrasena());
            actualizacion.setInt(3, control.obtenerFallosMfa());
            actualizacion.setString(4, identificadorUsuario.toString());
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    boolean registrarFalloContrasena(long instante) throws SQLException {
        ControlIntentosAcceso control = consultarControl(instante);
        boolean registrado = control.admiteContrasena(instante);
        if (registrado) {
            guardarControl(control.registrarFalloContrasena());
        }
        return registrado;
    }

    /** Solo invocar tras verificar la contrasena. Reutiliza una verificacion vigente para limitar su creacion. */
    ResultadoOperacion<VerificacionMfaAcceso> iniciarVerificacion(long instante) throws SQLException {
        ControlIntentosAcceso control = consultarControl(instante);
        ResultadoOperacion<VerificacionMfaAcceso> verificacion = ResultadoOperacion.rechazado();
        if (control.admiteContrasena(instante) && control.admiteMfa(instante)) {
            ResultadoOperacion<VerificacionMfaAcceso> ultima = consultarUltimaVerificacion();
            if (ultima.esAceptado()) {
                VerificacionMfaAcceso almacenada = ultima.obtenerValor();
                if (almacenada.admiteCodigo(instante)) {
                    verificacion = ultima;
                } else if (instante > almacenada.obtenerCreadaUtc()) {
                    verificacion = crearVerificacion(instante);
                }
            } else {
                verificacion = crearVerificacion(instante);
            }
        }
        return verificacion;
    }

    private ResultadoOperacion<VerificacionMfaAcceso> crearVerificacion(long instante) throws SQLException {
        VerificacionMfaAcceso nueva = VerificacionMfaAcceso.crear(identificadorUsuario, instante, generadorSeguro);
        insertarVerificacion(nueva);
        return ResultadoOperacion.aceptado(nueva);
    }

    private ResultadoOperacion<VerificacionMfaAcceso> consultarUltimaVerificacion() throws SQLException {
        ResultadoOperacion<VerificacionMfaAcceso> verificacion = ResultadoOperacion.rechazado();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id,creada_utc,vence_utc,intentos_fallidos,completada_utc FROM verificaciones_mfa_acceso "
                + "WHERE usuario_id=? ORDER BY creada_utc DESC,id DESC LIMIT 1 FOR UPDATE")) {
            consulta.setString(1, identificadorUsuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    verificacion = ResultadoOperacion.aceptado(leerVerificacion(filas));
                }
            }
        }
        return verificacion;
    }

    private void insertarVerificacion(VerificacionMfaAcceso verificacion) throws SQLException {
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO verificaciones_mfa_acceso(id,usuario_id,creada_utc,vence_utc) VALUES (?,?,?,?)")) {
            insercion.setString(1, verificacion.obtenerIdentificador());
            insercion.setString(2, identificadorUsuario.toString());
            insercion.setLong(3, verificacion.obtenerCreadaUtc());
            insercion.setLong(4, verificacion.obtenerVenceUtc());
            exigirUnaFila(insercion.executeUpdate());
        }
    }

    ResultadoOperacion<VerificacionMfaAcceso> consultarVerificacion(String identificador, long instante)
            throws SQLException {
        ControlIntentosAcceso control = consultarControl(instante);
        ResultadoOperacion<VerificacionMfaAcceso> verificacion = ResultadoOperacion.rechazado();
        if (control.admiteMfa(instante) && VerificacionMfaAcceso.esIdentificadorValido(identificador)) {
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT id,creada_utc,vence_utc,intentos_fallidos,completada_utc "
                    + "FROM verificaciones_mfa_acceso WHERE id=? AND usuario_id=? FOR UPDATE")) {
                consulta.setString(1, identificador);
                consulta.setString(2, identificadorUsuario.toString());
                try (ResultSet filas = consulta.executeQuery()) {
                    if (filas.next()) {
                        VerificacionMfaAcceso almacenada = leerVerificacion(filas);
                        if (almacenada.admiteCodigo(instante)) {
                            verificacion = ResultadoOperacion.aceptado(almacenada);
                        }
                    }
                }
            }
        }
        return verificacion;
    }

    private VerificacionMfaAcceso leerVerificacion(ResultSet filas) throws SQLException {
        filas.getLong("completada_utc");
        boolean completada = !filas.wasNull();
        return new VerificacionMfaAcceso(filas.getString("id"), identificadorUsuario,
                filas.getLong("creada_utc"), filas.getLong("vence_utc"), filas.getInt("intentos_fallidos"),
                completada);
    }

    boolean registrarFalloMfa(String identificador, long instante) throws SQLException {
        boolean registrado = consultarVerificacion(identificador, instante).esAceptado();
        if (registrado) {
            ControlIntentosAcceso control = consultarControl(instante);
            try (PreparedStatement actualizacion = conexion.prepareStatement(
                    "UPDATE verificaciones_mfa_acceso SET intentos_fallidos=intentos_fallidos+1 "
                    + "WHERE id=? AND usuario_id=?")) {
                actualizacion.setString(1, identificador);
                actualizacion.setString(2, identificadorUsuario.toString());
                exigirUnaFila(actualizacion.executeUpdate());
            }
            guardarControl(control.registrarFalloMfa());
        }
        return registrado;
    }

    /** Comparte la cuota global de MFA; invocar con la cuenta bloqueada. */
    boolean registrarFalloMfaDecision(long instante) throws SQLException {
        ControlIntentosAcceso control = consultarControl(instante);
        boolean registrado = control.admiteMfa(instante);
        if (registrado) {
            guardarControl(control.registrarFalloMfa());
        }
        return registrado;
    }

    /**
     * Solo recibe un intervalo validado por VerificadorTotp, no un valor del cliente.
     * Consumo tentativo: el llamador registra bitacora y confirma juntos, o revierte ambos cambios.
     */
    boolean completarVerificacion(String identificador, long intervaloValidado, long instante) throws SQLException {
        boolean completada = false;
        if (esIntervaloVigente(intervaloValidado, instante)
                && consultarVerificacion(identificador, instante).esAceptado()) {
            completada = consumirIntervaloTotp(intervaloValidado, instante);
            if (completada) {
                marcarCompletada(identificador, instante);
            }
        }
        return completada;
    }

    /** El mismo contador protege login y decision; el llamador conserva la transaccion. */
    boolean consumirIntervaloTotp(long intervaloValidado, long instante) throws SQLException {
        boolean actualizado = false;
        if (esIntervaloVigente(intervaloValidado, instante) && consultarControl(instante).admiteMfa(instante)) {
            actualizado = avanzarIntervalo(intervaloValidado);
        }
        return actualizado;
    }

    private static boolean esIntervaloVigente(long intervaloValidado, long instante) {
        long intervaloActual = instante / VerificadorTotp.SEGUNDOS_INTERVALO;
        return instante >= 0 && intervaloValidado >= Math.max(0, intervaloActual - 1)
                && intervaloValidado <= intervaloActual + 1;
    }

    private boolean avanzarIntervalo(long intervaloValidado) throws SQLException {
        boolean actualizado;
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE usuarios SET ultimo_intervalo_totp_aceptado=? WHERE id=? AND activo=TRUE "
                + "AND (ultimo_intervalo_totp_aceptado IS NULL OR ultimo_intervalo_totp_aceptado<?)")) {
            actualizacion.setLong(1, intervaloValidado);
            actualizacion.setString(2, identificadorUsuario.toString());
            actualizacion.setLong(3, intervaloValidado);
            actualizado = actualizacion.executeUpdate() == 1;
        }
        return actualizado;
    }

    private void marcarCompletada(String identificador, long instante) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE verificaciones_mfa_acceso SET completada_utc=? WHERE id=? AND usuario_id=? "
                + "AND completada_utc IS NULL AND intentos_fallidos<? AND creada_utc<=? AND vence_utc>?")) {
            actualizacion.setLong(1, instante);
            actualizacion.setString(2, identificador);
            actualizacion.setString(3, identificadorUsuario.toString());
            actualizacion.setInt(4, VerificacionMfaAcceso.MAX_FALLOS);
            actualizacion.setLong(5, instante);
            actualizacion.setLong(6, instante);
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    private static void exigirTransaccion(Connection conexion) throws SQLException {
        if (conexion.getAutoCommit()) {
            throw new SQLException("Se requiere una transaccion explicita para el acceso");
        }
    }

    private static void exigirUnaFila(int filas) throws SQLException {
        if (filas != 1) {
            throw new SQLException("Invariante de persistencia de acceso incumplida");
        }
    }
}
