package securevault.core.persistencia;

import java.io.Console;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Properties;
import java.util.HashMap;
import java.util.Map;
import java.util.List;
import java.util.function.Function;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.Monto;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaAuditoria;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.RespuestaConsultaOrden;
import securevault.common.protocolo.PaginaAuditoria;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.core.seguridad.AnclaClavesFirma;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.DerivadorContrasenas;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.ServicioTokenSesion;
import securevault.core.seguridad.VerificadorTotp;

/** Las cuentas sinteticas se desactivan al finalizar; no se borra evidencia ni se usan secretos reales. */
public final class PruebasResolucionOrdenJdbc {
    private static final byte[] CONTENIDO = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
    private static Connection administracion;
    private static KeyPair raiz;
    private static KeyPair claveOperador;
    private static KeyPair claveSupervisor;
    private final UUID supervisor = UUID.randomUUID();
    private final String identificadorClaveOperador = "operador-" + UUID.randomUUID();
    private final UUID orden = UUID.randomUUID();
    private final UUID respaldo = UUID.randomUUID();
    private final byte[] semilla = new byte[20];
    private boolean esProvisionado;
    private ConexionesMysql conexiones;
    private UUID operador;
    private UUID instalacion;
    private Clock reloj;
    private CifradoReposo cifrado;
    private RegistroClavesFirma registro;
    private ServicioTokenSesion tokens;
    private ServicioAccesoRed acceso;
    private RepositorioOrdenesJdbc repositorio;
    private OrdenCanonica original;
    private byte[] firmaOriginal;
    private String tokenSupervisor;
    private Function<byte[], RespuestaTransporte> transporteRed;
    private boolean esIntegracionRed;
    private boolean esOperadorProvisionado;
    private final byte[] semillaOperadorRed = new byte[20];
    private char[] contrasenaOperadorRed = new char[0];
    private char[] contrasenaSupervisorRed = new char[0];
    private String tokenOperadorRed;
    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @BeforeClass
    public static void abrirAdministracion() throws SQLException, GeneralSecurityException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        Console consola = System.console();
        assertNotNull("Ejecutar en consola interactiva", consola);
        char[] contrasena = consola.readPassword("Clave administrativa MySQL SOLO para aprovisionar pruebas: ");
        assertNotNull(contrasena);
        Properties propiedades = ConexionesMysql.propiedades("root");
        try {
            propiedades.setProperty("password", new String(contrasena));
            int puerto = ConfiguracionEntorno.obtenerPuertoObligatorio("SV_DB_PORT");
            administracion = DriverManager.getConnection("jdbc:mysql://127.0.0.1:" + puerto + "/securevault_pruebas",
                    propiedades);
        } finally {
            Arrays.fill(contrasena, '\0');
            propiedades.clear();
        }
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        raiz = generador.generateKeyPair();
        claveOperador = generador.generateKeyPair();
        claveSupervisor = generador.generateKeyPair();
    }

    @AfterClass
    public static void cerrarAdministracion() throws SQLException {
        if (administracion != null) {
            administracion.close();
        }
    }

    @Before
    public void preparar() throws SQLException, IOException, GeneralSecurityException {
        prepararDatos();
        crearOrden();
    }

    private void prepararDatos() throws SQLException, IOException, GeneralSecurityException {
        conexiones = ConexionesMysql.cargar();
        instalacion = UUID.fromString(System.getenv("SV_INSTALLATION_ID"));
        reloj = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        if (esIntegracionRed) {
            reloj = Clock.systemUTC();
        }
        cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        if (esIntegracionRed) {
            operador = UUID.randomUUID();
            contrasenaOperadorRed = aprovisionarCuenta(operador, "OPERADOR", semillaOperadorRed);
            esOperadorProvisionado = true;
        } else {
            operador = consultarOperador();
        }
        contrasenaSupervisorRed = aprovisionarCuenta(supervisor, "SUPERVISOR", semilla);
        esProvisionado = true;
        registro = crearRegistro();
        if (!esIntegracionRed) {
            byte[] clave = new byte[32];
            new SecureRandom().nextBytes(clave);
            try {
                tokens = new ServicioTokenSesion(clave, reloj);
            } finally {
                Arrays.fill(clave, (byte) 0);
            }
            repositorio = new RepositorioOrdenesJdbc(cifrado);
            acceso = crearAcceso(instalacion);
            tokenSupervisor = tokens.emitir(supervisor);
        }
    }

    @After
    public void desactivarSupervisor() throws SQLException {
        try {
            if (esProvisionado) {
                desactivarCuenta(supervisor);
            }
        } finally {
            try {
                if (esOperadorProvisionado) {
                    desactivarCuenta(operador);
                }
            } finally {
                Arrays.fill(semilla, (byte) 0);
                Arrays.fill(semillaOperadorRed, (byte) 0);
                Arrays.fill(contrasenaOperadorRed, '\0');
                Arrays.fill(contrasenaSupervisorRed, '\0');
            }
        }
    }

    private void desactivarCuenta(UUID identidad) throws SQLException {
        try (PreparedStatement cambio = administracion.prepareStatement(
                "UPDATE usuarios SET activo=FALSE WHERE id=?")) {
            cambio.setString(1, identidad.toString());
            assertEquals(1, cambio.executeUpdate());
        }
    }

    private UUID consultarOperador() throws SQLException {
        UUID identidad;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT u.id FROM usuarios u JOIN roles r ON u.rol_id=r.id WHERE u.nombre_usuario='operador_prueba' "
                + "AND u.activo=TRUE AND r.nombre='OPERADOR'" ); ResultSet filas = consulta.executeQuery()) {
            assertTrue(filas.next());
            identidad = UUID.fromString(filas.getString(1));
        }
        return identidad;
    }

    private char[] aprovisionarCuenta(UUID identidad, String rol, byte[] semillaCuenta)
            throws SQLException, GeneralSecurityException {
        SecureRandom generador = new SecureRandom();
        generador.nextBytes(semillaCuenta);
        byte[] sal = new byte[16];
        byte[] hash = new byte[32];
        char[] contrasena = new char[0];
        generador.nextBytes(sal);
        generador.nextBytes(hash);
        if (esIntegracionRed) {
            contrasena = UUID.randomUUID().toString().toCharArray();
            hash = obtener(new DerivadorContrasenas().derivar(contrasena, sal,
                    DerivadorContrasenas.ITERACIONES_PBKDF2));
        }
        byte[] sobre = obtener(cifrado.cifrar(CampoCifrado.SEMILLA_TOTP, identidad, semillaCuenta));
        try (PreparedStatement insercion = administracion.prepareStatement(
                "INSERT INTO usuarios(id,nombre_usuario,rol_id,activo,sal_contrasena,hash_contrasena,"
                + "iteraciones_pbkdf2,version_derivacion_contrasena,semilla_totp_cifrada) "
                + "VALUES (?,?,(SELECT id FROM roles WHERE nombre=?),TRUE,?,?,600000,1,?)")) {
            insercion.setString(1, identidad.toString());
            insercion.setString(2, "prueba_mfa_" + identidad);
            insercion.setString(3, rol);
            insercion.setBytes(4, sal);
            insercion.setBytes(5, hash);
            insercion.setBytes(6, sobre);
            assertEquals(1, insercion.executeUpdate());
        } finally {
            Arrays.fill(hash, (byte) 0);
            Arrays.fill(sobre, (byte) 0);
        }
        return contrasena;
    }

    private RegistroClavesFirma crearRegistro() throws IOException, GeneralSecurityException {
        long ahora = reloj.instant().getEpochSecond();
        ClavePublicaFirma emisor = obtener(ClavePublicaFirma.crear(operador, identificadorClaveOperador,
                claveOperador.getPublic().getEncoded(), ahora - 1, ahora + 1000, 0));
        ClavePublicaFirma autorizador = obtener(ClavePublicaFirma.crear(supervisor, "supervisor-1",
                claveSupervisor.getPublic().getEncoded(), ahora - 1, ahora + 1000, 0));
        byte[] manifiesto = obtener(ManifiestoClavesFirma.crear(instalacion, 1, Arrays.asList(emisor, autorizador)))
                .obtenerBytesCanonicos();
        byte[] firma = obtener(FirmaDigital.firmar(raiz.getPrivate(), manifiesto));
        byte[] sobre = ByteBuffer.allocate(8 + manifiesto.length + firma.length).putInt(manifiesto.length)
                .put(manifiesto).putInt(firma.length).put(firma).array();
        AnclaClavesFirma ancla = new AnclaClavesFirma(directorio.getRoot().toPath().resolve("ancla.bin"), instalacion);
        RSAPublicKey publica = (RSAPublicKey) raiz.getPublic();
        assertTrue(ancla.inicializar(publica, sobre));
        if (esIntegracionRed) {
            Files.write(directorio.getRoot().toPath().resolve("raiz.spki"), publica.getEncoded());
            Files.write(directorio.getRoot().toPath().resolve("registro.bin"), sobre);
        }
        return obtener(RegistroClavesFirma.cargar(ancla, publica, sobre));
    }

    private ServicioAccesoRed crearAcceso(UUID instalacionResolucion) {
        ServicioCreacionOrden creacion = new ServicioCreacionOrden(repositorio, registro, instalacion, reloj);
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(repositorio, registro, instalacion, reloj);
        ServicioResolucionOrden resoluciones = new ServicioResolucionOrden(repositorio, cifrado, registro,
                instalacionResolucion, reloj);
        ServicioAutorizacion autorizacion = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj,
                creacion, consultas, resoluciones, crearAuditoria(null));
        return new ServicioAccesoRed(new ServicioAutenticacion(conexiones, cifrado, instalacion, reloj), tokens,
                autorizacion, registro);
    }

    private void crearOrden() throws IOException, GeneralSecurityException {
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(respaldo.toString(), "application/pdf",
                "archivo.pdf", CONTENIDO));
        original = obtener(OrdenCanonica.crear(orden.toString(), operador.toString(), identificadorClaveOperador,
                obtener(Monto.crear("12.34")), "MXN", "Beneficiario ficticio", "Prueba MFA",
                Collections.singletonList(descriptor)));
        firmaOriginal = obtener(FirmaDigital.firmar(claveOperador.getPrivate(), original.obtenerBytesCanonicos()));
        String tokenOperador = tokenOperadorRed;
        if (!esIntegracionRed) {
            tokenOperador = tokens.emitir(operador);
        }
        try (OrdenFirmada firmada = obtener(OrdenFirmada.crear(original, Collections.singletonList(CONTENIDO),
                firmaOriginal))) {
            byte[] trama = obtener(SolicitudSesion.crearOrden(UUID.randomUUID(), firmada,
                    new CredencialLecturaUnica(tokenOperador.toCharArray())));
            try (RespuestaTransporte respuesta = intercambiar(trama)) {
                assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
                assertEquals(orden, obtener(respuesta.obtenerIdentificadorOrden()));
            }
        }
    }

    private RespuestaTransporte intercambiar(byte[] trama) {
        byte[] respuesta = new byte[0];
        RespuestaTransporte resultado;
        try {
            if (transporteRed != null) {
                resultado = transporteRed.apply(trama);
            } else {
                SolicitudTransporte transporte = obtener(SolicitudTransporte.interpretar(trama));
                respuesta = acceso.responder(transporte, trama);
                resultado = obtener(RespuestaTransporte.interpretar(respuesta, transporte));
            }
        } finally {
            Arrays.fill(trama, (byte) 0);
            Arrays.fill(respuesta, (byte) 0);
        }
        return resultado;
    }

    private RespuestaTransporte solicitarDesafio(DecisionCanonica.Decision decision, String token)
            throws IOException, GeneralSecurityException {
        SolicitudDecision solicitud = obtener(SolicitudDecision.crearDesafio(orden, original.obtenerHash(), decision));
        return intercambiar(obtener(SolicitudSesion.crearDesafio(UUID.randomUUID(), solicitud,
                new CredencialLecturaUnica(token.toCharArray()))));
    }

    private DecisionFirmada firmar(DecisionCanonica.Decision decision) throws IOException, GeneralSecurityException {
        try (RespuestaTransporte respuesta = solicitarDesafio(decision, tokenSupervisor)) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            DesafioDecision desafio = obtener(respuesta.obtenerDesafioDecision());
            DecisionCanonica canonica = obtener(DecisionCanonica.crear(orden.toString(), original.obtenerHash(),
                    firmaOriginal, supervisor.toString(), "supervisor-1", decision, desafio.obtenerSesion().toString(),
                    desafio.obtenerIdentificador(), desafio.obtenerVersion()));
            return obtener(DecisionFirmada.crear(canonica,
                    obtener(FirmaDigital.firmar(claveSupervisor.getPrivate(), canonica.obtenerBytesCanonicos()))));
        }
    }

    // Cuatro campos de una peticion real: identificador, firma y las dos credenciales independientes.
    private CodigoRespuesta resolver(UUID peticion, DecisionFirmada firmada, String token, char[] codigo)
            throws IOException {
        try (RespuestaTransporte respuesta = intercambiar(obtener(SolicitudSesion.crearResolucion(peticion, firmada,
                new CredencialLecturaUnica(token.toCharArray()), new CredencialLecturaUnica(codigo))))) {
            return respuesta.obtenerCodigo();
        }
    }

    private char[] codigoValido() throws GeneralSecurityException {
        return calcularCodigo(semilla);
    }

    private char[] calcularCodigo(byte[] semillaCuenta) throws GeneralSecurityException {
        long intervalo = reloj.instant().getEpochSecond() / VerificadorTotp.SEGUNDOS_INTERVALO;
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(semillaCuenta, "HmacSHA1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(8).putLong(intervalo).array());
        int desplazamiento = digest[digest.length - 1] & 15;
        int valor = (ByteBuffer.wrap(digest).getInt(desplazamiento) & Integer.MAX_VALUE) % 1000000;
        Arrays.fill(digest, (byte) 0);
        char[] codigo = new char[6];
        for (int indice = codigo.length - 1; indice >= 0; indice--) {
            codigo[indice] = (char) ('0' + valor % 10);
            valor /= 10;
        }
        return codigo;
    }

    private char[] codigoIncorrecto() throws GeneralSecurityException {
        char[] codigo = {'0','0','0','0','0','0'};
        VerificadorTotp verificador = new VerificadorTotp(reloj);
        while (verificador.verificar(semilla, codigo, -1).esAceptado()) {
            codigo[5]++;
            assertTrue(codigo[5] <= '9');
        }
        return codigo;
    }

    private int contar(String sql, String identificador) throws SQLException {
        int valor;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setString(1, identificador);
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                valor = filas.getInt(1);
            }
        }
        return valor;
    }

    private void comprobarEstado(String estado, int version, int cantidad) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT estado,version FROM ordenes WHERE id=?")) {
            consulta.setString(1, orden.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                assertEquals(estado, filas.getString(1));
                assertEquals(version, filas.getInt(2));
            }
        }
        assertEquals(cantidad, contar("SELECT COUNT(*) FROM resoluciones_orden WHERE orden_id=?", orden.toString()));
        assertEquals(cantidad, contar("SELECT COUNT(*) FROM idempotencia_financiera WHERE orden_id=? "
                + "AND accion='RESOLVE_ORDER'", orden.toString()));
    }

    @Test
    public void resolver_autorizacionValida_confirmaUnaVez()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        assertEquals(CodigoRespuesta.OK, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("AUTORIZADA", 2, 1);
        assertEquals(1, contar("SELECT COUNT(*) FROM desafios_decision WHERE id=? AND completada_utc IS NOT NULL",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
    }

    @Test
    public void resolver_rechazoFirmado_confirmaEstadoTerminal()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.RECHAZADA);
        assertEquals(CodigoRespuesta.OK, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("RECHAZADA", 2, 1);
    }

    @Test
    public void resolver_reintentoExactoConOtraSesion_noConsumeMfa()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        UUID peticion = UUID.randomUUID();
        assertEquals(CodigoRespuesta.OK, resolver(peticion, firmada, tokenSupervisor, codigoValido()));
        assertEquals(CodigoRespuesta.OK, resolver(peticion, firmada, tokens.emitir(supervisor), codigoIncorrecto()));
        comprobarEstado("AUTORIZADA", 2, 1);
        assertEquals(1, contar("SELECT COUNT(*) FROM bitacora_seguridad WHERE request_id=? AND motivo='ORDEN_RESUELTA'",
                peticion.toString()));
    }

    @Test
    public void resolver_mismaSolicitudOtraFirma_conflicto()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        UUID peticion = UUID.randomUUID();
        assertEquals(CodigoRespuesta.OK, resolver(peticion, firmada, tokenSupervisor, codigoValido()));
        byte[] firma = firmada.copiarFirma();
        firma[0] ^= 1;
        DecisionFirmada alterada = obtener(DecisionFirmada.crear(firmada.obtenerDecision(), firma));
        assertEquals(CodigoRespuesta.CONFLICT, resolver(peticion, alterada, tokenSupervisor, codigoValido()));
        comprobarEstado("AUTORIZADA", 2, 1);
    }

    @Test
    public void resolver_tresFallosMfa_persisteCuotaYBloqueaDesafio()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        for (int intento = 0; intento < 3; intento++) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED,
                    resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoIncorrecto()));
        }
        assertEquals(CodigoRespuesta.FORBIDDEN, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        assertEquals(3, contar("SELECT intentos_fallidos FROM desafios_decision WHERE id=?",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
        assertEquals(3, contar("SELECT intentos_mfa_fallidos FROM control_intentos_acceso WHERE usuario_id=?",
                supervisor.toString()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_otraSesionNoConfirmada_rechaza() throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        assertEquals(CodigoRespuesta.FORBIDDEN,
                resolver(UUID.randomUUID(), firmada, tokens.emitir(supervisor), codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_intervaloConsumidoEnAcceso_rechazaReuso()
            throws SQLException, IOException, GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        try (Connection conexion = conexiones.abrir()) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            AccesoUsuarioJdbc cuenta = obtener(AccesoUsuarioJdbc.bloquearUsuario(conexion, supervisor));
            VerificacionMfaAcceso verificacion = obtener(cuenta.iniciarVerificacion(instante));
            long intervalo = obtener(cuenta.verificarCodigoTotp(new CredencialLecturaUnica(codigoValido()), cifrado,
                    instante));
            assertTrue(cuenta.completarVerificacion(verificacion.obtenerIdentificador(), intervalo, instante));
            conexion.commit();
        }
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        assertEquals(CodigoRespuesta.UNAUTHENTICATED,
                resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_bitacoraInvalida_revierteDecisionYConsumo()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        acceso = crearAcceso(UUID.randomUUID());
        UUID peticion = UUID.randomUUID();
        assertEquals(CodigoRespuesta.UNAVAILABLE, resolver(peticion, firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
        assertEquals(0, contar("SELECT COUNT(*) FROM desafios_decision WHERE id=? AND completada_utc IS NOT NULL",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
        assertEquals(0, contar("SELECT COUNT(*) FROM usuarios WHERE id=? "
                + "AND ultimo_intervalo_totp_aceptado IS NOT NULL",
                supervisor.toString()));
        assertEquals(0, contar("SELECT COUNT(*) FROM bitacora_seguridad WHERE request_id=?", peticion.toString()));
    }

    @Test
    public void solicitarDesafio_operador_rechaza() throws SQLException, IOException, GeneralSecurityException {
        try (RespuestaTransporte respuesta = solicitarDesafio(DecisionCanonica.Decision.AUTORIZADA,
                tokens.emitir(operador))) {
            assertEquals(CodigoRespuesta.FORBIDDEN, respuesta.obtenerCodigo());
        }
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void modificarResolucion_cuentaCore_deniegaUpdate()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        assertEquals(CodigoRespuesta.OK, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        try (Connection conexion = conexiones.abrir(); PreparedStatement cambio = conexion.prepareStatement(
                "UPDATE resoluciones_orden SET resuelta_utc=resuelta_utc+1 WHERE orden_id=?")) {
            conexion.setAutoCommit(false);
            cambio.setString(1, orden.toString());
            try {
                cambio.executeUpdate();
                fail("La cuenta Core no debe actualizar la evidencia");
            } catch (SQLException excepcion) {
                assertTrue(excepcion.getErrorCode() == 1142 || excepcion.getErrorCode() == 1143);
            } finally {
                conexion.rollback();
            }
        }
        comprobarEstado("AUTORIZADA", 2, 1);
    }

    @Test
    public void resolver_retoVencido_rechazaSinConsumir() throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        reloj = Clock.offset(reloj, Duration.ofSeconds(90));
        acceso = crearAcceso(instalacion);
        assertEquals(CodigoRespuesta.FORBIDDEN, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_firmaManipulada_rechazaSinConsumir()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        byte[] firma = firmada.copiarFirma();
        firma[0] ^= 1;
        DecisionFirmada alterada = obtener(DecisionFirmada.crear(firmada.obtenerDecision(), firma));
        assertEquals(CodigoRespuesta.FORBIDDEN, resolver(UUID.randomUUID(), alterada, tokenSupervisor, codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
        assertEquals(0, contar("SELECT COUNT(*) FROM usuarios WHERE id=? "
                + "AND ultimo_intervalo_totp_aceptado IS NOT NULL", supervisor.toString()));
    }

    @Test
    public void resolver_fallosEnDistintosRetos_agotaCuotaGlobal()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada primera = firmar(DecisionCanonica.Decision.AUTORIZADA);
        DecisionFirmada segunda = firmar(DecisionCanonica.Decision.RECHAZADA);
        for (int intento = 0; intento < 3; intento++) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED,
                    resolver(UUID.randomUUID(), primera, tokenSupervisor, codigoIncorrecto()));
        }
        for (int intento = 0; intento < 2; intento++) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED,
                    resolver(UUID.randomUUID(), segunda, tokenSupervisor, codigoIncorrecto()));
        }
        assertEquals(CodigoRespuesta.RATE_LIMITED,
                resolver(UUID.randomUUID(), segunda, tokenSupervisor, codigoValido()));
        assertEquals(5, contar("SELECT intentos_mfa_fallidos FROM control_intentos_acceso WHERE usuario_id=?",
                supervisor.toString()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_falloMfaYBitacoraInvalida_conservaIntentos()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        acceso = crearAcceso(UUID.randomUUID());
        assertEquals(CodigoRespuesta.UNAVAILABLE,
                resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoIncorrecto()));
        assertEquals(1, contar("SELECT intentos_fallidos FROM desafios_decision WHERE id=?",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
        assertEquals(1, contar("SELECT intentos_mfa_fallidos FROM control_intentos_acceso WHERE usuario_id=?",
                supervisor.toString()));
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void resolver_dosPeticionesSimultaneas_confirmaUnaSola()
            throws SQLException, IOException, GeneralSecurityException, InterruptedException,
            ExecutionException, TimeoutException {
        final DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        final CountDownLatch salida = new CountDownLatch(1);
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        try {
            Future<CodigoRespuesta> primera = ejecutor.submit(resolucionConcurrente(firmada, salida));
            Future<CodigoRespuesta> segunda = ejecutor.submit(resolucionConcurrente(firmada, salida));
            salida.countDown();
            CodigoRespuesta codigoPrimera = primera.get(60, TimeUnit.SECONDS);
            CodigoRespuesta codigoSegunda = segunda.get(60, TimeUnit.SECONDS);
            assertTrue((codigoPrimera == CodigoRespuesta.OK && codigoSegunda == CodigoRespuesta.CONFLICT)
                    || (codigoPrimera == CodigoRespuesta.CONFLICT && codigoSegunda == CodigoRespuesta.OK));
            comprobarEstado("AUTORIZADA", 2, 1);
        } finally {
            ejecutor.shutdownNow();
            assertTrue(ejecutor.awaitTermination(60, TimeUnit.SECONDS));
        }
    }

    @Test
    public void auditar_operador_rechazaAunqueAuditoriaEsteHabilitada() {
        try (RespuestaTransporte respuesta = auditar(tokens.emitir(operador), "")) {
            assertEquals(CodigoRespuesta.FORBIDDEN, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_supervisor_rechazaAunqueAuditoriaEsteHabilitada() {
        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.FORBIDDEN, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_rolAuditorVigente_consultaOrdenPendiente() throws SQLException {
        cambiarSupervisorAAuditor();
        comprobarPaginaInicial();
        comprobarEstado("PENDIENTE", 1, 0);
    }

    @Test
    public void auditar_ordenAutorizada_consultaEvidenciaTerminal()
            throws SQLException, IOException, GeneralSecurityException {
        confirmarDecision(DecisionCanonica.Decision.AUTORIZADA);
        cambiarSupervisorAAuditor();
        comprobarPaginaInicial();
        comprobarEstado("AUTORIZADA", 2, 1);
    }

    @Test
    public void auditar_ordenRechazada_consultaEvidenciaTerminal()
            throws SQLException, IOException, GeneralSecurityException {
        confirmarDecision(DecisionCanonica.Decision.RECHAZADA);
        cambiarSupervisorAAuditor();
        comprobarPaginaInicial();
        comprobarEstado("RECHAZADA", 2, 1);
    }

    @Test
    public void auditar_cursorValido_conservaCorteAunqueSeAgregueEvento()
            throws SQLException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        asegurarEventosParaPagina();
        PaginaAuditoria primera = comprobarPaginaInicial();
        assertEquals(ConsultaAuditoria.EVENTOS_POR_PAGINA, primera.obtenerEventos().size());
        assertFalse(primera.obtenerSiguienteCursor().isEmpty());

        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, primera.obtenerSiguienteCursor())) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            PaginaAuditoria siguiente = obtener(respuesta.obtenerPaginaAuditoria());
            assertEquals(primera.obtenerSecuenciaCorte(), siguiente.obtenerSecuenciaCorte());
            assertTrue(siguiente.obtenerSecuenciaVerificada() > primera.obtenerSecuenciaVerificada());
            assertFalse(siguiente.obtenerEventos().isEmpty());
        }
    }

    @Test
    public void auditar_cursorSinMacValido_rechaza() throws SQLException {
        cambiarSupervisorAAuditor();
        String cursor = ConsultaAuditoria.construirCursor(
                ConsultaAuditoria.construirContenidoCursor(26, 25, new byte[32]), new byte[32]);

        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, cursor)) {
            assertEquals(CodigoRespuesta.INVALID_REQUEST, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_cursorDeOtraSesion_rechaza() throws SQLException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        asegurarEventosParaPagina();
        String cursor = comprobarPaginaInicial().obtenerSiguienteCursor();
        assertFalse(cursor.isEmpty());

        try (RespuestaTransporte respuesta = auditar(tokens.emitir(supervisor), cursor)) {
            assertEquals(CodigoRespuesta.INVALID_REQUEST, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_sesionRevocada_rechaza() throws SQLException {
        cambiarSupervisorAAuditor();
        try (RespuestaTransporte cierre = intercambiar(obtener(SolicitudSesion.crearLogout(UUID.randomUUID(),
                new CredencialLecturaUnica(tokenSupervisor.toCharArray()))))) {
            assertEquals(CodigoRespuesta.OK, cierre.obtenerCodigo());
        }
        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_cuentaInactiva_rechaza() throws SQLException {
        cambiarSupervisorAAuditor();
        try (PreparedStatement cambio = administracion.prepareStatement(
                "UPDATE usuarios SET activo=FALSE WHERE id=?")) {
            cambio.setString(1, supervisor.toString());
            assertEquals(1, cambio.executeUpdate());
        }
        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED, respuesta.obtenerCodigo());
        }
    }

    @Test
    public void auditar_hashOrdenAlterado_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE ordenes SET hash_orden=UNHEX(REPEAT('00',32)) WHERE id=?", orden);
    }

    @Test
    public void auditar_firmaOperadorAlterada_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE ordenes SET firma_operador=REPEAT('X',256) WHERE id=?", orden);
    }

    @Test
    public void auditar_respaldoAlterado_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE respaldos SET hash_contenido=UNHEX(REPEAT('00',32)) WHERE id=?", respaldo);
    }

    @Test
    public void auditar_estadoSinResolucion_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE ordenes SET estado='AUTORIZADA',version=2 WHERE id=?", orden);
    }

    @Test
    public void auditar_idempotenciaAlterada_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE idempotencia_financiera SET digest_intencion=UNHEX(REPEAT('00',32)) "
                + "WHERE orden_id=? AND accion='CREATE_ORDER'", orden);
    }

    @Test
    public void auditar_eventoFinancieroAlterado_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("UPDATE bitacora_seguridad SET hash_evento=UNHEX(REPEAT('00',32)) "
                + "WHERE orden_id=? AND accion='CREATE_ORDER' AND resultado='OK'", orden);
    }

    @Test
    public void auditar_eventoFinancieroAusente_rechaza() throws SQLException, IOException, GeneralSecurityException {
        comprobarAlteracion("DELETE FROM bitacora_seguridad WHERE orden_id=? AND accion='CREATE_ORDER' "
                + "AND resultado='OK'", orden);
    }

    @Test
    public void auditar_exitoSinEvidencia_rechaza() throws SQLException, IOException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        administracion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        administracion.setAutoCommit(false);
        try {
            ServicioAuditoria auditoria = crearAuditoria(null);
            assertEquals(CodigoRespuesta.OK, auditarEnTransaccion(auditoria));
            new BitacoraSeguridadJdbc(instalacion).registrar(administracion, new EventoBitacora(
                    reloj.instant().getEpochSecond(), UUID.randomUUID().toString(), operador.toString(),
                    "OPERADOR", "CREATE_ORDER", UUID.randomUUID().toString(), "OK", "INTENCION_CONFIRMADA",
                    new byte[32]));
            assertEquals(CodigoRespuesta.INTEGRITY_FAILURE, auditarEnTransaccion(auditoria));
        } finally {
            administracion.rollback();
            administracion.setAutoCommit(true);
        }
    }

    @Test
    public void auditar_firmaSupervisorAlterada_rechaza() throws SQLException, IOException, GeneralSecurityException {
        confirmarDecision(DecisionCanonica.Decision.AUTORIZADA);
        comprobarAlteracion("UPDATE resoluciones_orden SET firma_supervisor=REPEAT('X',256) WHERE orden_id=?", orden);
    }

    @Test
    public void auditar_resolucionIncongruente_rechaza() throws SQLException, IOException, GeneralSecurityException {
        confirmarDecision(DecisionCanonica.Decision.AUTORIZADA);
        comprobarAlteracion("UPDATE ordenes SET estado='RECHAZADA' WHERE id=?", orden);
    }

    @Test
    public void resolver_anclajeExternoAlterado_revierteDecisionYConsumo()
            throws SQLException, IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(DecisionCanonica.Decision.AUTORIZADA);
        habilitarAnclajePrueba();
        alterarAnclajePrueba();

        assertEquals(CodigoRespuesta.UNAVAILABLE,
                resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
        comprobarEstado("PENDIENTE", 1, 0);
        assertEquals(0, contar("SELECT COUNT(*) FROM desafios_decision WHERE id=? AND completada_utc IS NOT NULL",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
    }

    @Test
    public void auditar_anclajeInvalido_informaEstadoSinExtenderCadena()
            throws SQLException, IOException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        habilitarAnclajePrueba();
        long secuencia = obtenerSecuenciaCabeza();
        alterarAnclajePrueba();

        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertEquals("INVALID", obtener(respuesta.obtenerPaginaAuditoria()).obtenerEstadoAnclaje());
        }
        assertEquals(secuencia, obtenerSecuenciaCabeza());
    }

    @Test
    public void auditar_anclajeValido_informaPrefijoVerificado()
            throws SQLException, IOException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        habilitarAnclajePrueba();

        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertEquals("VALID", obtener(respuesta.obtenerPaginaAuditoria()).obtenerEstadoAnclaje());
        }
    }

    private void habilitarAnclajePrueba() throws SQLException, IOException, GeneralSecurityException {
        Path carpeta = directorio.newFolder("checkpoint").toPath().toRealPath();
        byte[] clave = new byte[32];
        new SecureRandom().nextBytes(clave);
        AnclajeBitacora anclaje;
        try {
            anclaje = new AnclajeBitacora(carpeta, instalacion, "prueba", clave, reloj);
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
        BitacoraSeguridadJdbc bitacora = new BitacoraSeguridadJdbc(instalacion, anclaje);
        try (Connection conexion = conexiones.abrir()) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            try {
                assertTrue(anclaje.inicializar(bitacora.obtenerCabezaVerificada(conexion)));
            } finally {
                conexion.rollback();
            }
        }
        acceso = crearAccesoProtegido(bitacora, anclaje);
    }

    private void alterarAnclajePrueba() throws IOException {
        Path archivo = directorio.getRoot().toPath().resolve("checkpoint").resolve("checkpoint.bin");
        byte[] contenido = Files.readAllBytes(archivo);
        contenido[contenido.length - 1] ^= 1;
        Files.write(archivo, contenido);
    }

    private long obtenerSecuenciaCabeza() throws SQLException {
        long secuencia;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT secuencia FROM cabeza_bitacora WHERE id=1"); ResultSet filas = consulta.executeQuery()) {
            assertTrue(filas.next());
            secuencia = filas.getLong(1);
        }
        return secuencia;
    }

    private ServicioAccesoRed crearAccesoProtegido(BitacoraSeguridadJdbc bitacora, AnclajeBitacora anclaje) {
        ServicioCreacionOrden creacion = new ServicioCreacionOrden(repositorio, registro, bitacora, reloj);
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(repositorio, registro, bitacora, reloj);
        ServicioResolucionOrden resoluciones = new ServicioResolucionOrden(repositorio, cifrado, registro,
                bitacora, reloj);
        ServicioAutorizacion autorizacion = new ServicioAutorizacion(conexiones, tokens, bitacora, reloj,
                creacion, consultas, resoluciones, crearAuditoria(anclaje));
        return new ServicioAccesoRed(new ServicioAutenticacion(conexiones, cifrado, bitacora, reloj), tokens,
                autorizacion, registro);
    }

    private ServicioAuditoria crearAuditoria(AnclajeBitacora anclaje) {
        return new ServicioAuditoria(instalacion, reloj,
                new VerificadorEvidenciaAuditoria(repositorio, cifrado, registro, reloj), anclaje);
    }

    private void confirmarDecision(DecisionCanonica.Decision decision) throws IOException, GeneralSecurityException {
        DecisionFirmada firmada = firmar(decision);
        assertEquals(CodigoRespuesta.OK, resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido()));
    }

    private void cambiarSupervisorAAuditor() throws SQLException {
        try (PreparedStatement cambio = administracion.prepareStatement(
                "UPDATE usuarios SET rol_id=(SELECT id FROM roles WHERE nombre='AUDITOR') WHERE id=?")) {
            cambio.setString(1, supervisor.toString());
            assertEquals(1, cambio.executeUpdate());
        }
    }

    private RespuestaTransporte auditar(String token, String cursor) {
        return intercambiar(obtener(SolicitudSesion.crearAuditoria(UUID.randomUUID(),
                obtener(ConsultaAuditoria.interpretar(cursor)), new CredencialLecturaUnica(token.toCharArray()))));
    }

    private PaginaAuditoria comprobarPaginaInicial() {
        PaginaAuditoria pagina;
        try (RespuestaTransporte respuesta = auditar(tokenSupervisor, "")) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            pagina = obtener(respuesta.obtenerPaginaAuditoria());
            assertEquals("NOT_CONFIGURED", pagina.obtenerEstadoAnclaje());
            assertTrue("VERIFIED_MATHEMATICALLY".equals(pagina.obtenerEstadoFinanciero())
                    || "INDETERMINATE".equals(pagina.obtenerEstadoFinanciero()));
            assertEquals(pagina.obtenerSecuenciaCorte(), pagina.obtenerSecuenciaVerificada());
        }
        return pagina;
    }

    private void asegurarEventosParaPagina() throws SQLException, GeneralSecurityException {
        BitacoraSeguridadJdbc bitacora = new BitacoraSeguridadJdbc(instalacion);
        try (Connection conexion = conexiones.abrir()) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            try {
                long secuencia = bitacora.obtenerCabezaVerificada(conexion).obtenerSecuencia();
                while (secuencia <= ConsultaAuditoria.EVENTOS_POR_PAGINA) {
                    bitacora.registrar(conexion, new EventoBitacora(reloj.instant().getEpochSecond(),
                            UUID.randomUUID().toString(), null, null, "AUDIT", null, "OK", "PRUEBA_PAGINACION", null));
                    secuencia++;
                }
                conexion.commit();
            } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
                conexiones.revertir(conexion, excepcion);
                throw excepcion;
            }
        }
    }

    /** La corrupcion es visible solo en la transaccion administrativa y siempre se revierte. */
    private void comprobarAlteracion(String sentencia, UUID identificador)
            throws SQLException, IOException, GeneralSecurityException {
        cambiarSupervisorAAuditor();
        administracion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        administracion.setAutoCommit(false);
        try {
            ServicioAuditoria auditoria = crearAuditoria(null);
            assertEquals(CodigoRespuesta.OK, auditarEnTransaccion(auditoria));
            try (PreparedStatement cambio = administracion.prepareStatement(sentencia)) {
                cambio.setString(1, identificador.toString());
                assertEquals(1, cambio.executeUpdate());
            }
            assertEquals(CodigoRespuesta.INTEGRITY_FAILURE, auditarEnTransaccion(auditoria));
        } finally {
            administracion.rollback();
            administracion.setAutoCommit(true);
        }
    }

    private CodigoRespuesta auditarEnTransaccion(ServicioAuditoria auditoria)
            throws SQLException, IOException, GeneralSecurityException {
        byte[] trama = obtener(SolicitudSesion.crearAuditoria(UUID.randomUUID(),
                obtener(ConsultaAuditoria.interpretar("")), new CredencialLecturaUnica(tokenSupervisor.toCharArray())));
        CodigoRespuesta codigo;
        try {
            SolicitudTransporte transporte = obtener(SolicitudTransporte.interpretar(trama));
            try (ResultadoAutorizacion resultado = auditoria.procesar(administracion, transporte,
                    obtener(tokens.validar(tokenSupervisor)))) {
                codigo = resultado.obtenerCodigo();
            }
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
        return codigo;
    }

    private Callable<CodigoRespuesta> resolucionConcurrente(final DecisionFirmada firmada,
            final CountDownLatch salida) {
        return new Callable<CodigoRespuesta>() {
            @Override
            public CodigoRespuesta call() throws InterruptedException, IOException, GeneralSecurityException {
                if (!salida.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("No se inicio la prueba concurrente");
                }
                return resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoValido());
            }
        };
    }

    Map<String, String> prepararParaRed() throws IOException, GeneralSecurityException, SQLException {
        esIntegracionRed = true;
        directorio.create();
        prepararDatos();
        Map<String, String> configuracion = new HashMap<>();
        Path ruta = directorio.getRoot().toPath();
        configuracion.put("SV_INSTALLATION_ID", instalacion.toString());
        configuracion.put("SV_FIRMA_RAIZ_SPKI", ruta.resolve("raiz.spki").toString());
        configuracion.put("SV_FIRMA_MANIFIESTO", ruta.resolve("registro.bin").toString());
        configuracion.put("SV_FIRMA_ANCLA", ruta.resolve("ancla.bin").toString());
        configuracion.put("SV_FINANCE_ENABLED", "true");
        configuracion.put("SV_AUDIT_ENABLED", "false");
        configuracion.put("SV_CHECKPOINT_ENABLED", "false");
        byte[] secretoJwt = new byte[32];
        new SecureRandom().nextBytes(secretoJwt);
        try {
            configuracion.put("SV_JWT_KEY_BASE64", Base64.getEncoder().encodeToString(secretoJwt));
            byte[] claveDerivada = registro.derivarClaveSesion(secretoJwt);
            try {
                tokens = new ServicioTokenSesion(claveDerivada, reloj);
            } finally {
                Arrays.fill(claveDerivada, (byte) 0);
            }
        } finally {
            Arrays.fill(secretoJwt, (byte) 0);
        }
        return configuracion;
    }

    void conectarRed(Function<byte[], RespuestaTransporte> transporte) {
        transporteRed = transporte;
    }

    void comprobarFlujoRed(DecisionCanonica.Decision decision)
            throws IOException, GeneralSecurityException, SQLException, InterruptedException {
        tokenOperadorRed = iniciarSesionRed(operador, contrasenaOperadorRed, semillaOperadorRed);
        tokenSupervisor = iniciarSesionRed(supervisor, contrasenaSupervisorRed, semilla);
        crearOrden();
        comprobarEstado("PENDIENTE", 1, 0);
        comprobarListadoRed();
        comprobarEvidenciaRed();
        try (RespuestaTransporte respuesta = consultarRed(obtener(ConsultaOrden.crearDetalle(orden)),
                tokenOperadorRed)) {
            assertEquals(CodigoRespuesta.FORBIDDEN, respuesta.obtenerCodigo());
        }
        esperarSiguienteTotpRed();
        DecisionFirmada firmada = firmar(decision);
        assertEquals(CodigoRespuesta.UNAUTHENTICATED,
                resolver(UUID.randomUUID(), firmada, tokenSupervisor, codigoIncorrecto()));
        comprobarEstado("PENDIENTE", 1, 0);
        UUID peticion = UUID.randomUUID();
        assertEquals(CodigoRespuesta.OK, resolver(peticion, firmada, tokenSupervisor, codigoValido()));
        assertEquals(CodigoRespuesta.OK, resolver(peticion, firmada, tokenSupervisor, codigoIncorrecto()));
        comprobarEstado(decision.name(), 2, 1);
        assertEquals(1, contar("SELECT COUNT(*) FROM bitacora_seguridad WHERE request_id=? AND motivo='ORDEN_RESUELTA'",
                peticion.toString()));
        assertEquals(1, contar("SELECT COUNT(*) FROM desafios_decision WHERE id=? AND completada_utc IS NOT NULL",
                firmada.obtenerDecision().obtenerIdentificadorDesafio()));
        comprobarRevocacionRed();
    }

    private String iniciarSesionRed(UUID usuario, char[] contrasena, byte[] semillaCuenta)
            throws GeneralSecurityException {
        String verificacion;
        try (RespuestaTransporte respuesta = intercambiar(obtener(SolicitudAutenticacion.crearLogin(UUID.randomUUID(),
                "prueba_mfa_" + usuario, new CredencialLecturaUnica(contrasena))))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
            verificacion = obtener(respuesta.obtenerIdentificadorVerificacion());
        } finally {
            Arrays.fill(contrasena, '\0');
        }
        String token;
        try (RespuestaTransporte respuesta = intercambiar(obtener(SolicitudAutenticacion.crearMfa(UUID.randomUUID(),
                verificacion, new CredencialLecturaUnica(calcularCodigo(semillaCuenta)))))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            PerfilSesion perfil = obtener(respuesta.obtenerPerfilSesion());
            assertEquals(usuario, perfil.obtenerUsuario());
            assertEquals(rolEsperado(usuario), perfil.obtenerRol());
            char[] caracteres = obtener(respuesta.consumirTokenSesion());
            try {
                token = new String(caracteres);
                assertEquals(usuario, obtener(tokens.validar(token)).obtenerIdentificadorUsuario());
                assertEquals(obtener(tokens.validar(token)).obtenerVenceUtc(), perfil.obtenerVenceUtc());
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return token;
    }

    private PerfilSesion.Rol rolEsperado(UUID usuario) {
        PerfilSesion.Rol rol = PerfilSesion.Rol.OPERADOR;
        if (usuario.equals(supervisor)) {
            rol = PerfilSesion.Rol.SUPERVISOR;
        }
        return rol;
    }

    private void esperarSiguienteTotpRed() throws SQLException, InterruptedException {
        long intervalo;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT ultimo_intervalo_totp_aceptado FROM usuarios WHERE id=?")) {
            consulta.setString(1, supervisor.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                intervalo = filas.getLong(1);
                assertFalse(filas.wasNull());
            }
        }
        long siguiente = (intervalo + 1) * VerificadorTotp.SEGUNDOS_INTERVALO;
        long espera = siguiente - reloj.instant().getEpochSecond();
        assertTrue("El reloj de la prueba debe avanzar normalmente", espera <= 65);
        if (espera > 0) {
            Thread.sleep((espera + 1) * 1000);
        }
    }

    private RespuestaTransporte consultarRed(ConsultaOrden consulta, String token) {
        return intercambiar(obtener(SolicitudSesion.crearConsulta(UUID.randomUUID(), consulta,
                new CredencialLecturaUnica(token.toCharArray()))));
    }

    private void comprobarListadoRed() {
        boolean encontrada = false;
        String cursor = "";
        for (int indice = 0; indice < 1000 && !encontrada; indice++) {
            try (RespuestaTransporte respuesta = consultarRed(obtener(ConsultaOrden.crearListado(cursor)),
                    tokenSupervisor)) {
                assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
                List<UUID> pagina = obtener(obtener(respuesta.obtenerConsultaOrden()).obtenerPagina());
                encontrada = pagina.contains(orden);
                assertTrue("La orden pendiente debe estar en el listado", encontrada || !pagina.isEmpty());
                if (!pagina.isEmpty()) {
                    cursor = pagina.get(pagina.size() - 1).toString();
                }
            }
        }
        assertTrue("Orden pendiente localizada por red", encontrada);
    }

    private void comprobarEvidenciaRed() throws IOException, GeneralSecurityException {
        OrdenCanonica detalle;
        try (RespuestaTransporte respuesta = consultarRed(obtener(ConsultaOrden.crearDetalle(orden)),
                tokenSupervisor)) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            RespuestaConsultaOrden evidencia = obtener(respuesta.obtenerConsultaOrden());
            detalle = obtener(evidencia.obtenerDetalle());
            assertTrue(Arrays.equals(original.obtenerBytesCanonicos(), detalle.obtenerBytesCanonicos()));
            assertEquals(EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE, obtener(evidencia.obtenerEstadoFirma()));
            assertTrue(FirmaDigital.verificar(claveOperador.getPublic(), detalle.obtenerBytesCanonicos(),
                    obtener(evidencia.copiarFirma())));
        }
        try (RespuestaTransporte respuesta = consultarRed(obtener(ConsultaOrden.crearDescarga(orden, respaldo)),
                tokenSupervisor)) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            RespuestaConsultaOrden descarga = obtener(respuesta.obtenerConsultaOrden());
            assertTrue(descarga.coincideConDetalle(detalle));
            byte[] contenido = obtener(descarga.copiarContenido());
            try {
                assertTrue(Arrays.equals(CONTENIDO, contenido));
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
    }

    private void comprobarRevocacionRed() {
        try (RespuestaTransporte respuesta = intercambiar(obtener(SolicitudSesion.crearLogout(UUID.randomUUID(),
                new CredencialLecturaUnica(tokenSupervisor.toCharArray()))))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
        }
        try (RespuestaTransporte respuesta = consultarRed(obtener(ConsultaOrden.crearListado("")), tokenSupervisor)) {
            assertEquals(CodigoRespuesta.UNAUTHENTICATED, respuesta.obtenerCodigo());
        }
        try (RespuestaTransporte respuesta = intercambiar(obtener(SolicitudSesion.crearLogout(UUID.randomUUID(),
                new CredencialLecturaUnica(tokenOperadorRed.toCharArray()))))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
        }
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
