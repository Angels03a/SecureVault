package securevault.core.persistencia;

import java.io.Console;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.core.seguridad.AnclaClavesFirma;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.ServicioTokenSesion;
import securevault.core.seguridad.VerificadorTotp;

/** La cuenta sintetica se desactiva al finalizar; no se borra evidencia financiera ni se usa el TOTP del operador. */
public final class PruebasResolucionOrdenJdbc {
    private static final byte[] CONTENIDO = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
    private static Connection administracion;
    private static KeyPair raiz;
    private static KeyPair claveOperador;
    private static KeyPair claveSupervisor;
    private final UUID supervisor = UUID.randomUUID();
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
        conexiones = ConexionesMysql.cargar();
        instalacion = UUID.fromString(System.getenv("SV_INSTALLATION_ID"));
        reloj = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        operador = consultarOperador();
        aprovisionarSupervisor();
        registro = crearRegistro();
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
        crearOrden();
    }

    @After
    public void desactivarSupervisor() throws SQLException {
        try {
            if (esProvisionado) {
                try (PreparedStatement cambio = administracion.prepareStatement(
                        "UPDATE usuarios SET activo=FALSE WHERE id=?")) {
                    cambio.setString(1, supervisor.toString());
                    assertEquals(1, cambio.executeUpdate());
                }
            }
        } finally {
            Arrays.fill(semilla, (byte) 0);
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

    private void aprovisionarSupervisor() throws SQLException, GeneralSecurityException {
        SecureRandom generador = new SecureRandom();
        generador.nextBytes(semilla);
        byte[] sal = new byte[16];
        byte[] hash = new byte[32];
        generador.nextBytes(sal);
        generador.nextBytes(hash);
        byte[] sobre = obtener(cifrado.cifrar(CampoCifrado.SEMILLA_TOTP, supervisor, semilla));
        try (PreparedStatement insercion = administracion.prepareStatement(
                "INSERT INTO usuarios(id,nombre_usuario,rol_id,activo,sal_contrasena,hash_contrasena,"
                + "iteraciones_pbkdf2,version_derivacion_contrasena,semilla_totp_cifrada) "
                + "VALUES (?,?,(SELECT id FROM roles WHERE nombre='SUPERVISOR'),TRUE,?,?,600000,1,?)")) {
            insercion.setString(1, supervisor.toString());
            insercion.setString(2, "prueba_mfa_" + supervisor);
            insercion.setBytes(3, sal);
            insercion.setBytes(4, hash);
            insercion.setBytes(5, sobre);
            assertEquals(1, insercion.executeUpdate());
            esProvisionado = true;
        } finally {
            Arrays.fill(hash, (byte) 0);
            Arrays.fill(sobre, (byte) 0);
        }
    }

    private RegistroClavesFirma crearRegistro() throws IOException, GeneralSecurityException {
        long ahora = reloj.instant().getEpochSecond();
        ClavePublicaFirma emisor = obtener(ClavePublicaFirma.crear(operador, "operador-1",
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
        return obtener(RegistroClavesFirma.cargar(ancla, publica, sobre));
    }

    private ServicioAccesoRed crearAcceso(UUID instalacionResolucion) {
        ServicioCreacionOrden creacion = new ServicioCreacionOrden(repositorio, registro, instalacion, reloj);
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(repositorio, registro, instalacion, reloj);
        ServicioResolucionOrden resoluciones = new ServicioResolucionOrden(repositorio, cifrado, registro,
                instalacionResolucion, reloj);
        ServicioAutorizacion autorizacion = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj,
                creacion, consultas, resoluciones);
        return new ServicioAccesoRed(new ServicioAutenticacion(conexiones, cifrado, instalacion, reloj), tokens,
                autorizacion, registro);
    }

    private void crearOrden() throws IOException, GeneralSecurityException {
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(respaldo.toString(), "application/pdf",
                "archivo.pdf", CONTENIDO));
        original = obtener(OrdenCanonica.crear(orden.toString(), operador.toString(), "operador-1",
                obtener(Monto.crear("12.34")), "MXN", "Beneficiario ficticio", "Prueba MFA",
                Collections.singletonList(descriptor)));
        firmaOriginal = obtener(FirmaDigital.firmar(claveOperador.getPrivate(), original.obtenerBytesCanonicos()));
        String trama = "{\"version\":1,\"requestId\":\"" + UUID.randomUUID()
                + "\",\"action\":\"CREATE_ORDER\",\"token\":\""
                + tokens.emitir(operador) + "\",\"payload\":{\"orderId\":\"" + orden + "\",\"operatorId\":\"" + operador
                + "\",\"operatorKeyId\":\"operador-1\",\"amount\":\"12.34\",\"currency\":\"MXN\","
                + "\"beneficiary\":\"Beneficiario ficticio\",\"description\":\"Prueba MFA\","
                + "\"attachments\":[{\"attachmentId\":\""
                + respaldo + "\",\"mime\":\"application/pdf\",\"displayName\":\"archivo.pdf\",\"content\":\""
                + Base64.getEncoder().encodeToString(CONTENIDO) + "\"}],\"signature\":\""
                + Base64.getEncoder().encodeToString(firmaOriginal) + "\"}}";
        try (RespuestaTransporte respuesta = intercambiar(trama.getBytes(StandardCharsets.UTF_8))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
        }
    }

    private RespuestaTransporte intercambiar(byte[] trama) {
        byte[] respuesta = new byte[0];
        try {
            SolicitudTransporte transporte = obtener(SolicitudTransporte.interpretar(trama));
            respuesta = acceso.responder(transporte, trama);
            return obtener(RespuestaTransporte.interpretar(respuesta, transporte));
        } finally {
            Arrays.fill(trama, (byte) 0);
            Arrays.fill(respuesta, (byte) 0);
        }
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
        long intervalo = reloj.instant().getEpochSecond() / VerificadorTotp.SEGUNDOS_INTERVALO;
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(semilla, "HmacSHA1"));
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

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
