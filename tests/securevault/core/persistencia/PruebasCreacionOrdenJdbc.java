package securevault.core.persistencia;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.UUID;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.core.seguridad.AnclaClavesFirma;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.ServicioTokenSesion;

/** Conserva las filas confirmadas en el esquema aislado, sin ampliar permisos para borrar evidencia. */
public final class PruebasCreacionOrdenJdbc {
    private static final byte[] CONTENIDO = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
    private static KeyPair raiz;
    private static KeyPair operador;
    private final UUID orden = UUID.randomUUID();
    private final UUID respaldo = UUID.randomUUID();
    private final UUID solicitud = UUID.randomUUID();
    private ConexionesMysql conexiones;
    private UUID actor;
    private UUID instalacion;
    private Clock reloj;
    private ServicioTokenSesion tokens;
    private ServicioCreacionOrden creacion;
    private ServicioAutorizacion autorizacion;
    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @BeforeClass
    public static void generarClaves() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        raiz = generador.generateKeyPair();
        operador = generador.generateKeyPair();
    }

    @Before
    public void preparar() throws SQLException, IOException, GeneralSecurityException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        instalacion = UUID.fromString(System.getenv("SV_INSTALLATION_ID"));
        conexiones = ConexionesMysql.cargar();
        actor = consultarOperador();
        reloj = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        RegistroClavesFirma registro = crearRegistro();
        byte[] derivada = registro.derivarClaveSesion(new byte[32]);
        try {
            tokens = new ServicioTokenSesion(derivada, reloj);
        } finally {
            Arrays.fill(derivada, (byte) 0);
        }
        CifradoReposo cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        creacion = new ServicioCreacionOrden(new RepositorioOrdenesJdbc(cifrado), registro, instalacion, reloj);
        autorizacion = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj, creacion);
    }

    private UUID consultarOperador() throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT u.id,u.activo,r.nombre FROM usuarios u JOIN roles r ON u.rol_id=r.id "
                + "WHERE u.nombre_usuario=?")) {
            consulta.setString(1, "operador_prueba");
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Se requiere operador_prueba existente", filas.next());
                assertTrue(filas.getBoolean("activo"));
                assertEquals("OPERADOR", filas.getString("nombre"));
                return UUID.fromString(filas.getString("id"));
            }
        }
    }

    private RegistroClavesFirma crearRegistro() throws IOException, GeneralSecurityException {
        long ahora = reloj.instant().getEpochSecond();
        ClavePublicaFirma clave = obtener(ClavePublicaFirma.crear(actor, "operador-1",
                operador.getPublic().getEncoded(), ahora - 1, ahora + 1000, 0));
        byte[] manifiesto = obtener(ManifiestoClavesFirma.crear(instalacion, 1,
                Collections.singletonList(clave))).obtenerBytesCanonicos();
        byte[] firma = obtener(FirmaDigital.firmar(raiz.getPrivate(), manifiesto));
        byte[] sobre = ByteBuffer.allocate(8 + manifiesto.length + firma.length).putInt(manifiesto.length)
                .put(manifiesto).putInt(firma.length).put(firma).array();
        AnclaClavesFirma ancla = new AnclaClavesFirma(directorio.getRoot().toPath().resolve("ancla.bin"), instalacion);
        RSAPublicKey publica = (RSAPublicKey) raiz.getPublic();
        assertTrue(ancla.inicializar(publica, sobre));
        return obtener(RegistroClavesFirma.cargar(ancla, publica, sobre));
    }

    private String trama(String monto)
            throws IOException, GeneralSecurityException {
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(respaldo.toString(), "application/pdf",
                "archivo.pdf", CONTENIDO));
        OrdenCanonica canonica = obtener(OrdenCanonica.crear(orden.toString(), actor.toString(), "operador-1",
                obtener(Monto.crear(monto)), "MXN", "Beneficiario ficticio", "Prueba",
                Collections.singletonList(descriptor)));
        byte[] firma = obtener(FirmaDigital.firmar(operador.getPrivate(), canonica.obtenerBytesCanonicos()));
        return "{\"version\":1,\"requestId\":\"" + solicitud + "\",\"action\":\"CREATE_ORDER\",\"token\":\""
                + tokens.emitir(actor) + "\",\"payload\":{\"orderId\":\"" + orden + "\",\"operatorId\":\"" + actor
                + "\",\"operatorKeyId\":\"operador-1\",\"amount\":\"" + monto + "\",\"currency\":\"MXN\","
                + "\"beneficiary\":\"Beneficiario ficticio\",\"description\":\"Prueba\","
                + "\"attachments\":[{\"attachmentId\":\""
                + respaldo + "\",\"mime\":\"application/pdf\",\"displayName\":\"archivo.pdf\",\"content\":\""
                + Base64.getEncoder().encodeToString(CONTENIDO) + "\"}],\"signature\":\""
                + Base64.getEncoder().encodeToString(firma) + "\"}}";
    }

    private SolicitudSesion interpretar(String json) throws GeneralSecurityException {
        byte[] cuerpo = json.getBytes(StandardCharsets.UTF_8);
        try {
            return obtener(SolicitudSesion.interpretarCreacionOrden(cuerpo));
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }

    private CodigoRespuesta procesar(String json) throws GeneralSecurityException {
        try (SolicitudSesion acceso = interpretar(json)) {
            return autorizacion.procesar(acceso);
        }
    }

    @Test
    public void procesar_ordenValida_confirmaUnaVez()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        comprobarFilas(1, 1);
    }

    @Test
    public void procesar_reintentoConOtroToken_noDuplicaOrden()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        comprobarFilas(1, 2);
    }

    @Test
    public void procesar_mismaSolicitudOtraIntencion_conflicto()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        assertEquals(CodigoRespuesta.CONFLICT, procesar(trama("12.35")));
        comprobarFilas(1, 1);
    }

    @Test
    public void procesar_montoManipulado_noPersiste()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(trama("12.34").replace("12.34", "12.35")));
        comprobarFilas(0, 0);
    }

    @Test
    public void procesar_titularAjeno_noPersiste()
            throws SQLException, IOException, GeneralSecurityException {
        String ajena = trama("12.34").replace(actor.toString(), UUID.randomUUID().toString());
        assertEquals(CodigoRespuesta.FORBIDDEN, procesar(ajena));
        comprobarFilas(0, 0);
    }

    @Test
    public void procesar_ordenTentativaRevertida_noPersisteEvidencia()
            throws SQLException, IOException, GeneralSecurityException {
        try (SolicitudSesion acceso = interpretar(trama("12.34")); Connection conexion = conexiones.abrir()) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            try {
                assertTrue(AccesoUsuarioJdbc.bloquearUsuario(conexion, actor).esAceptado());
                assertEquals(CodigoRespuesta.OK, creacion.procesar(conexion, acceso.obtenerTransporte(),
                        obtener(tokens.validar(tokens.emitir(actor))), acceso.obtenerOrdenFirmada()));
            } finally {
                conexion.rollback();
            }
        }
        comprobarFilas(0, 0);
    }

    @Test
    public void procesar_mismaOrdenOtraSolicitud_conflicto()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        String otra = trama("12.34").replace(solicitud.toString(), UUID.randomUUID().toString());
        assertEquals(CodigoRespuesta.CONFLICT, procesar(otra));
        comprobarFilas(1, 1);
    }

    @Test
    public void procesar_respaldoDuplicado_revierteOrdenParcial()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        UUID segundaOrden = UUID.randomUUID();
        UUID segundaSolicitud = UUID.randomUUID();
        String json = tramaConIdentificadores(segundaOrden, segundaSolicitud);
        assertEquals(CodigoRespuesta.CONFLICT, procesar(json));
        assertEquals(0, contar("SELECT COUNT(*) FROM ordenes WHERE id=?", segundaOrden));
        assertEquals(0, contar("SELECT COUNT(*) FROM idempotencia_financiera WHERE request_id=?", segundaSolicitud));
        comprobarFilas(1, 1);
    }

    private String tramaConIdentificadores(UUID segundaOrden, UUID segundaSolicitud)
            throws IOException, GeneralSecurityException {
        String json = trama("12.34");
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(respaldo.toString(), "application/pdf",
                "archivo.pdf", CONTENIDO));
        OrdenCanonica canonica = obtener(OrdenCanonica.crear(segundaOrden.toString(), actor.toString(), "operador-1",
                obtener(Monto.crear("12.34")), "MXN", "Beneficiario ficticio", "Prueba",
                Collections.singletonList(descriptor)));
        byte[] firma = obtener(FirmaDigital.firmar(operador.getPrivate(), canonica.obtenerBytesCanonicos()));
        int inicio = json.indexOf("\"signature\":\"") + "\"signature\":\"".length();
        return (json.substring(0, inicio) + Base64.getEncoder().encodeToString(firma) + "\"}}")
                .replace(orden.toString(), segundaOrden.toString())
                .replace(solicitud.toString(), segundaSolicitud.toString());
    }

    private void comprobarFilas(int esperadas, int eventos) throws SQLException {
        assertEquals(esperadas, contar("SELECT COUNT(*) FROM ordenes WHERE id=?", orden));
        assertEquals(esperadas, contar("SELECT COUNT(*) FROM respaldos WHERE orden_id=?", orden));
        assertEquals(esperadas, contar("SELECT COUNT(*) FROM idempotencia_financiera WHERE request_id=?", solicitud));
        assertEquals(eventos, contar("SELECT COUNT(*) FROM bitacora_seguridad WHERE request_id=? AND resultado='OK'",
                solicitud));
    }

    private int contar(String consultaSql, UUID identificador) throws SQLException {
        try (Connection conexion = conexiones.abrir();
                PreparedStatement consulta = conexion.prepareStatement(consultaSql)) {
            consulta.setString(1, identificador.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                return filas.getInt(1);
            }
        }
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
