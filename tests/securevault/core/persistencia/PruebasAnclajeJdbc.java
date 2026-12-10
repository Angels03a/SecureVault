package securevault.core.persistencia;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** Solo archivos efimeros y eventos sinteticos en el esquema aislado de pruebas. */
public final class PruebasAnclajeJdbc {
    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();
    private final byte[] clave = new byte[32];
    private final Clock reloj = Clock.systemUTC();
    private UUID instalacion;
    private ConexionesMysql conexiones;
    private BitacoraSeguridadJdbc bitacora;
    private AnclajeBitacora anclaje;
    private Path ruta;

    @Before
    public void preparar() throws IOException, SQLException {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        instalacion = UUID.fromString(System.getenv("SV_INSTALLATION_ID"));
        conexiones = ConexionesMysql.cargar();
        conexiones.verificar();
        new SecureRandom().nextBytes(clave);
        ruta = directorio.newFolder().toPath().toRealPath();
        anclaje = new AnclajeBitacora(ruta, instalacion, "prueba", clave, reloj);
        bitacora = new BitacoraSeguridadJdbc(instalacion, anclaje);
    }

    @After
    public void limpiar() {
        Arrays.fill(clave, (byte) 0);
    }

    @Test
    public void registrar_anclaAusente_rechazaSinExtender() throws SQLException, GeneralSecurityException {
        comprobarRechazo(bitacora);
    }

    @Test
    public void registrar_anclaValida_admiteColaNoAnclada()
            throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        try (Connection conexion = abrirTransaccion()) {
            try {
                BitacoraSeguridadJdbc.CabezaBitacora antes = bitacora.obtenerCabezaVerificada(conexion);
                bitacora.registrar(conexion, crearEvento());
                BitacoraSeguridadJdbc.CabezaBitacora despues = bitacora.obtenerCabezaVerificada(conexion);
                AnclajeBitacora.Informe informe = anclaje.verificarYExportar(conexion, despues, false);
                assertEquals(antes.obtenerSecuencia() + 1, despues.obtenerSecuencia());
                assertEquals("TAIL_UNANCHORED", informe.obtenerEstado());
                assertEquals(antes.obtenerSecuencia(), informe.obtenerExportada());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void registrar_macAlterado_rechazaSinExtender() throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        Path vigente = ruta.resolve("checkpoint.bin");
        byte[] contenido = Files.readAllBytes(vigente);
        contenido[contenido.length - 1] ^= 1;
        Files.write(vigente, contenido);
        comprobarRechazo(bitacora);
    }

    @Test
    public void registrar_claveIncorrecta_rechazaSinExtender()
            throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        byte[] otraClave = clave.clone();
        otraClave[0] ^= 1;
        AnclajeBitacora otro = new AnclajeBitacora(ruta, instalacion, "prueba", otraClave, reloj);
        Arrays.fill(otraClave, (byte) 0);
        comprobarRechazo(new BitacoraSeguridadJdbc(instalacion, otro));
    }

    @Test
    public void registrar_instalacionDistinta_rechazaSinExtender()
            throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        AnclajeBitacora otro = new AnclajeBitacora(ruta, UUID.randomUUID(), "prueba", clave, reloj);
        comprobarRechazo(new BitacoraSeguridadJdbc(instalacion, otro));
    }

    @Test
    public void verificarYExportar_retrocesoDeArchivo_rechazaSinReanclar()
            throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        Path vigente = ruta.resolve("checkpoint.bin");
        byte[] anterior = Files.readAllBytes(vigente);
        confirmarEvento();
        assertEquals("TAIL_UNANCHORED", comprobarAnclaje(true));
        byte[] nueva = Files.readAllBytes(vigente);
        assertFalse(Arrays.equals(anterior, nueva));
        Files.write(vigente, anterior);

        assertEquals("INVALID", comprobarAnclaje(true));
        assertArrayEquals(anterior, Files.readAllBytes(vigente));
        comprobarRechazo(bitacora);
    }

    @Test
    public void verificarYExportar_prefijoDistintoAunqueMacValido_rechazaSinReanclar()
            throws SQLException, GeneralSecurityException, IOException {
        confirmarEventoSinAnclaje();
        inicializar();
        Path vigente = ruta.resolve("checkpoint.bin");
        byte[] anterior = Files.readAllBytes(vigente);
        CheckpointBitacora checkpoint = CheckpointBitacora.interpretar(anterior,
                new javax.crypto.spec.SecretKeySpec(clave, "HmacSHA256")).obtenerValor();
        byte[] hash = checkpoint.copiarHash();
        hash[0] ^= 1;
        CheckpointBitacora ajeno = new CheckpointBitacora(instalacion, checkpoint.obtenerSecuencia(), hash,
                reloj.instant().getEpochSecond(), "prueba");
        byte[] contenido = ajeno.codificar(new javax.crypto.spec.SecretKeySpec(clave, "HmacSHA256"));
        String nombre = String.format(java.util.Locale.ROOT, "checkpoint-%019d.bin", checkpoint.obtenerSecuencia());
        Files.write(vigente, contenido);
        Files.write(ruta.resolve(nombre), contenido);

        assertEquals("INVALID", comprobarAnclaje(true));
        assertArrayEquals(contenido, Files.readAllBytes(vigente));
        comprobarRechazo(bitacora);
    }

    @Test
    public void verificarYExportar_reinicioConCheckpointValido_conservaPrefijo()
            throws SQLException, GeneralSecurityException, IOException {
        inicializar();
        anclaje = new AnclajeBitacora(ruta, instalacion, "prueba", clave, reloj);
        assertEquals("VALID", comprobarAnclaje(false));
    }

    private void inicializar() throws SQLException, GeneralSecurityException, IOException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                BitacoraSeguridadJdbc.CabezaBitacora cabeza = bitacora.obtenerCabezaVerificada(conexion);
                assertTrue(anclaje.inicializar(cabeza));
            } finally {
                conexion.rollback();
            }
        }
    }

    private void confirmarEvento() throws SQLException, GeneralSecurityException {
        confirmarEvento(bitacora);
    }

    private void confirmarEventoSinAnclaje() throws SQLException, GeneralSecurityException {
        confirmarEvento(new BitacoraSeguridadJdbc(instalacion));
    }

    private void confirmarEvento(BitacoraSeguridadJdbc bitacoraPrueba) throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                bitacoraPrueba.registrar(conexion, crearEvento());
                conexion.commit();
            } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
                conexiones.revertir(conexion, excepcion);
                throw excepcion;
            }
        }
    }

    private String comprobarAnclaje(boolean esExportable) throws SQLException, GeneralSecurityException, IOException {
        String estado;
        try (Connection conexion = abrirTransaccion()) {
            try {
                estado = anclaje.verificarYExportar(conexion, bitacora.obtenerCabezaVerificada(conexion),
                        esExportable).obtenerEstado();
            } finally {
                conexion.rollback();
            }
        }
        return estado;
    }

    private void comprobarRechazo(BitacoraSeguridadJdbc protegida) throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                BitacoraSeguridadJdbc.CabezaBitacora antes = bitacora.obtenerCabezaVerificada(conexion);
                try {
                    protegida.registrar(conexion, crearEvento());
                    fail("No debe extenderse una cadena con anclaje no verificable");
                } catch (GeneralSecurityException excepcion) {
                    assertEquals("Prefijo externo de bitacora no verificable", excepcion.getMessage());
                }
                BitacoraSeguridadJdbc.CabezaBitacora despues = bitacora.obtenerCabezaVerificada(conexion);
                assertEquals(antes.obtenerSecuencia(), despues.obtenerSecuencia());
                assertArrayEquals(antes.copiarHash(), despues.copiarHash());
            } finally {
                conexion.rollback();
            }
        }
    }

    private Connection abrirTransaccion() throws SQLException {
        Connection conexion = conexiones.abrir();
        try {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
        } catch (SQLException excepcion) {
            try {
                conexion.close();
            } catch (SQLException falloCierre) {
                excepcion.addSuppressed(falloCierre);
            }
            throw excepcion;
        }
        return conexion;
    }

    private EventoBitacora crearEvento() {
        return new EventoBitacora(reloj.instant().getEpochSecond(), UUID.randomUUID().toString(), null, null,
                "AUDIT", null, "OK", "PRUEBA_ANCLAJE", null);
    }
}
