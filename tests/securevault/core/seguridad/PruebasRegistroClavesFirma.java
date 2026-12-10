package securevault.core.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;

public final class PruebasRegistroClavesFirma {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID USUARIO = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final UUID OTRO_USUARIO = UUID.fromString("00000000-0000-4000-8000-000000000003");
    private static final long AHORA = 1800000000L;
    private static KeyPair raiz;
    private static KeyPair operador;
    private static KeyPair ajeno;
    private ClavePublicaFirma clave;
    private byte[] vigente;
    private Path archivoAncla;
    private AnclaClavesFirma ancla;

    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @BeforeClass
    public static void generarClaves() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        raiz = generador.generateKeyPair();
        operador = generador.generateKeyPair();
        ajeno = generador.generateKeyPair();
    }

    @Before
    public void preparar() throws IOException, GeneralSecurityException {
        clave = crearClave(USUARIO, operador, 0);
        archivoAncla = directorio.getRoot().toPath().resolve("ancla.bin");
        ancla = new AnclaClavesFirma(archivoAncla, INSTALACION);
        vigente = firmar(1, Collections.singletonList(clave));
    }

    private ClavePublicaFirma crearClave(UUID usuario, KeyPair par, long revocada) throws GeneralSecurityException {
        ResultadoOperacion<ClavePublicaFirma> resultado = ClavePublicaFirma.crear(usuario, "firma-1",
                par.getPublic().getEncoded(), AHORA - 1, AHORA + 1000, revocada);
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }

    private ManifiestoClavesFirma crearManifiesto(long version, List<ClavePublicaFirma> claves) {
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ManifiestoClavesFirma.crear(INSTALACION, version, claves);
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }

    private byte[] firmar(long version, List<ClavePublicaFirma> claves) throws IOException, GeneralSecurityException {
        ManifiestoClavesFirma manifiesto = crearManifiesto(version, claves);
        return firmarContenido(manifiesto.obtenerBytesCanonicos(), raiz);
    }

    private byte[] firmarContenido(byte[] contenido, KeyPair firmante) throws GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = FirmaDigital.firmar(firmante.getPrivate(), contenido);
        assertTrue(firma.esAceptado());
        return ByteBuffer.allocate(8 + contenido.length + firma.obtenerValor().length)
                .putInt(contenido.length).put(contenido).putInt(firma.obtenerValor().length)
                .put(firma.obtenerValor()).array();
    }

    private RSAPublicKey raizPublica() {
        return (RSAPublicKey) raiz.getPublic();
    }

    private RegistroClavesFirma cargarVigente() throws IOException, GeneralSecurityException {
        assertTrue(ancla.inicializar(raizPublica(), vigente));
        ResultadoOperacion<RegistroClavesFirma> registro = RegistroClavesFirma.cargar(ancla, raizPublica(), vigente);
        assertTrue(registro.esAceptado());
        return registro.obtenerValor();
    }

    @Test
    public void buscarActiva_identidadCorrecta_acepta() throws IOException, GeneralSecurityException {
        RegistroClavesFirma registro = cargarVigente();
        ResultadoOperacion<ClavePublicaFirma> resultado = registro.buscarActiva(USUARIO, "firma-1", AHORA);
        assertTrue(resultado.esAceptado());
        assertArrayEquals(operador.getPublic().getEncoded(), resultado.obtenerValor().obtenerClave().getEncoded());
    }

    @Test
    public void buscarActiva_usuarioAjeno_rechaza() throws IOException, GeneralSecurityException {
        assertFalse(cargarVigente().buscarActiva(OTRO_USUARIO, "firma-1", AHORA).esAceptado());
    }

    @Test
    public void buscarActiva_antesDeVigencia_rechaza() throws IOException, GeneralSecurityException {
        assertFalse(cargarVigente().buscarActiva(USUARIO, "firma-1", AHORA - 2).esAceptado());
    }

    @Test
    public void buscarActiva_claveVencida_rechaza() throws IOException, GeneralSecurityException {
        assertFalse(cargarVigente().buscarActiva(USUARIO, "firma-1", AHORA + 1000).esAceptado());
    }

    @Test
    public void cargar_contenidoManipulado_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] alterado = vigente.clone();
        alterado[20] ^= 1;
        assertFalse(RegistroClavesFirma.cargar(ancla, raizPublica(), alterado).esAceptado());
    }

    @Test
    public void cargar_firmaManipulada_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] alterado = vigente.clone();
        alterado[alterado.length - 1] ^= 1;
        assertFalse(RegistroClavesFirma.cargar(ancla, raizPublica(), alterado).esAceptado());
    }

    @Test
    public void cargar_raizSustituida_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] contenido = crearManifiesto(1, Collections.singletonList(clave)).obtenerBytesCanonicos();
        byte[] falso = firmarContenido(contenido, ajeno);
        assertFalse(RegistroClavesFirma.cargar(ancla, (RSAPublicKey) ajeno.getPublic(), falso).esAceptado());
    }

    @Test
    public void cargar_mismaVersionOtroContenido_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] alterno = firmar(1, Collections.singletonList(crearClave(OTRO_USUARIO, ajeno, 0)));
        assertFalse(RegistroClavesFirma.cargar(ancla, raizPublica(), alterno).esAceptado());
    }

    @Test
    public void cargar_versionNuevaSinInstalar_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] nuevo = firmar(2, Collections.singletonList(clave));
        assertFalse(RegistroClavesFirma.cargar(ancla, raizPublica(), nuevo).esAceptado());
    }

    @Test
    public void actualizar_revocacion_conservaHistoriaYDeniegaFirma() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] nuevo = firmar(2, Collections.singletonList(crearClave(USUARIO, operador, AHORA)));
        assertTrue(ancla.actualizar(raizPublica(), vigente, nuevo));
        AnclaClavesFirma reiniciada = new AnclaClavesFirma(archivoAncla, INSTALACION);
        ResultadoOperacion<RegistroClavesFirma> registro = RegistroClavesFirma.cargar(reiniciada, raizPublica(), nuevo);
        assertTrue(registro.esAceptado());
        assertFalse(registro.obtenerValor().buscarActiva(USUARIO, "firma-1", AHORA).esAceptado());
        assertTrue(registro.obtenerValor().buscarHistorica(USUARIO, "firma-1").esAceptado());
    }

    @Test
    public void cargar_retrocesoTrasReinicio_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] nuevo = firmar(2, Collections.singletonList(clave));
        assertTrue(ancla.actualizar(raizPublica(), vigente, nuevo));
        AnclaClavesFirma reiniciada = new AnclaClavesFirma(archivoAncla, INSTALACION);
        assertFalse(RegistroClavesFirma.cargar(reiniciada, raizPublica(), vigente).esAceptado());
    }

    @Test
    public void actualizar_eliminarHistoria_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] nuevo = firmar(2, Collections.<ClavePublicaFirma>emptyList());
        assertFalse(ancla.actualizar(raizPublica(), vigente, nuevo));
        assertTrue(RegistroClavesFirma.cargar(ancla, raizPublica(), vigente).esAceptado());
    }

    @Test
    public void actualizar_sustituirClaveExistente_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] nuevo = firmar(2, Collections.singletonList(crearClave(USUARIO, ajeno, 0)));
        assertFalse(ancla.actualizar(raizPublica(), vigente, nuevo));
    }

    @Test
    public void actualizar_reactivarRevocada_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] revocado = firmar(2, Collections.singletonList(crearClave(USUARIO, operador, AHORA)));
        assertTrue(ancla.actualizar(raizPublica(), vigente, revocado));
        byte[] reactivado = firmar(3, Collections.singletonList(clave));
        assertFalse(ancla.actualizar(raizPublica(), revocado, reactivado));
    }

    @Test
    public void inicializar_anclaExistente_noSobrescribe() throws IOException, GeneralSecurityException {
        cargarVigente();
        assertFalse(ancla.inicializar(raizPublica(), vigente));
    }

    @Test
    public void cargar_anclaAlterada_rechaza() throws IOException, GeneralSecurityException {
        cargarVigente();
        byte[] contenido = Files.readAllBytes(archivoAncla);
        contenido[contenido.length - 1] ^= 1;
        Files.write(archivoAncla, contenido);
        assertFalse(RegistroClavesFirma.cargar(ancla, raizPublica(), vigente).esAceptado());
    }

    @Test(expected = IOException.class)
    public void cargar_anclaAusente_fallaSinRegistro() throws IOException, GeneralSecurityException {
        RegistroClavesFirma.cargar(ancla, raizPublica(), vigente);
    }

    @Test
    public void inicializar_instalacionAjena_rechaza() throws IOException, GeneralSecurityException {
        AnclaClavesFirma distinta = new AnclaClavesFirma(archivoAncla, OTRO_USUARIO);
        assertFalse(distinta.inicializar(raizPublica(), vigente));
    }

    @Test
    public void inicializar_raizReutilizadaComoClaveUsuario_rechaza() throws IOException, GeneralSecurityException {
        byte[] sobre = firmar(1, Collections.singletonList(crearClave(USUARIO, raiz, 0)));
        assertFalse(ancla.inicializar(raizPublica(), sobre));
    }

    @Test
    public void crear_moduloCompartido_rechaza() throws GeneralSecurityException {
        ClavePublicaFirma duplicada = crearClave(OTRO_USUARIO, operador, 0);
        assertFalse(ManifiestoClavesFirma.crear(INSTALACION, 1, Arrays.asList(clave, duplicada)).esAceptado());
    }

    @Test
    public void crear_ordenEntradaDistinto_mismosBytes() throws GeneralSecurityException, IOException {
        ClavePublicaFirma segunda = crearClave(OTRO_USUARIO, ajeno, 0);
        assertArrayEquals(crearManifiesto(1, Arrays.asList(clave, segunda)).obtenerBytesCanonicos(),
                crearManifiesto(1, Arrays.asList(segunda, clave)).obtenerBytesCanonicos());
    }

    @Test
    public void interpretar_truncado_rechaza() throws GeneralSecurityException, IOException {
        byte[] contenido = crearManifiesto(1, Collections.singletonList(clave)).obtenerBytesCanonicos();
        assertFalse(ManifiestoClavesFirma.interpretar(Arrays.copyOf(contenido, contenido.length - 1)).esAceptado());
    }

    @Test
    public void interpretar_bytesSobrantes_rechaza() throws GeneralSecurityException, IOException {
        byte[] contenido = crearManifiesto(1, Collections.singletonList(clave)).obtenerBytesCanonicos();
        assertFalse(ManifiestoClavesFirma.interpretar(Arrays.copyOf(contenido, contenido.length + 1)).esAceptado());
    }

    @Test
    public void interpretar_huellaIncorrecta_rechaza() throws GeneralSecurityException, IOException {
        byte[] contenido = crearManifiesto(1, Collections.singletonList(clave)).obtenerBytesCanonicos();
        contenido[contenido.length - 24 - 1] ^= 1;
        assertFalse(ManifiestoClavesFirma.interpretar(contenido).esAceptado());
    }

    @Test
    public void interpretar_longitudDeclaradaExcesiva_rechaza() throws GeneralSecurityException, IOException {
        byte[] contenido = crearManifiesto(1, Collections.singletonList(clave)).obtenerBytesCanonicos();
        ByteBuffer.wrap(contenido).putInt(10 + 16 + 8 + 4 + 16, Integer.MAX_VALUE);
        assertFalse(ManifiestoClavesFirma.interpretar(contenido).esAceptado());
    }
}
