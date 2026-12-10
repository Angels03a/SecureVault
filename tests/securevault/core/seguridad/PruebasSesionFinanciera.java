package securevault.core.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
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

public final class PruebasSesionFinanciera {
    private static final UUID INSTALACION = UUID.randomUUID();
    private static final UUID ACTOR = UUID.randomUUID();
    private static final long AHORA = 1800000000L;
    private static KeyPair raiz;
    private static KeyPair operador;
    private final Clock reloj = Clock.fixed(Instant.ofEpochSecond(AHORA), ZoneOffset.UTC);
    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @BeforeClass
    public static void generarClaves() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        raiz = generador.generateKeyPair();
        operador = generador.generateKeyPair();
    }

    private static byte[] crearSobre(long version, long revocada) throws IOException, GeneralSecurityException {
        ClavePublicaFirma clave = obtener(ClavePublicaFirma.crear(ACTOR, "operador-1",
                operador.getPublic().getEncoded(), AHORA - 1, AHORA + 1000, revocada));
        byte[] manifiesto = obtener(ManifiestoClavesFirma.crear(INSTALACION, version,
                Collections.singletonList(clave))).obtenerBytesCanonicos();
        byte[] firma = obtener(FirmaDigital.firmar(raiz.getPrivate(), manifiesto));
        return ByteBuffer.allocate(8 + manifiesto.length + firma.length).putInt(manifiesto.length)
                .put(manifiesto).putInt(firma.length).put(firma).array();
    }

    private AnclaClavesFirma crearAncla(byte[] sobre) throws IOException, GeneralSecurityException {
        AnclaClavesFirma ancla = new AnclaClavesFirma(directorio.getRoot().toPath().resolve("ancla.bin"), INSTALACION);
        assertTrue(ancla.inicializar((RSAPublicKey) raiz.getPublic(), sobre));
        return ancla;
    }

    private static RegistroClavesFirma cargar(AnclaClavesFirma ancla, byte[] sobre)
            throws IOException, GeneralSecurityException {
        return obtener(RegistroClavesFirma.cargar(ancla, (RSAPublicKey) raiz.getPublic(), sobre));
    }

    @Test
    public void derivar_mismoRegistro_mismaClave() throws IOException, GeneralSecurityException {
        byte[] sobre = crearSobre(1, 0);
        AnclaClavesFirma ancla = crearAncla(sobre);
        byte[] secreto = new byte[32];
        assertArrayEquals(cargar(ancla, sobre).derivarClaveSesion(secreto),
                cargar(ancla, sobre).derivarClaveSesion(secreto));
    }

    @Test
    public void derivar_manifiestoRevocado_invalidaSesionAnterior() throws IOException, GeneralSecurityException {
        byte[] sobre = crearSobre(1, 0);
        AnclaClavesFirma ancla = crearAncla(sobre);
        RegistroClavesFirma anterior = cargar(ancla, sobre);
        byte[] secreto = new byte[32];
        ServicioTokenSesion tokens = new ServicioTokenSesion(anterior.derivarClaveSesion(secreto), reloj);
        String token = tokens.emitir(ACTOR);
        assertTrue(tokens.validar(token).esAceptado());
        byte[] nuevo = crearSobre(2, AHORA);
        assertTrue(ancla.actualizar((RSAPublicKey) raiz.getPublic(), sobre, nuevo));
        assertFalse(anterior.sigueInstalado());
        ServicioTokenSesion vigentes = new ServicioTokenSesion(cargar(ancla, nuevo).derivarClaveSesion(secreto), reloj);
        assertFalse(vigentes.validar(token).esAceptado());
        assertTrue(vigentes.validar(vigentes.emitir(ACTOR)).esAceptado());
    }

    @Test
    public void derivar_tokenDeModoSinFinanzas_rechaza() throws IOException, GeneralSecurityException {
        byte[] sobre = crearSobre(1, 0);
        byte[] secreto = new byte[32];
        ServicioTokenSesion ordinario = new ServicioTokenSesion(secreto, reloj);
        byte[] derivada = cargar(crearAncla(sobre), sobre).derivarClaveSesion(secreto);
        try {
            ServicioTokenSesion financiero = new ServicioTokenSesion(derivada, reloj);
            String token = ordinario.emitir(ACTOR);
            assertTrue(ordinario.validar(token).esAceptado());
            assertFalse(financiero.validar(token).esAceptado());
        } finally {
            Arrays.fill(derivada, (byte) 0);
        }
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
