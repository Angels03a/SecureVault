package securevault.common.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;

public final class PruebasPruebaPosesionClave {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID USUARIO = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final long AHORA = 1800000000L;
    private static KeyPair par;
    private static KeyPair ajeno;
    private ClavePublicaFirma clave;
    private RelojPruebas reloj;
    private PruebaPosesionClave prueba;

    @BeforeClass
    public static void generarClaves() throws GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        par = generador.generateKeyPair();
        ajeno = generador.generateKeyPair();
    }

    @Before
    public void preparar() throws GeneralSecurityException, IOException {
        ResultadoOperacion<ClavePublicaFirma> resultado = ClavePublicaFirma.crear(USUARIO, "firma-1",
                par.getPublic().getEncoded(), AHORA - 1, AHORA + 1000, 0);
        assertTrue(resultado.esAceptado());
        clave = resultado.obtenerValor();
        reloj = new RelojPruebas();
        ResultadoOperacion<PruebaPosesionClave> emitida = PruebaPosesionClave.emitir(INSTALACION, clave, reloj);
        assertTrue(emitida.esAceptado());
        prueba = emitida.obtenerValor();
    }

    private byte[] firmar(KeyPair parFirma, byte[] contenido) throws GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = FirmaDigital.firmar(parFirma.getPrivate(), contenido);
        assertTrue(firma.esAceptado());
        return firma.obtenerValor();
    }

    @Test
    public void verificar_privadaCorrespondiente_acepta() throws GeneralSecurityException {
        assertTrue(prueba.verificar(firmar(par, prueba.obtenerReto())));
    }

    @Test
    public void verificar_repeticion_rechaza() throws GeneralSecurityException {
        byte[] firma = firmar(par, prueba.obtenerReto());
        assertTrue(prueba.verificar(firma));
        assertFalse(prueba.verificar(firma));
    }

    @Test
    public void verificar_privadaAjena_rechaza() throws GeneralSecurityException {
        assertFalse(prueba.verificar(firmar(ajeno, prueba.obtenerReto())));
    }

    @Test
    public void verificar_intentoIncorrectoConsume_rechazaSegundoIntento() throws GeneralSecurityException {
        assertFalse(prueba.verificar(firmar(ajeno, prueba.obtenerReto())));
        assertFalse(prueba.verificar(firmar(par, prueba.obtenerReto())));
    }

    @Test
    public void verificar_retoAlterado_rechaza() throws GeneralSecurityException {
        byte[] reto = prueba.obtenerReto();
        reto[reto.length - 1] ^= 1;
        assertFalse(prueba.verificar(firmar(par, reto)));
    }

    @Test
    public void verificar_retoVencido_rechaza() throws GeneralSecurityException {
        reloj.instante = Instant.ofEpochSecond(AHORA + 300);
        assertFalse(prueba.verificar(firmar(par, prueba.obtenerReto())));
    }

    @Test
    public void verificar_relojRetrocede_rechaza() throws GeneralSecurityException {
        reloj.instante = Instant.ofEpochSecond(AHORA - 1);
        assertFalse(prueba.verificar(firmar(par, prueba.obtenerReto())));
    }

    @Test
    public void verificar_otroReto_rechaza() throws GeneralSecurityException, IOException {
        ResultadoOperacion<PruebaPosesionClave> otro = PruebaPosesionClave.emitir(INSTALACION, clave, reloj);
        assertTrue(otro.esAceptado());
        assertFalse(prueba.verificar(firmar(par, otro.obtenerValor().obtenerReto())));
    }

    @Test
    public void corresponde_identidadCompleta_acepta() throws GeneralSecurityException, IOException {
        ResultadoOperacion<ClavePublicaFirma> actual = ClavePublicaFirma.crear(USUARIO, "firma-1",
                par.getPublic().getEncoded(), 1, Long.MAX_VALUE, 0);
        assertTrue(actual.esAceptado());
        ResultadoOperacion<PruebaPosesionClave> emitida = PruebaPosesionClave.emitir(INSTALACION,
                actual.obtenerValor(), Clock.systemUTC());
        assertTrue(emitida.esAceptado());
        assertTrue(PruebaPosesionClave.corresponde(emitida.obtenerValor().obtenerReto(), INSTALACION, USUARIO,
                "firma-1", par.getPublic().getEncoded()));
    }

    @Test
    public void corresponde_usuarioDistinto_rechaza() throws GeneralSecurityException, IOException {
        ResultadoOperacion<ClavePublicaFirma> actual = ClavePublicaFirma.crear(USUARIO, "firma-1",
                par.getPublic().getEncoded(), 1, Long.MAX_VALUE, 0);
        assertTrue(actual.esAceptado());
        ResultadoOperacion<PruebaPosesionClave> emitida = PruebaPosesionClave.emitir(INSTALACION,
                actual.obtenerValor(), Clock.systemUTC());
        assertTrue(emitida.esAceptado());
        assertFalse(PruebaPosesionClave.corresponde(emitida.obtenerValor().obtenerReto(), INSTALACION,
                UUID.randomUUID(), "firma-1", par.getPublic().getEncoded()));
    }

    private static final class RelojPruebas extends Clock {
        private Instant instante = Instant.ofEpochSecond(AHORA);

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zona) {
            return Clock.fixed(instante, zona);
        }

        @Override
        public Instant instant() {
            return instante;
        }
    }
}
