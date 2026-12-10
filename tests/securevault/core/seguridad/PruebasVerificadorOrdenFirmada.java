package securevault.core.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.UUID;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.common.dominio.EstadoFirmaConsultada;

public final class PruebasVerificadorOrdenFirmada {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID OPERADOR = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final UUID AJENO = UUID.fromString("00000000-0000-4000-8000-000000000003");
    private static final String ORDEN = "00000000-0000-4000-8000-000000000004";
    private static final String ANEXO = "00000000-0000-4000-8000-000000000005";
    private static final String CLAVE = "operador-1";
    private static final long AHORA = 1800000000L;
    private static KeyPair raiz;
    private static KeyPair operador;
    private static KeyPair ajeno;
    private byte[] contenido;
    private IdentidadSesion identidad;
    private Clock reloj;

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
    public void preparar() {
        contenido = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
        identidad = new IdentidadSesion(OPERADOR, UUID.randomUUID(), AHORA + 600);
        reloj = Clock.fixed(Instant.ofEpochSecond(AHORA), ZoneOffset.UTC);
    }

    @Test
    public void verificar_firmaDeTitularActivo_acepta() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            ResultadoOperacion<OrdenFirmada> verificacion = verificador.verificar(identidad, solicitud);
            assertEquals(Estado.ACEPTADO, verificacion.obtenerEstado());
            assertSame("Debe verificarse el mismo conjunto que se conservara", solicitud, verificacion.obtenerValor());
        }
    }

    @Test
    public void verificar_identidadAjena_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        IdentidadSesion identidadAjena = new IdentidadSesion(AJENO, UUID.randomUUID(), AHORA + 600);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidadAjena, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_claveDeOtroTitular_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(AJENO, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_claveDesconocida_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, "clave-ajena", operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_firmaDeClaveAjena_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, ajeno)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_claveRevocada_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, AHORA);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_claveVencida_rechaza() throws IOException, GeneralSecurityException {
        reloj = Clock.fixed(Instant.ofEpochSecond(AHORA + 1000), ZoneOffset.UTC);
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_claveAunNoVigente_rechaza() throws IOException, GeneralSecurityException {
        reloj = Clock.fixed(Instant.ofEpochSecond(AHORA - 2), ZoneOffset.UTC);
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_montoManipulado_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        OrdenCanonica original = crearOrden(OPERADOR, CLAVE, "12.34");
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(operador.getPrivate(), original.obtenerBytesCanonicos()));
        OrdenCanonica alterada = crearOrden(OPERADOR, CLAVE, "12.35");
        try (OrdenFirmada solicitud = obtenerAceptado(OrdenFirmada.crear(alterada,
                Collections.singletonList(contenido), firma))) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_firmaManipulada_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        OrdenCanonica orden = crearOrden(OPERADOR, CLAVE, "12.34");
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(operador.getPrivate(), orden.obtenerBytesCanonicos()));
        firma[firma.length - 1] ^= 1;
        try (OrdenFirmada solicitud = obtenerAceptado(OrdenFirmada.crear(orden,
                Collections.singletonList(contenido), firma))) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_identidadNula_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(Estado.RECHAZADO, verificador.verificar(null, solicitud).obtenerEstado());
        }
    }

    @Test
    public void verificar_solicitudCerrada_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador);
        solicitud.close();
        assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, solicitud).obtenerEstado());
    }

    @Test
    public void verificar_relojInvalido_propagaFallo() throws IOException, GeneralSecurityException {
        reloj = Clock.fixed(Instant.EPOCH, ZoneOffset.UTC);
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada solicitud = crearSolicitud(OPERADOR, CLAVE, operador)) {
            try {
                verificador.verificar(identidad, solicitud);
                fail("Un reloj invalido debe propagar un fallo tecnico");
            } catch (GeneralSecurityException excepcion) {
                assertEquals("Reloj de verificacion de orden invalido", excepcion.getMessage());
            }
        }
    }

    @Test
    public void verificar_solicitudNula_rechaza() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, null).obtenerEstado());
    }

    @Test
    public void verificarConsulta_claveNoRevocada_validaMatematicamente() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE, verificador.verificarConsulta(evidencia));
        }
    }

    @Test
    public void verificarConsulta_claveRevocada_indeterminada() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, AHORA);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(EstadoFirmaConsultada.INDETERMINADA, verificador.verificarConsulta(evidencia));
        }
    }

    @Test
    public void verificarConsulta_claveVencida_soloValidezMatematica() throws IOException, GeneralSecurityException {
        reloj = Clock.fixed(Instant.ofEpochSecond(AHORA + 1000), ZoneOffset.UTC);
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE, verificador.verificarConsulta(evidencia));
            assertEquals(Estado.RECHAZADO, verificador.verificar(identidad, evidencia).obtenerEstado());
        }
    }

    @Test
    public void verificarConsulta_firmaAjena_invalida() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, ajeno)) {
            assertEquals(EstadoFirmaConsultada.INVALIDA, verificador.verificarConsulta(evidencia));
        }
    }

    @Test
    public void verificarConsulta_claveDeOtroTitular_invalida() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(AJENO, 0);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador)) {
            assertEquals(EstadoFirmaConsultada.INVALIDA, verificador.verificarConsulta(evidencia));
        }
    }

    @Test
    public void verificarConsulta_claveDesconocida_invalida() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, "otra-clave", operador)) {
            assertEquals(EstadoFirmaConsultada.INVALIDA, verificador.verificarConsulta(evidencia));
        }
    }

    @Test
    public void verificarConsulta_evidenciaCerrada_invalida() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador);
        evidencia.close();
        assertEquals(EstadoFirmaConsultada.INVALIDA, verificador.verificarConsulta(evidencia));
    }

    @Test
    public void verificarConsulta_anclaAlterada_propagaFallo() throws IOException, GeneralSecurityException {
        VerificadorOrdenFirmada verificador = crearVerificador(OPERADOR, 0);
        Files.write(directorio.getRoot().toPath().resolve("ancla.bin"), new byte[] {0});
        try (OrdenFirmada evidencia = crearSolicitud(OPERADOR, CLAVE, operador)) {
            try {
                verificador.verificarConsulta(evidencia);
                fail("El registro alterado no puede acreditar evidencia");
            } catch (GeneralSecurityException excepcion) {
                assertEquals("Registro de claves cambio; reinicio requerido", excepcion.getMessage());
            }
        }
    }

    private VerificadorOrdenFirmada crearVerificador(UUID titular, long revocada)
            throws IOException, GeneralSecurityException {
        ClavePublicaFirma clave = obtenerAceptado(ClavePublicaFirma.crear(titular, CLAVE,
                operador.getPublic().getEncoded(), AHORA - 1, AHORA + 1000, revocada));
        ManifiestoClavesFirma manifiesto = obtenerAceptado(ManifiestoClavesFirma.crear(INSTALACION, 1,
                Collections.singletonList(clave)));
        byte[] contenidoManifiesto = manifiesto.obtenerBytesCanonicos();
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(raiz.getPrivate(), contenidoManifiesto));
        byte[] sobre = ByteBuffer.allocate(8 + contenidoManifiesto.length + firma.length)
                .putInt(contenidoManifiesto.length).put(contenidoManifiesto).putInt(firma.length).put(firma).array();
        AnclaClavesFirma ancla = new AnclaClavesFirma(directorio.getRoot().toPath().resolve("ancla.bin"), INSTALACION);
        RSAPublicKey raizPublica = (RSAPublicKey) raiz.getPublic();
        assertTrue("La prueba requiere ancla inicializada", ancla.inicializar(raizPublica, sobre));
        RegistroClavesFirma registro = obtenerAceptado(RegistroClavesFirma.cargar(ancla, raizPublica, sobre));
        return new VerificadorOrdenFirmada(registro, reloj);
    }

    private OrdenFirmada crearSolicitud(UUID titular, String clave, KeyPair firmante)
            throws IOException, GeneralSecurityException {
        OrdenCanonica orden = crearOrden(titular, clave, "12.34");
        byte[] firma = obtenerAceptado(FirmaDigital.firmar(firmante.getPrivate(), orden.obtenerBytesCanonicos()));
        return obtenerAceptado(OrdenFirmada.crear(orden, Collections.singletonList(contenido), firma));
    }

    private OrdenCanonica crearOrden(UUID titular, String clave, String monto) throws GeneralSecurityException {
        RespaldoCanonico respaldo = obtenerAceptado(RespaldoCanonico.crear(ANEXO, "application/pdf", "archivo.pdf",
                contenido));
        return obtenerAceptado(OrdenCanonica.crear(ORDEN, titular.toString(), clave,
                obtenerAceptado(Monto.crear(monto)), "MXN", "Beneficiario ficticio", "Prueba",
                Collections.singletonList(respaldo)));
    }

    private static <T> T obtenerAceptado(ResultadoOperacion<T> operacion) {
        assertTrue("La operacion debe ser aceptada", operacion.esAceptado());
        return operacion.obtenerValor();
    }
}
