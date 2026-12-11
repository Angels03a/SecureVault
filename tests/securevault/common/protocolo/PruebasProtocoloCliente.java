package securevault.common.protocolo;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.seguridad.FirmaDigital;

public final class PruebasProtocoloCliente {
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static final byte[] PDF = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
    private final UUID usuario = UUID.randomUUID();
    private final SolicitudTransporte mfa = new SolicitudTransporte(UUID.randomUUID(), AccionProtocolo.MFA_VERIFY);

    @Test
    public void interpretar_perfilCompleto_recuperaIdentidadRolYVencimiento() {
        byte[] trama = crearSesion(PerfilSesion.Rol.SUPERVISOR);
        try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(trama, mfa))) {
            PerfilSesion perfil = obtener(respuesta.obtenerPerfilSesion());
            assertEquals(usuario, perfil.obtenerUsuario());
            assertEquals(PerfilSesion.Rol.SUPERVISOR, perfil.obtenerRol());
            assertEquals(1800000000L, perfil.obtenerVenceUtc());
            assertArrayEquals(TOKEN.toCharArray(), obtener(respuesta.consumirTokenSesion()));
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    @Test
    public void interpretar_mfaAnterior_noInventaPerfil() {
        try (RespuestaTransporte respuesta = obtener(RespuestaTransporte.interpretar(
                RespuestaTransporte.crearSesion(mfa, TOKEN), mfa))) {
            assertFalse(respuesta.obtenerPerfilSesion().esAceptado());
        }
    }

    @Test
    public void interpretar_rolDesconocido_rechaza() {
        comprobarRechazo("\"role\":\"SUPERVISOR\"", "\"role\":\"ADMIN\"");
    }

    @Test
    public void interpretar_rolDuplicado_rechaza() {
        comprobarRechazo("\"role\":\"SUPERVISOR\"", "\"role\":\"AUDITOR\",\"role\":\"SUPERVISOR\"");
    }

    @Test
    public void interpretar_perfilParcial_rechaza() {
        comprobarRechazo(",\"role\":\"SUPERVISOR\"", "");
    }

    @Test
    public void interpretar_vencimientoFueraDeRango_rechaza() {
        comprobarRechazo("1800000000", "999999999999");
    }

    @Test
    public void interpretar_perfilNoCorrelacionado_rechaza() {
        assertFalse(RespuestaTransporte.interpretar(crearSesion(PerfilSesion.Rol.AUDITOR),
                new SolicitudTransporte(UUID.randomUUID(), AccionProtocolo.MFA_VERIFY)).esAceptado());
    }

    @Test
    public void crearOrden_unicodeYCaracteresEspeciales_conservaCanonYFirma()
            throws IOException, GeneralSecurityException {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        OrdenCanonica orden = crearCanon(Collections.singletonList(PDF));
        byte[] firma = obtener(FirmaDigital.firmar(par.getPrivate(), orden.obtenerBytesCanonicos()));
        try (OrdenFirmada firmada = obtener(OrdenFirmada.crear(orden, Collections.singletonList(PDF), firma))) {
            char[] token = TOKEN.toCharArray();
            byte[] trama = obtener(SolicitudSesion.crearOrden(UUID.randomUUID(), firmada,
                    new CredencialLecturaUnica(token)));
            try (SolicitudSesion leida = obtener(SolicitudSesion.interpretarCreacionOrden(trama))) {
                OrdenFirmada recibida = obtener(leida.obtenerOrdenFirmada());
                assertArrayEquals(new char[token.length], token);
                assertArrayEquals(orden.obtenerBytesCanonicos(), recibida.obtenerOrden().obtenerBytesCanonicos());
                assertArrayEquals(PDF, obtener(recibida.copiarContenidoRespaldo(0)));
                assertTrue(FirmaDigital.verificar(par.getPublic(), recibida.obtenerOrden().obtenerBytesCanonicos(),
                        obtener(recibida.copiarFirma())));
            } finally {
                Arrays.fill(trama, (byte) 0);
            }
        }
    }

    @Test
    public void crearOrden_tresArchivosEnLimite_conservaContenido() throws GeneralSecurityException {
        byte[] archivo = Arrays.copyOf(PDF, RespaldoCanonico.MAX_BYTES);
        List<byte[]> archivos = Arrays.asList(archivo, archivo, archivo);
        OrdenCanonica orden = crearCanon(archivos);
        try (OrdenFirmada firmada = obtener(OrdenFirmada.crear(orden, archivos, new byte[256]))) {
            byte[] trama = obtener(SolicitudSesion.crearOrden(UUID.randomUUID(), firmada,
                    new CredencialLecturaUnica(TOKEN.toCharArray())));
            try (SolicitudSesion leida = obtener(SolicitudSesion.interpretarCreacionOrden(trama))) {
                assertTrue(trama.length <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE);
                OrdenFirmada recibida = obtener(leida.obtenerOrdenFirmada());
                assertEquals(3, recibida.obtenerCantidadRespaldos());
                assertArrayEquals(archivo, obtener(recibida.copiarContenidoRespaldo(2)));
            } finally {
                Arrays.fill(trama, (byte) 0);
            }
        }
    }

    @Test
    public void crearOrden_tokenInvalido_rechazaYLimpia() throws GeneralSecurityException {
        OrdenCanonica orden = crearCanon(Collections.singletonList(PDF));
        char[] token = "invalido".toCharArray();
        try (OrdenFirmada firmada = obtener(OrdenFirmada.crear(orden, Collections.singletonList(PDF), new byte[256]))) {
            assertFalse(SolicitudSesion.crearOrden(UUID.randomUUID(), firmada, new CredencialLecturaUnica(token))
                    .esAceptado());
            assertArrayEquals(new char[token.length], token);
        }
    }

    @Test
    public void crearOrden_ordenCerrada_rechaza() throws GeneralSecurityException {
        OrdenCanonica orden = crearCanon(Collections.singletonList(PDF));
        OrdenFirmada firmada = obtener(OrdenFirmada.crear(orden, Collections.singletonList(PDF), new byte[256]));
        firmada.close();
        assertFalse(SolicitudSesion.crearOrden(UUID.randomUUID(), firmada,
                new CredencialLecturaUnica(TOKEN.toCharArray())).esAceptado());
    }

    private OrdenCanonica crearCanon(List<byte[]> archivos) throws GeneralSecurityException {
        List<RespaldoCanonico> respaldos = new java.util.ArrayList<RespaldoCanonico>();
        for (byte[] archivo : archivos) {
            respaldos.add(obtener(RespaldoCanonico.crear(UUID.randomUUID().toString(), "application/pdf",
                    "evidencia-á.pdf", archivo)));
        }
        return obtener(OrdenCanonica.crear(UUID.randomUUID().toString(), usuario.toString(), "clave-1",
                obtener(Monto.crear("12.34")), "MXN", "Ángel \"Ejemplo\"", "Descripción \\ y emoji \uD83D\uDE00",
                respaldos));
    }

    private byte[] crearSesion(PerfilSesion.Rol rol) {
        return RespuestaTransporte.crearSesion(mfa, TOKEN, obtener(PerfilSesion.crear(usuario, rol, 1800000000L)));
    }

    private void comprobarRechazo(String anterior, String nueva) {
        String trama = new String(crearSesion(PerfilSesion.Rol.SUPERVISOR), StandardCharsets.US_ASCII);
        assertFalse(RespuestaTransporte.interpretar(trama.replace(anterior, nueva).getBytes(StandardCharsets.US_ASCII),
                mfa).esAceptado());
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
}
