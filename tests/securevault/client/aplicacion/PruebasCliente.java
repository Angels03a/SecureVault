package securevault.client.aplicacion;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Collections;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.Monto;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.RespuestaConsultaOrden;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.CredencialLecturaUnica;

public final class PruebasCliente {
    private static final String TOKEN = "a.b.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static final String RETO = "1234567890abcdef1234567890abcdef";
    private static final long VENCE = 1800000000L;
    private final UUID usuario = UUID.randomUUID();
    @Rule
    public TemporaryFolder directorio = new TemporaryFolder();

    @Test
    public void transferir_codigoCompleto_conservaCeroInicialYLimpia() {
        try (CodigoVirtual teclado = new CodigoVirtual()) {
            for (char digito : "001234".toCharArray()) {
                teclado.agregar(digito);
            }
            try (CredencialLecturaUnica codigo = obtener(teclado.transferir())) {
                char[] caracteres = obtener(codigo.consumir());
                try {
                    assertArrayEquals("001234".toCharArray(), caracteres);
                    assertEquals(0, teclado.obtenerCantidad());
                    assertFalse(teclado.transferir().esAceptado());
                } finally {
                    Arrays.fill(caracteres, '\0');
                }
            }
        }
    }

    @Test
    public void agregar_limiteAlcanzado_noAceptaMasDigitos() {
        try (CodigoVirtual teclado = new CodigoVirtual()) {
            for (char digito : "1234567".toCharArray()) {
                teclado.agregar(digito);
            }
            assertEquals(6, teclado.obtenerCantidad());
            teclado.borrar();
            assertEquals(5, teclado.obtenerCantidad());
            assertFalse(teclado.transferir().esAceptado());
        }
    }

    @Test
    public void agregar_caracterNoNumerico_noModificaCodigo() {
        try (CodigoVirtual teclado = new CodigoVirtual()) {
            teclado.agregar('X');
            teclado.borrar();
            assertEquals(0, teclado.obtenerCantidad());
        }
    }

    @Test
    public void close_codigoParcial_eliminaEstado() {
        try (CodigoVirtual teclado = new CodigoVirtual()) {
            teclado.agregar('1');
            teclado.close();
            assertEquals(0, teclado.obtenerCantidad());
            assertFalse(teclado.transferir().esAceptado());
        }
    }

    @Test
    public void iniciar_perfilVigente_admiteCopiasDeLecturaUnica() {
        try (SesionCliente sesion = crearSesion(VENCE - 1); RespuestaTransporte respuesta = crearRespuesta(true)) {
            assertTrue(sesion.iniciar(respuesta));
            assertEquals(usuario, obtener(sesion.obtenerPerfil()).obtenerUsuario());
            assertFalse(respuesta.consumirTokenSesion().esAceptado());
            try (CredencialLecturaUnica primera = sesion.copiarToken();
                    CredencialLecturaUnica segunda = sesion.copiarToken()) {
                char[] caracteres = obtener(primera.consumir());
                char[] otra = obtener(segunda.consumir());
                try {
                    assertArrayEquals(TOKEN.toCharArray(), caracteres);
                    assertArrayEquals(caracteres, otra);
                    assertFalse(primera.consumir().esAceptado());
                } finally {
                    Arrays.fill(caracteres, '\0');
                    Arrays.fill(otra, '\0');
                }
            }
        }
    }

    @Test
    public void iniciar_perfilAusente_noConcedeSesion() {
        try (SesionCliente sesion = crearSesion(VENCE - 1); RespuestaTransporte respuesta = crearRespuesta(false)) {
            assertFalse(sesion.iniciar(respuesta));
            assertNull(sesion.copiarToken());
        }
    }

    @Test
    public void iniciar_perfilVencido_noConcedeSesion() {
        try (SesionCliente sesion = crearSesion(VENCE); RespuestaTransporte respuesta = crearRespuesta(true)) {
            assertFalse(sesion.iniciar(respuesta));
            assertFalse(sesion.estaVigente());
        }
    }

    @Test
    public void close_sesionActiva_noEntregaTokenNiPerfil() {
        try (SesionCliente sesion = crearSesion(VENCE - 1); RespuestaTransporte respuesta = crearRespuesta(true)) {
            assertTrue(sesion.iniciar(respuesta));
            sesion.close();
            assertFalse(sesion.estaVigente());
            assertFalse(sesion.obtenerPerfil().esAceptado());
            assertNull(sesion.copiarToken());
        }
    }

    @Test
    public void leerArchivo_archivoAcotado_entregaBytes() throws IOException {
        Path archivo = directorio.newFile("respaldo.pdf").toPath();
        byte[] contenido = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
        Files.write(archivo, contenido);
        assertArrayEquals(contenido, obtener(PreparacionOrden.leerArchivo(archivo)));
    }

    @Test
    public void leerArchivo_excedeLimite_rechaza() throws IOException {
        Path archivo = directorio.newFile("excesivo.pdf").toPath();
        Files.write(archivo, new byte[RespaldoCanonico.MAX_BYTES + 1]);
        assertFalse(PreparacionOrden.leerArchivo(archivo).esAceptado());
    }

    @Test
    public void leerArchivo_archivoVacio_rechaza() throws IOException {
        Path archivo = directorio.newFile("vacio.pdf").toPath();
        assertFalse(PreparacionOrden.leerArchivo(archivo).esAceptado());
    }

    @Test
    public void traducirFinanciera_evidenciaIndeterminada_noDeclaraValidez() {
        assertTrue(EstadosAuditoria.traducirFinanciera("INDETERMINATE").startsWith("INDETERMINADA"));
    }

    @Test
    public void traducirAnclaje_noConfigurado_indicaLimitacion() {
        assertTrue(EstadosAuditoria.traducirAnclaje("NOT_CONFIGURED").startsWith("No configurado"));
    }

    @Test
    public void traducirAnclaje_invalido_indicaAlerta() {
        assertTrue(EstadosAuditoria.traducirAnclaje("INVALID").startsWith("ALERTA"));
    }

    @Test
    public void guardarRespaldo_coincideConManifiesto_guardaContenido() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia();
                DetalleOrden detalle = crearDetalle(evidencia, EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
                RespuestaConsultaOrden descarga = crearDescarga(evidencia)) {
            Path destino = directorio.getRoot().toPath().resolve("verificado.pdf");
            assertTrue(detalle.guardarRespaldo(descarga, destino));
            assertArrayEquals(obtener(evidencia.copiarContenidoRespaldo(0)), Files.readAllBytes(destino));
        }
    }

    @Test(expected = FileAlreadyExistsException.class)
    public void guardarRespaldo_destinoExistente_noSobrescribe() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia();
                DetalleOrden detalle = crearDetalle(evidencia, EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
                RespuestaConsultaOrden descarga = crearDescarga(evidencia)) {
            detalle.guardarRespaldo(descarga, directorio.newFile("existente.pdf").toPath());
        }
    }

    @Test
    public void admiteDecision_firmaIndeterminada_noPermiteResolver() throws IOException, GeneralSecurityException {
        try (OrdenFirmada evidencia = crearEvidencia();
                DetalleOrden detalle = crearDetalle(evidencia, EstadoFirmaConsultada.INDETERMINADA)) {
            assertFalse(detalle.admiteDecision());
        }
    }

    private OrdenFirmada crearEvidencia() throws GeneralSecurityException {
        byte[] contenido = "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII);
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(UUID.randomUUID().toString(),
                "application/pdf", "evidencia.pdf", contenido));
        OrdenCanonica orden = obtener(OrdenCanonica.crear(UUID.randomUUID().toString(), usuario.toString(),
                "clave-1", obtener(Monto.crear("12.34")), "MXN", "Beneficiario", "Descripción",
                Collections.singletonList(descriptor)));
        return obtener(OrdenFirmada.crear(orden, Collections.singletonList(contenido), new byte[256]));
    }

    private DetalleOrden crearDetalle(OrdenFirmada evidencia, EstadoFirmaConsultada estado)
            throws IOException, GeneralSecurityException {
        UUID orden = UUID.fromString(evidencia.obtenerOrden().obtenerIdentificadorOrden());
        SolicitudTransporte solicitud = crearConsulta(obtener(ConsultaOrden.crearDetalle(orden)));
        byte[] respuesta = RespuestaConsultaOrden.codificarDetalle(solicitud, evidencia, estado);
        try (RespuestaConsultaOrden detalle = obtener(RespuestaConsultaOrden.interpretar(respuesta, solicitud))) {
            return obtener(DetalleOrden.copiar(detalle));
        }
    }

    private RespuestaConsultaOrden crearDescarga(OrdenFirmada evidencia) throws GeneralSecurityException {
        UUID orden = UUID.fromString(evidencia.obtenerOrden().obtenerIdentificadorOrden());
        UUID respaldo = UUID.fromString(evidencia.obtenerOrden().obtenerRespaldos().get(0).obtenerIdentificador());
        SolicitudTransporte solicitud = crearConsulta(obtener(ConsultaOrden.crearDescarga(orden, respaldo)));
        byte[] respuesta = RespuestaConsultaOrden.codificarDescarga(solicitud, evidencia,
                EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
        return obtener(RespuestaConsultaOrden.interpretar(respuesta, solicitud));
    }

    private SolicitudTransporte crearConsulta(ConsultaOrden consulta) {
        byte[] trama = obtener(SolicitudSesion.crearConsulta(UUID.randomUUID(), consulta,
                new CredencialLecturaUnica(TOKEN.toCharArray())));
        try {
            return obtener(SolicitudTransporte.interpretar(trama));
        } finally {
            Arrays.fill(trama, (byte) 0);
        }
    }

    private SesionCliente crearSesion(long instante) {
        return new SesionCliente(Clock.fixed(Instant.ofEpochSecond(instante), ZoneOffset.UTC));
    }

    private RespuestaTransporte crearRespuesta(boolean conPerfil) {
        byte[] trama = obtener(SolicitudAutenticacion.crearMfa(UUID.randomUUID(), RETO,
                new CredencialLecturaUnica("123456".toCharArray())));
        byte[] respuesta = null;
        RespuestaTransporte resultado;
        try {
            SolicitudTransporte solicitud = obtener(SolicitudTransporte.interpretar(trama));
            if (conPerfil) {
                PerfilSesion perfil = obtener(PerfilSesion.crear(usuario, PerfilSesion.Rol.OPERADOR, VENCE));
                respuesta = RespuestaTransporte.crearSesion(solicitud, TOKEN, perfil);
            } else {
                respuesta = RespuestaTransporte.crearSesion(solicitud, TOKEN);
            }
            resultado = obtener(RespuestaTransporte.interpretar(respuesta, solicitud));
        } finally {
            Arrays.fill(trama, (byte) 0);
            if (respuesta != null) {
                Arrays.fill(respuesta, (byte) 0);
            }
        }
        return resultado;
    }

    private static <T> T obtener(ResultadoOperacion<T> resultado) {
        assertTrue(resultado.esAceptado());
        return resultado.obtenerValor();
    }
    @Test
    public void validarRespaldo_pdfValido_acepta() throws IOException {
        Path archivo = directorio.newFile("valido.pdf").toPath();
        Files.write(archivo, "%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII));
        assertEquals(ValidacionRespaldo.Estado.VALIDO, ValidacionRespaldo.validar(archivo));
    }

    @Test
    public void validarRespaldo_superaLimite_rechaza() throws IOException {
        Path archivo = directorio.newFile("grande.pdf").toPath();
        Files.write(archivo, new byte[RespaldoCanonico.MAX_BYTES + 1]);
        assertEquals(ValidacionRespaldo.Estado.TAMANO_INVALIDO, ValidacionRespaldo.validar(archivo));
    }

    @Test
    public void validarRespaldo_formatoIncompatible_rechaza() throws IOException {
        Path archivo = directorio.newFile("falso.pdf").toPath();
        Files.write(archivo, "no es PDF".getBytes(StandardCharsets.US_ASCII));
        assertEquals(ValidacionRespaldo.Estado.FORMATO_INVALIDO, ValidacionRespaldo.validar(archivo));
    }

    @Test
    public void validarRespaldo_archivoVacio_rechaza() throws IOException {
        Path archivo = directorio.newFile("vacio.pdf").toPath();
        assertEquals(ValidacionRespaldo.Estado.TAMANO_INVALIDO, ValidacionRespaldo.validar(archivo));
    }

    @Test
    public void presentarFecha_epochUtc_esLegible() {
        assertEquals("01/01/1970 00:00:00", EstadosAuditoria.presentarCampo("time", "0"));
    }

    @Test
    public void validarDescripcion_control_rechaza() {
        assertFalse(OrdenCanonica.esDescripcionValida("texto\ncontrol"));
    }
}
