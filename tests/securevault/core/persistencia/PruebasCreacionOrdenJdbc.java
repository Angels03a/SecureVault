package securevault.core.persistencia;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.sql.Connection;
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
import java.util.List;
import java.util.UUID;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;
import static org.junit.Assert.assertTrue;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.RespuestaConsultaOrden;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.core.seguridad.AnclaClavesFirma;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.ServicioTokenSesion;
import securevault.core.seguridad.VerificadorOrdenFirmada;
import securevault.common.dominio.EstadoFirmaConsultada;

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
    private RepositorioOrdenesJdbc repositorio;
    private VerificadorOrdenFirmada verificador;
    private ServicioAutorizacion autorizacion;
    private RegistroClavesFirma registro;
    private CifradoReposo cifrado;
    private ServicioAccesoRed accesoRed;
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
        actor = consultarUsuario("operador_prueba", "OPERADOR");
        reloj = Clock.fixed(Instant.now(), ZoneOffset.UTC);
        registro = crearRegistro();
        byte[] derivada = registro.derivarClaveSesion(new byte[32]);
        try {
            tokens = new ServicioTokenSesion(derivada, reloj);
        } finally {
            Arrays.fill(derivada, (byte) 0);
        }
        cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        repositorio = new RepositorioOrdenesJdbc(cifrado);
        verificador = new VerificadorOrdenFirmada(registro, reloj);
        creacion = new ServicioCreacionOrden(repositorio, registro, instalacion, reloj);
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(repositorio, registro, instalacion, reloj);
        autorizacion = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj, creacion, consultas);
        accesoRed = crearAcceso(autorizacion);
    }

    private ServicioAccesoRed crearAcceso(ServicioAutorizacion servicio) {
        return new ServicioAccesoRed(new ServicioAutenticacion(conexiones, cifrado, instalacion, reloj), tokens,
                servicio, registro);
    }

    private UUID consultarUsuario(String nombre, String rol) throws SQLException {
        UUID identificador;
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT u.id,u.activo,r.nombre FROM usuarios u JOIN roles r ON u.rol_id=r.id "
                + "WHERE u.nombre_usuario=?")) {
            consulta.setString(1, nombre);
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("Se requiere la cuenta de pruebas " + nombre, filas.next());
                assertTrue(filas.getBoolean("activo"));
                assertEquals(rol, filas.getString("nombre"));
                identificador = UUID.fromString(filas.getString("id"));
            }
        }
        return identificador;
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

    private String trama(String monto) throws IOException, GeneralSecurityException {
        return trama(monto, CONTENIDO);
    }

    private String trama(String monto, byte[] contenido) throws IOException, GeneralSecurityException {
        RespaldoCanonico descriptor = obtener(RespaldoCanonico.crear(respaldo.toString(), "application/pdf",
                "archivo.pdf", contenido));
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
                + Base64.getEncoder().encodeToString(contenido) + "\"}],\"signature\":\""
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

    @Test
    public void recuperarPendiente_ordenConfirmada_recuperaEvidenciaIntegra()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        // Identidad sintetica para el filtro de recurso; no se afirma RBAC en esta prueba de repositorio.
        try (Connection conexion = abrirTransaccion()) {
            try (OrdenFirmada evidencia = obtener(repositorio.recuperarPendiente(conexion,
                    UUID.randomUUID(), orden))) {
                assertEquals(orden.toString(), evidencia.obtenerOrden().obtenerIdentificadorOrden());
                assertEquals("12.34", evidencia.obtenerOrden().obtenerMontoCanonico());
                assertEquals("Beneficiario ficticio", evidencia.obtenerOrden().obtenerBeneficiario());
                assertEquals("Prueba", evidencia.obtenerOrden().obtenerDescripcion());
                assertEquals(1, evidencia.obtenerCantidadRespaldos());
                assertEquals(respaldo.toString(), evidencia.obtenerOrden().obtenerRespaldos().get(0)
                        .obtenerIdentificador());
                byte[] contenido = obtener(evidencia.copiarContenidoRespaldo(respaldo));
                try {
                    assertArrayEquals(CONTENIDO, contenido);
                } finally {
                    Arrays.fill(contenido, (byte) 0);
                }
                assertEquals(EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE, verificador.verificarConsulta(evidencia));
            } finally {
                conexion.rollback();
            }
        }
        comprobarFilas(1, 1);
    }

    @Test
    public void recuperarPendiente_ordenDelPropioActor_rechaza()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        try (Connection conexion = abrirTransaccion()) {
            try {
                assertEquals(ResultadoOperacion.Estado.RECHAZADO,
                        repositorio.recuperarPendiente(conexion, actor, orden).obtenerEstado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void recuperarPendiente_ordenAusente_rechaza()
            throws SQLException, IOException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                assertEquals(ResultadoOperacion.Estado.RECHAZADO,
                        repositorio.recuperarPendiente(conexion, UUID.randomUUID(), orden).obtenerEstado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void recuperarPendiente_ordenResuelta_rechaza()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        try (Connection conexion = abrirTransaccion()) {
            try {
                marcarResuelta(conexion);
                assertEquals(ResultadoOperacion.Estado.RECHAZADO,
                        repositorio.recuperarPendiente(conexion, UUID.randomUUID(), orden).obtenerEstado());
            } finally {
                conexion.rollback();
            }
        }
    }

    private void marcarResuelta(Connection conexion) throws SQLException {
        // Mutacion deliberada de la fixture, nunca se confirma ni se utiliza como resolucion de negocio.
        try (PreparedStatement cambio = conexion.prepareStatement(
                "UPDATE ordenes SET estado='AUTORIZADA' WHERE id=?")) {
            cambio.setString(1, orden.toString());
            assertEquals(1, cambio.executeUpdate());
        }
    }

    @Test
    public void recuperarPendiente_sobreDeOtroRespaldo_propagaFalloSeguridad()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        try (Connection conexion = abrirTransaccion()) {
            try {
                UUID respaldoAjeno = UUID.randomUUID();
                copiarRespaldoCifrado(conexion, respaldoAjeno);
                // La fila copiada usa el AAD de otro identificador; no debe descifrarse.
                try {
                    ResultadoOperacion<OrdenFirmada> lectura = repositorio.recuperarPendiente(conexion,
                            UUID.randomUUID(), orden);
                    if (lectura.esAceptado()) {
                        lectura.obtenerValor().close();
                    }
                    fail("No debe recuperarse evidencia con un respaldo sustituido");
                } catch (GeneralSecurityException excepcion) {
                    assertEquals("Campo almacenado no autenticado", excepcion.getMessage());
                }
            } finally {
                conexion.rollback();
            }
        }
        comprobarFilas(1, 1);
    }

    private void copiarRespaldoCifrado(Connection conexion, UUID respaldoAjeno) throws SQLException {
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO respaldos (id,orden_id,posicion,nombre_cifrado,mime,contenido_cifrado,hash_contenido) "
                + "SELECT ?,orden_id,1,nombre_cifrado,mime,contenido_cifrado,hash_contenido "
                + "FROM respaldos WHERE id=?")) {
            insercion.setString(1, respaldoAjeno.toString());
            insercion.setString(2, respaldo.toString());
            assertEquals(1, insercion.executeUpdate());
        }
    }

    @Test
    public void listarPendientes_cursorInvalido_rechaza() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                assertEquals(ResultadoOperacion.Estado.RECHAZADO,
                        repositorio.listarPendientes(conexion, UUID.randomUUID(), "no-es-uuid").obtenerEstado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void listarPendientes_cursorMaximo_aceptaPaginaVacia() throws SQLException, GeneralSecurityException {
        try (Connection conexion = abrirTransaccion()) {
            try {
                List<UUID> pagina = obtener(repositorio.listarPendientes(conexion, UUID.randomUUID(),
                        "ffffffff-ffff-ffff-ffff-ffffffffffff"));
                assertTrue(pagina.isEmpty());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void listarPendientes_cursorAnterior_devuelveOrdenYLimite()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        try (Connection conexion = abrirTransaccion()) {
            try {
                List<UUID> pagina = obtener(repositorio.listarPendientes(conexion, UUID.randomUUID(),
                        obtenerCursorAnterior()));
                assertFalse(pagina.isEmpty());
                assertEquals(orden, pagina.get(0));
                assertTrue(pagina.size() <= ConsultaOrden.MAX_ORDENES_PAGINA);
                comprobarOrdenPagina(pagina);
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void listarPendientes_ordenPropia_noIncluyeRecurso()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        try (Connection conexion = abrirTransaccion()) {
            try {
                List<UUID> pagina = obtener(repositorio.listarPendientes(conexion, actor, obtenerCursorAnterior()));
                assertFalse(pagina.contains(orden));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void recuperarPendiente_sinTransaccion_rechazaInfraestructura()
            throws SQLException, IOException, GeneralSecurityException {
        try (Connection conexion = conexiones.abrir()) {
            assertTrue(conexion.getAutoCommit());
            try {
                repositorio.recuperarPendiente(conexion, UUID.randomUUID(), orden);
                fail("La recuperacion debe exigir una transaccion");
            } catch (SQLException excepcion) {
                assertEquals("Persistencia financiera requiere transaccion READ COMMITTED", excepcion.getMessage());
            }
        }
    }

    @Test
    public void responder_supervisorListaPendientes_confirmaYAudita()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        ConsultaOrden consulta = obtener(ConsultaOrden.crearListado(obtenerCursorAnterior()));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, consulta, tokens.emitir(supervisor))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            List<UUID> pagina = obtener(obtener(respuesta.obtenerConsultaOrden()).obtenerPagina());
            assertEquals(orden, pagina.get(0));
            assertTrue(pagina.size() <= ConsultaOrden.MAX_ORDENES_PAGINA);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.OK, "CONSULTA_CONFIRMADA");
    }

    @Test
    public void responder_supervisorPaginaVacia_confirmaSinConfundirAusencia() throws SQLException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        ConsultaOrden consulta = obtener(ConsultaOrden.crearListado("ffffffff-ffff-ffff-ffff-ffffffffffff"));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, consulta, tokens.emitir(supervisor))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            assertTrue(obtener(obtener(respuesta.obtenerConsultaOrden()).obtenerPagina()).isEmpty());
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.OK, "CONSULTA_CONFIRMADA");
    }

    @Test
    public void responder_supervisorDetalle_entregaFirmaOriginalSinContenido()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearDetalle(orden)),
                tokens.emitir(supervisor))) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
            RespuestaConsultaOrden detalle = obtener(respuesta.obtenerConsultaOrden());
            assertEquals(EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE, obtener(detalle.obtenerEstadoFirma()));
            OrdenCanonica canonica = obtener(detalle.obtenerDetalle());
            assertEquals(orden.toString(), canonica.obtenerIdentificadorOrden());
            assertEquals("12.34", canonica.obtenerMontoCanonico());
            comprobarFirmaOriginal(detalle, canonica);
            assertFalse(detalle.copiarContenido().esAceptado());
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.OK, "CONSULTA_CONFIRMADA");
    }

    private static void comprobarFirmaOriginal(RespuestaConsultaOrden detalle, OrdenCanonica canonica)
            throws IOException, GeneralSecurityException {
        byte[] firma = obtener(detalle.copiarFirma());
        byte[] bytesCanonicos = canonica.obtenerBytesCanonicos();
        try {
            assertTrue(FirmaDigital.verificar((RSAPublicKey) operador.getPublic(), bytesCanonicos, firma));
        } finally {
            Arrays.fill(firma, (byte) 0);
            Arrays.fill(bytesCanonicos, (byte) 0);
        }
    }

    @Test
    public void responder_supervisorDescargaMaxima_entregaRespaldoIndividual()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        byte[] contenido = Arrays.copyOf(CONTENIDO, RespaldoCanonico.MAX_BYTES);
        try {
            assertEquals(CodigoRespuesta.OK, procesar(trama("12.34", contenido)));
            UUID peticion = UUID.randomUUID();
            try (RespuestaTransporte respuesta = consultar(peticion,
                    obtener(ConsultaOrden.crearDescarga(orden, respaldo)), tokens.emitir(supervisor))) {
                assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
                RespuestaConsultaOrden descarga = obtener(respuesta.obtenerConsultaOrden());
                assertEquals(respaldo, obtener(descarga.obtenerIdentificadorRespaldo()));
                assertFalse(descarga.obtenerDetalle().esAceptado());
                byte[] recibido = obtener(descarga.copiarContenido());
                try {
                    assertArrayEquals(contenido, recibido);
                } finally {
                    Arrays.fill(recibido, (byte) 0);
                }
            }
            comprobarEventoConsulta(peticion, CodigoRespuesta.OK, "CONSULTA_CONFIRMADA");
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    @Test
    public void responder_operadorListaPendientes_deniegaSinPayload() throws SQLException {
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearListado("")),
                tokens.emitir(actor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.FORBIDDEN);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.FORBIDDEN, "ROL_NO_PERMITIDO");
    }

    @Test
    public void responder_operadorConsultaOrdenPropia_deniegaSinPayload()
            throws SQLException, IOException, GeneralSecurityException {
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearDetalle(orden)),
                tokens.emitir(actor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.FORBIDDEN);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.FORBIDDEN, "ROL_NO_PERMITIDO");
    }

    @Test
    public void responder_supervisorOrdenAusente_deniegaSinPayload() throws SQLException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearDetalle(orden)),
                tokens.emitir(supervisor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.FORBIDDEN);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.FORBIDDEN, "RECURSO_NO_DISPONIBLE");
    }

    @Test
    public void responder_supervisorRespaldoAjeno_deniegaSinPayload()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion,
                obtener(ConsultaOrden.crearDescarga(orden, UUID.randomUUID())), tokens.emitir(supervisor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.FORBIDDEN);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.FORBIDDEN, "RECURSO_NO_DISPONIBLE");
    }

    @Test
    public void responder_supervisorSesionRevocada_deniegaConsulta() throws SQLException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        String token = tokens.emitir(supervisor);
        byte[] logout = obtener(SolicitudSesion.crearLogout(UUID.randomUUID(),
                new CredencialLecturaUnica(token.toCharArray())));
        try (RespuestaTransporte respuesta = intercambiar(logout)) {
            assertEquals(CodigoRespuesta.OK, respuesta.obtenerCodigo());
        }
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearListado("")), token)) {
            comprobarRechazo(respuesta, CodigoRespuesta.UNAUTHENTICATED);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.UNAUTHENTICATED, "SESION_REVOCADA");
    }

    @Test
    public void responder_supervisorTokenExpirado_deniegaConsulta()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        byte[] clave = registro.derivarClaveSesion(new byte[32]);
        try {
            ServicioTokenSesion anterior = new ServicioTokenSesion(clave,
                    Clock.offset(reloj, Duration.ofSeconds(-631)));
            String token = anterior.emitir(supervisor);
            assertTrue(anterior.validar(token).esAceptado());
            UUID peticion = UUID.randomUUID();
            try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearListado("")), token)) {
                comprobarRechazo(respuesta, CodigoRespuesta.UNAUTHENTICATED);
            }
            comprobarEventoConsulta(peticion, CodigoRespuesta.UNAUTHENTICATED, "TOKEN_INVALIDO");
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
    }

    @Test
    public void responder_bitacoraNoVerificable_noEntregaDetalle()
            throws SQLException, IOException, GeneralSecurityException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        assertEquals(CodigoRespuesta.OK, procesar(trama("12.34")));
        ServicioConsultaOrden consultas = new ServicioConsultaOrden(repositorio, registro, UUID.randomUUID(), reloj);
        ServicioAutorizacion servicio = new ServicioAutorizacion(conexiones, tokens, instalacion, reloj,
                creacion, consultas);
        accesoRed = crearAcceso(servicio);
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearDetalle(orden)),
                tokens.emitir(supervisor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.UNAVAILABLE);
        }
        assertEquals(0, contar("SELECT COUNT(*) FROM bitacora_seguridad WHERE request_id=?", peticion));
        comprobarFilas(1, 1);
    }

    @Test
    public void responder_finanzasSinConsultas_noEntregaPayload() throws SQLException {
        UUID supervisor = consultarUsuario("supervisor_prueba", "SUPERVISOR");
        accesoRed = crearAcceso(new ServicioAutorizacion(conexiones, tokens, instalacion, reloj, creacion));
        UUID peticion = UUID.randomUUID();
        try (RespuestaTransporte respuesta = consultar(peticion, obtener(ConsultaOrden.crearListado("")),
                tokens.emitir(supervisor))) {
            comprobarRechazo(respuesta, CodigoRespuesta.UNAVAILABLE);
        }
        comprobarEventoConsulta(peticion, CodigoRespuesta.UNAVAILABLE, "OPERACION_NO_HABILITADA");
    }

    private RespuestaTransporte consultar(UUID peticion, ConsultaOrden consulta, String token) throws SQLException {
        byte[] cuerpo = obtener(SolicitudSesion.crearConsulta(peticion, consulta,
                new CredencialLecturaUnica(token.toCharArray())));
        return intercambiar(cuerpo);
    }

    private RespuestaTransporte intercambiar(byte[] cuerpo) throws SQLException {
        byte[] respuesta = new byte[0];
        RespuestaTransporte recibida = null;
        boolean esComprobada = false;
        try {
            SolicitudTransporte transporte = obtener(SolicitudTransporte.interpretar(cuerpo));
            respuesta = accesoRed.responder(transporte, cuerpo);
            recibida = obtener(RespuestaTransporte.interpretar(respuesta, transporte));
            if (transporte.obtenerAccion().esConsultaOrden() && recibida.obtenerCodigo() == CodigoRespuesta.OK) {
                comprobarDigestRespuesta(transporte.obtenerIdentificadorSolicitud(), respuesta);
            }
            esComprobada = true;
        } finally {
            if (!esComprobada && recibida != null) {
                recibida.close();
            }
            Arrays.fill(cuerpo, (byte) 0);
            Arrays.fill(respuesta, (byte) 0);
        }
        return recibida;
    }

    private void comprobarDigestRespuesta(UUID peticion, byte[] respuesta) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT digest_evidencia FROM bitacora_seguridad WHERE request_id=? AND resultado='OK'")) {
            consulta.setString(1, peticion.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue("El evento debe estar confirmado antes de entregar la respuesta", filas.next());
                try {
                    assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(respuesta), filas.getBytes(1));
                } catch (java.security.NoSuchAlgorithmException excepcion) {
                    throw new AssertionError("SHA-256 requerido", excepcion);
                }
                assertFalse(filas.next());
            }
        }
    }

    private static void comprobarRechazo(RespuestaTransporte respuesta, CodigoRespuesta codigo) {
        assertEquals(codigo, respuesta.obtenerCodigo());
        assertFalse(respuesta.obtenerConsultaOrden().esAceptado());
    }

    private void comprobarEventoConsulta(UUID peticion, CodigoRespuesta codigo, String motivo) throws SQLException {
        try (Connection conexion = conexiones.abrir(); PreparedStatement consulta = conexion.prepareStatement(
                "SELECT resultado,motivo FROM bitacora_seguridad WHERE request_id=?")) {
            consulta.setString(1, peticion.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                assertEquals(codigo.name(), filas.getString("resultado"));
                assertEquals(motivo, filas.getString("motivo"));
                assertFalse(filas.next());
            }
        }
    }

    private Connection abrirTransaccion() throws SQLException {
        Connection conexion = conexiones.abrir();
        try {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
        } catch (SQLException | RuntimeException excepcion) {
            try {
                conexion.close();
            } catch (SQLException falloCierre) {
                excepcion.addSuppressed(falloCierre);
            }
            throw excepcion;
        }
        return conexion;
    }

    private String obtenerCursorAnterior() {
        // UUID ASCII usa orden lexicografico de los bits sin signo.
        long alta = orden.getMostSignificantBits();
        long baja = orden.getLeastSignificantBits();
        if (baja == 0) {
            alta--;
        }
        return new UUID(alta, baja - 1).toString();
    }

    private static void comprobarOrdenPagina(List<UUID> pagina) {
        for (int indice = 1; indice < pagina.size(); indice++) {
            assertTrue(pagina.get(indice - 1).toString().compareTo(pagina.get(indice).toString()) < 0);
        }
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
