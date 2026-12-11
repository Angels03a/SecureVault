package securevault.core.persistencia;

import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.protocolo.ConsultaAuditoria;
import securevault.common.protocolo.PaginaAuditoria;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.core.seguridad.IdentidadSesion;

/** Consulta autorizada de un prefijo y verificacion separada de cadena, finanzas y checkpoint. */
final class ServicioAuditoria {
    private static final Logger REGISTRO = Logger.getLogger(ServicioAuditoria.class.getName());
    private final BitacoraSeguridadJdbc bitacora;
    private final UUID instalacion;
    private final Clock reloj;
    private final SecretKeySpec claveCursor;
    private final VerificadorEvidenciaAuditoria evidencia;
    private final AnclajeBitacora anclaje;

    ServicioAuditoria(UUID instalacion, Clock reloj, VerificadorEvidenciaAuditoria evidencia,
            AnclajeBitacora anclaje) {
        this.anclaje = anclaje;
        this.evidencia = evidencia;
        this.instalacion = instalacion;
        this.reloj = reloj;
        bitacora = new BitacoraSeguridadJdbc(instalacion, anclaje);
        byte[] clave = new byte[32];
        new SecureRandom().nextBytes(clave);
        try {
            claveCursor = new SecretKeySpec(clave, "HmacSHA256");
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
    }

    ResultadoAutorizacion procesar(Connection conexion, SolicitudTransporte solicitud, IdentidadSesion identidad)
            throws SQLException, IOException, GeneralSecurityException {
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INVALID_REQUEST);
        ResultadoOperacion<ConsultaAuditoria> consulta = solicitud.obtenerConsultaAuditoria();
        if (consulta.esAceptado() && autenticarCursor(consulta.obtenerValor(), identidad)) {
            resultado = consultar(conexion, solicitud, identidad);
        } else {
            bitacora.registrar(conexion, construirEventoAcceso(solicitud, identidad, resultado));
        }
        return resultado;
    }

    private ResultadoAutorizacion consultar(Connection conexion, SolicitudTransporte solicitud,
            IdentidadSesion identidad)
            throws SQLException, IOException, GeneralSecurityException {
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INTEGRITY_FAILURE);
        boolean esRegistroSeguro = false;
        try {
            PaginaAuditoria pagina = prepararPagina(conexion, solicitud, identidad);
            resultado = new ResultadoAutorizacion(pagina.codificar(solicitud));
            esRegistroSeguro = permiteRegistrar(pagina.obtenerEstadoAnclaje());
        } catch (GeneralSecurityException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Cadena o evidencia de auditoria no verificable",
                    excepcion);
        }
        if (esRegistroSeguro) {
            try {
                bitacora.registrar(conexion, construirEventoAcceso(solicitud, identidad, resultado));
            } catch (SQLException | GeneralSecurityException | RuntimeException excepcion) {
                resultado.close();
                throw excepcion;
            }
        } else {
            REGISTRO.warning("Acceso de auditoria sin evento persistido: evidencia o anclaje no verificable");
        }
        return resultado;
    }

    private PaginaAuditoria prepararPagina(Connection conexion, SolicitudTransporte solicitud,
            IdentidadSesion identidad) throws SQLException, IOException, GeneralSecurityException {
        long inicio = System.nanoTime();
        BitacoraSeguridadJdbc.CabezaBitacora cabeza = bitacora.obtenerCabezaVerificada(conexion);
        ConsultaAuditoria consulta = solicitud.obtenerConsultaAuditoria().obtenerValor();
        long secuenciaCorte = cabeza.obtenerSecuencia();
        byte[] hash = cabeza.copiarHash();
        if (!consulta.esPrimeraPagina()) {
            secuenciaCorte = consulta.obtenerSecuenciaCorte();
            hash = consulta.copiarHashCorte();
        }
        if (secuenciaCorte > cabeza.obtenerSecuencia()
                || !MessageDigest.isEqual(hash, bitacora.obtenerHashPrefijo(conexion, secuenciaCorte))) {
            throw new GeneralSecurityException("Prefijo previamente verificado no corresponde a la cadena");
        }
        List<String> eventos = leerPagina(conexion, consulta.obtenerUltimaSecuencia(), secuenciaCorte);
        long ultima = consulta.obtenerUltimaSecuencia() + eventos.size();
        String cursor = "";
        if (ultima < secuenciaCorte) {
            byte[] contenido = ConsultaAuditoria.construirContenidoCursor(secuenciaCorte, ultima, hash);
            cursor = ConsultaAuditoria.construirCursor(contenido, calcularMac(contenido, identidad));
        }
        EstadoFirmaConsultada estado = evidencia.verificar(conexion, inicio);
        String estadoFinanciero = "INDETERMINATE";
        if (estado == EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE) {
            estadoFinanciero = "VERIFIED_MATHEMATICALLY";
        }
        AnclajeBitacora.Informe informe = new AnclajeBitacora.Informe("NOT_CONFIGURED", 0, 0);
        if (anclaje != null) {
            informe = anclaje.verificarYExportar(conexion, cabeza,
                    estado == EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE);
        }
        PaginaAuditoria pagina = new PaginaAuditoria(secuenciaCorte, cabeza.obtenerSecuencia(), cursor, eventos,
                estadoFinanciero, informe.obtenerEstado(), informe.obtenerAnterior(), informe.obtenerExportada());
        return pagina;
    }

    private static boolean permiteRegistrar(String estado) {
        return "NOT_CONFIGURED".equals(estado) || "VALID".equals(estado)
                || "TAIL_UNANCHORED".equals(estado);
    }

    private boolean autenticarCursor(ConsultaAuditoria consulta, IdentidadSesion identidad)
            throws GeneralSecurityException {
        boolean esValido = consulta.esPrimeraPagina();
        if (!esValido) {
            byte[] contenido = ConsultaAuditoria.construirContenidoCursor(consulta.obtenerSecuenciaCorte(),
                    consulta.obtenerUltimaSecuencia(), consulta.copiarHashCorte());
            esValido = consulta.coincideMac(calcularMac(contenido, identidad));
        }
        return esValido;
    }

    private byte[] calcularMac(byte[] contenido, IdentidadSesion identidad) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(claveCursor);
        mac.update("SV-AUDIT-CURSOR-v1".getBytes(StandardCharsets.US_ASCII));
        mac.update(instalacion.toString().getBytes(StandardCharsets.US_ASCII));
        mac.update(identidad.obtenerIdentificadorUsuario().toString().getBytes(StandardCharsets.US_ASCII));
        mac.update(identidad.obtenerIdentificadorSesion().toString().getBytes(StandardCharsets.US_ASCII));
        return mac.doFinal(contenido);
    }

    private static List<String> leerPagina(Connection conexion, long anterior, long secuenciaCorte)
            throws SQLException, GeneralSecurityException {
        List<String> eventos = new ArrayList<String>();
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT secuencia,instante_utc,request_id,actor_id,rol,accion,orden_id,resultado,motivo "
                + "FROM bitacora_seguridad WHERE secuencia>? AND secuencia<=? ORDER BY secuencia LIMIT ?")) {
            consulta.setLong(1, anterior);
            consulta.setLong(2, secuenciaCorte);
            consulta.setInt(3, ConsultaAuditoria.EVENTOS_POR_PAGINA);
            try (ResultSet filas = consulta.executeQuery()) {
                while (filas.next()) {
                    eventos.add(codificarEvento(filas));
                }
            }
        }
        if (eventos.size() != Math.min(secuenciaCorte - anterior, ConsultaAuditoria.EVENTOS_POR_PAGINA)) {
            throw new GeneralSecurityException("Pagina no corresponde al prefijo verificado");
        }
        return eventos;
    }

    /** Los campos proceden de la cadena canonica ya verificada bajo el bloqueo de cabeza. */
    private static String codificarEvento(ResultSet fila) throws SQLException {
        return "{\"sequence\":" + fila.getLong("secuencia") + ",\"time\":" + fila.getLong("instante_utc")
                + ",\"requestId\":" + codificarTexto(fila.getString("request_id"))
                + ",\"actorId\":" + codificarTexto(fila.getString("actor_id"))
                + ",\"role\":" + codificarTexto(fila.getString("rol"))
                + ",\"action\":" + codificarTexto(fila.getString("accion"))
                + ",\"orderId\":" + codificarTexto(fila.getString("orden_id"))
                + ",\"result\":" + codificarTexto(fila.getString("resultado"))
                + ",\"reason\":" + codificarTexto(fila.getString("motivo")) + "}";
    }

    private static String codificarTexto(String texto) {
        String codificado = "null";
        if (texto != null) {
            codificado = "\"" + texto + "\"";
        }
        return codificado;
    }

    private EventoBitacora construirEventoAcceso(SolicitudTransporte solicitud, IdentidadSesion identidad,
            ResultadoAutorizacion resultado) throws GeneralSecurityException {
        String motivo = "CURSOR_INVALIDO";
        byte[] digest = null;
        if (resultado.obtenerCodigo() == CodigoRespuesta.OK) {
            motivo = "CONSULTA_CADENA_CONFIRMADA";
            digest = resultado.calcularDigestConsulta().obtenerValor();
        }
        return new EventoBitacora(reloj.instant().getEpochSecond(),
                solicitud.obtenerIdentificadorSolicitud().toString(),
                identidad.obtenerIdentificadorUsuario().toString(),
                "AUDITOR", "AUDIT", null, resultado.obtenerCodigo().name(), motivo, digest);
    }
}
