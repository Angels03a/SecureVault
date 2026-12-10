package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.RespuestaConsultaOrden;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.VerificadorOrdenFirmada;

/** Solo ServicioAutorizacion invoca consultas despues de comprobar y bloquear la cuenta del supervisor. */
final class ServicioConsultaOrden {
    private final RepositorioOrdenesJdbc ordenes;
    private final RegistroClavesFirma registro;
    private final VerificadorOrdenFirmada verificador;
    private final BitacoraSeguridadJdbc bitacora;
    private final Clock reloj;

    ServicioConsultaOrden(RepositorioOrdenesJdbc ordenes, RegistroClavesFirma registro, UUID instalacion,
            Clock reloj) {
        this(ordenes, registro, new BitacoraSeguridadJdbc(instalacion), reloj);
    }

    ServicioConsultaOrden(RepositorioOrdenesJdbc ordenes, RegistroClavesFirma registro,
            BitacoraSeguridadJdbc bitacora, Clock reloj) {
        if (ordenes == null || registro == null || reloj == null) {
            throw new IllegalArgumentException("Servicio de consultas incompleto");
        }
        this.ordenes = ordenes;
        this.registro = registro;
        this.reloj = reloj;
        verificador = new VerificadorOrdenFirmada(registro, reloj);
        if (bitacora == null) {
            throw new IllegalArgumentException("Bitacora requerida");
        }
        this.bitacora = bitacora;
    }

    ResultadoAutorizacion procesar(Connection conexion, SolicitudTransporte transporte, IdentidadSesion identidad)
            throws SQLException, IOException, GeneralSecurityException {
        if (!registro.sigueInstalado()) {
            throw new GeneralSecurityException("Registro de claves cambio; reinicio requerido");
        }
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INVALID_REQUEST);
        boolean esAuditado = false;
        try {
            ResultadoOperacion<ConsultaOrden> consulta = transporte.obtenerConsultaOrden();
            if (consulta.esAceptado()) {
                if (transporte.obtenerAccion() == AccionProtocolo.LIST_PENDING) {
                    resultado = prepararPagina(conexion, transporte, identidad.obtenerIdentificadorUsuario());
                } else if (transporte.obtenerAccion() == AccionProtocolo.GET_ORDER) {
                    resultado = prepararDetalle(conexion, transporte, identidad.obtenerIdentificadorUsuario());
                }
            }
            bitacora.registrar(conexion, construirEvento(transporte, identidad, resultado));
            esAuditado = true;
        } finally {
            if (!esAuditado) {
                resultado.close();
            }
        }
        return resultado;
    }

    private ResultadoAutorizacion prepararPagina(Connection conexion, SolicitudTransporte transporte,
            UUID supervisor) throws SQLException, GeneralSecurityException {
        String cursor = transporte.obtenerConsultaOrden().obtenerValor().obtenerCursor().obtenerValor();
        ResultadoOperacion<List<UUID>> pagina = ordenes.listarPendientes(conexion, supervisor, cursor);
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INVALID_REQUEST);
        if (pagina.esAceptado()) {
            // Los identificadores son candidatos de consulta, no evidencia firmada ni garantia de estado.
            resultado = new ResultadoAutorizacion(RespuestaConsultaOrden.codificarPagina(transporte,
                    pagina.obtenerValor()));
        }
        return resultado;
    }

    private ResultadoAutorizacion prepararDetalle(Connection conexion, SolicitudTransporte transporte,
            UUID supervisor) throws SQLException, IOException, GeneralSecurityException {
        ConsultaOrden consulta = transporte.obtenerConsultaOrden().obtenerValor();
        ResultadoOperacion<OrdenFirmada> lectura = ordenes.recuperarPendiente(conexion, supervisor,
                consulta.obtenerOrden().obtenerValor());
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.FORBIDDEN);
        if (lectura.esAceptado()) {
            try (OrdenFirmada evidencia = lectura.obtenerValor()) {
                resultado = prepararEvidencia(transporte, evidencia);
            }
        }
        return resultado;
    }

    private ResultadoAutorizacion prepararEvidencia(SolicitudTransporte transporte, OrdenFirmada evidencia)
            throws IOException, GeneralSecurityException {
        ConsultaOrden consulta = transporte.obtenerConsultaOrden().obtenerValor();
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.FORBIDDEN);
        if (!consulta.esDescarga() || evidencia.contieneRespaldo(consulta.obtenerRespaldo().obtenerValor())) {
            EstadoFirmaConsultada estado = verificador.verificarConsulta(evidencia);
            if (!estado.permiteConsulta()) {
                resultado = new ResultadoAutorizacion(CodigoRespuesta.UNAVAILABLE);
            } else if (consulta.esDescarga()) {
                resultado = new ResultadoAutorizacion(RespuestaConsultaOrden.codificarDescarga(transporte,
                        evidencia, estado));
            } else {
                resultado = new ResultadoAutorizacion(RespuestaConsultaOrden.codificarDetalle(transporte,
                        evidencia, estado));
            }
        }
        return resultado;
    }

    private EventoBitacora construirEvento(SolicitudTransporte transporte, IdentidadSesion identidad,
            ResultadoAutorizacion resultado) throws GeneralSecurityException {
        CodigoRespuesta codigo = resultado.obtenerCodigo();
        byte[] digest = null;
        String orden = null;
        if (codigo == CodigoRespuesta.OK) {
            ResultadoOperacion<byte[]> lectura = resultado.calcularDigestConsulta();
            if (!lectura.esAceptado()) {
                throw new GeneralSecurityException("Respuesta de consulta sin evidencia");
            }
            digest = lectura.obtenerValor();
            ResultadoOperacion<UUID> identificador = transporte.obtenerConsultaOrden().obtenerValor().obtenerOrden();
            if (identificador.esAceptado()) {
                orden = identificador.obtenerValor().toString();
            }
        }
        EventoBitacora evento;
        try {
            evento = new EventoBitacora(obtenerInstante(), transporte.obtenerIdentificadorSolicitud().toString(),
                    identidad.obtenerIdentificadorUsuario().toString(), "SUPERVISOR", transporte.obtenerAccion().name(),
                    orden, codigo.name(), obtenerMotivo(codigo), digest);
        } finally {
            if (digest != null) {
                Arrays.fill(digest, (byte) 0);
            }
        }
        return evento;
    }

    private static String obtenerMotivo(CodigoRespuesta codigo) {
        String motivo = "CONSULTA_INVALIDA";
        if (codigo == CodigoRespuesta.OK) {
            motivo = "CONSULTA_CONFIRMADA";
        } else if (codigo == CodigoRespuesta.FORBIDDEN) {
            motivo = "RECURSO_NO_DISPONIBLE";
        } else if (codigo == CodigoRespuesta.UNAVAILABLE) {
            motivo = "EVIDENCIA_NO_VERIFICABLE";
        }
        return motivo;
    }

    private long obtenerInstante() throws GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        if (instante <= 0) {
            throw new GeneralSecurityException("Reloj financiero invalido");
        }
        return instante;
    }
}
