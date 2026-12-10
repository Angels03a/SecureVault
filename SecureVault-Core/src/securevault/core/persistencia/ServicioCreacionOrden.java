package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.VerificadorOrdenFirmada;

/** Solo invocado por ServicioAutorizacion tras bloquear y comprobar el operador vigente. */
final class ServicioCreacionOrden {
    private final RepositorioOrdenesJdbc ordenes;
    private final VerificadorOrdenFirmada verificador;
    private final RegistroClavesFirma registro;
    private final BitacoraSeguridadJdbc bitacora;
    private final Clock reloj;

    ServicioCreacionOrden(RepositorioOrdenesJdbc ordenes, RegistroClavesFirma registro,
            UUID instalacion, Clock reloj) {
        this(ordenes, registro, new BitacoraSeguridadJdbc(instalacion), reloj);
    }

    ServicioCreacionOrden(RepositorioOrdenesJdbc ordenes, RegistroClavesFirma registro,
            BitacoraSeguridadJdbc bitacora, Clock reloj) {
        if (ordenes == null || registro == null || reloj == null) {
            throw new IllegalArgumentException("Servicio de creacion incompleto");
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

    /** La comprobacion se repite antes del commit. La actualizacion administrativa exige Core detenido. */
    void exigirRegistroVigente() throws IOException, GeneralSecurityException {
        if (!registro.sigueInstalado()) {
            throw new GeneralSecurityException("Registro de claves cambio; reinicio requerido");
        }
    }

    // Cuatro parametros: transaccion y contexto autorizado, metadatos y evidencia de una unica solicitud.
    CodigoRespuesta procesar(Connection conexion, SolicitudTransporte transporte, IdentidadSesion identidad,
            ResultadoOperacion<OrdenFirmada> evidencia) throws SQLException, IOException, GeneralSecurityException {
        exigirRegistroVigente();
        CodigoRespuesta codigo = CodigoRespuesta.INVALID_REQUEST;
        String motivo = "ORDEN_INVALIDA";
        if (evidencia.esAceptado()) {
            OrdenFirmada firmada = evidencia.obtenerValor();
            if (identidad.obtenerIdentificadorUsuario().toString().equals(firmada.obtenerOrden()
                    .obtenerIdentificadorOperador())) {
                codigo = confirmarIntencion(conexion, transporte, identidad, firmada);
                motivo = obtenerMotivo(codigo);
            } else {
                codigo = CodigoRespuesta.FORBIDDEN;
                motivo = "TITULAR_NO_PERMITIDO";
            }
        }
        registrarEvento(conexion, transporte, identidad, evidencia, codigo, motivo);
        return codigo;
    }

    // Cuatro parametros: conserva identidad autenticada, requestId, evidencia y transaccion sin estado compartido.
    private CodigoRespuesta confirmarIntencion(Connection conexion, SolicitudTransporte transporte,
            IdentidadSesion identidad, OrdenFirmada firmada)
            throws SQLException, IOException, GeneralSecurityException {
        CodigoRespuesta codigo = CodigoRespuesta.FORBIDDEN;
        UUID solicitud = transporte.obtenerIdentificadorSolicitud();
        ResultadoOperacion<CodigoRespuesta> previa = ordenes.buscarConfirmacion(conexion, solicitud, firmada);
        if (previa.esAceptado()) {
            codigo = previa.obtenerValor();
            if (codigo == CodigoRespuesta.OK && !verificador.verificarHistorica(identidad, firmada)) {
                throw new GeneralSecurityException("Firma historica de confirmacion invalida");
            }
        } else if (verificador.verificar(identidad, firmada).esAceptado()) {
            codigo = ordenes.guardar(conexion, solicitud, firmada, obtenerInstante());
        }
        return codigo;
    }

    private static String obtenerMotivo(CodigoRespuesta codigo) {
        String motivo = "FIRMA_NO_VALIDA";
        if (codigo == CodigoRespuesta.OK) {
            motivo = "INTENCION_CONFIRMADA";
        } else if (codigo == CodigoRespuesta.CONFLICT) {
            motivo = "CONFLICTO_ORDEN";
        }
        return motivo;
    }

    // Seis parametros: los campos independientes del evento y la conexion de la transaccion autorizada.
    private void registrarEvento(Connection conexion, SolicitudTransporte transporte, IdentidadSesion identidad,
            ResultadoOperacion<OrdenFirmada> evidencia, CodigoRespuesta codigo, String motivo)
            throws SQLException, IOException, GeneralSecurityException {
        String orden = null;
        byte[] digest = null;
        if (codigo == CodigoRespuesta.OK && evidencia.esAceptado()) {
            OrdenFirmada firmada = evidencia.obtenerValor();
            orden = firmada.obtenerOrden().obtenerIdentificadorOrden();
            ResultadoOperacion<byte[]> calculado = firmada.calcularDigestIntencion();
            if (!calculado.esAceptado()) {
                throw new GeneralSecurityException("Digest de evento financiero no disponible");
            }
            digest = calculado.obtenerValor();
        }
        try {
            bitacora.registrar(conexion, new EventoBitacora(obtenerInstante(),
                    transporte.obtenerIdentificadorSolicitud().toString(),
                    identidad.obtenerIdentificadorUsuario().toString(), "OPERADOR", AccionProtocolo.CREATE_ORDER.name(),
                    orden, codigo.name(), motivo, digest));
        } finally {
            if (digest != null) {
                Arrays.fill(digest, (byte) 0);
            }
        }
    }

    private long obtenerInstante() throws GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        if (instante <= 0) {
            throw new GeneralSecurityException("Reloj financiero invalido");
        }
        return instante;
    }
}
