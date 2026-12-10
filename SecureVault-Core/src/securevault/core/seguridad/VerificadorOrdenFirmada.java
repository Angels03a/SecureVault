package securevault.core.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;

/** Verifica evidencia de orden; el servicio autoritativo debe comprobar rol, cuenta y sesion bajo transaccion. */
public final class VerificadorOrdenFirmada {
    private final RegistroClavesFirma registro;
    private final Clock reloj;

    public VerificadorOrdenFirmada(RegistroClavesFirma registro, Clock reloj) {
        if (registro == null || reloj == null) {
            throw new IllegalArgumentException("Configuracion de verificacion de orden incompleta");
        }
        this.registro = registro;
        this.reloj = reloj;
    }

    /** La identidad procede del JWT verificado en Core. Nunca se obtiene de un identificador del cliente. */
    public ResultadoOperacion<OrdenFirmada> verificar(IdentidadSesion identidad, OrdenFirmada solicitud)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<OrdenFirmada> ordenVerificada = ResultadoOperacion.rechazado();
        if (correspondeAlTitular(identidad, solicitud)) {
            OrdenCanonica orden = solicitud.obtenerOrden();
            ResultadoOperacion<ClavePublicaFirma> clave = registro.buscarActiva(identidad.obtenerIdentificadorUsuario(),
                    orden.obtenerIdentificadorClaveOperador(), obtenerInstante());
            if (clave.esAceptado() && verificarFirma(clave.obtenerValor(), solicitud)) {
                ordenVerificada = ResultadoOperacion.aceptado(solicitud);
            }
        }
        return ordenVerificada;
    }

    /** Solo para reconciliar una intencion previamente confirmada; nunca autoriza un efecto nuevo. */
    public boolean verificarHistorica(IdentidadSesion identidad, OrdenFirmada solicitud)
            throws IOException, GeneralSecurityException {
        boolean esValida = false;
        if (correspondeAlTitular(identidad, solicitud)) {
            OrdenCanonica orden = solicitud.obtenerOrden();
            ResultadoOperacion<ClavePublicaFirma> clave = registro.buscarHistorica(
                    identidad.obtenerIdentificadorUsuario(),
                    orden.obtenerIdentificadorClaveOperador());
            esValida = clave.esAceptado() && verificarFirma(clave.obtenerValor(), solicitud);
        }
        return esValida;
    }

    /** No acredita fecha de firma; cualquier revocacion deja la autenticidad historica indeterminada. */
    public EstadoFirmaConsultada verificarConsulta(OrdenFirmada evidencia)
            throws IOException, GeneralSecurityException {
        if (!registro.sigueInstalado()) {
            throw new GeneralSecurityException("Registro de claves cambio; reinicio requerido");
        }
        EstadoFirmaConsultada estado = EstadoFirmaConsultada.INVALIDA;
        if (evidencia != null && evidencia.estaAbierta()) {
            OrdenCanonica orden = evidencia.obtenerOrden();
            ResultadoOperacion<ClavePublicaFirma> clave = registro.buscarHistorica(
                    UUID.fromString(orden.obtenerIdentificadorOperador()), orden.obtenerIdentificadorClaveOperador());
            if (clave.esAceptado() && verificarFirma(clave.obtenerValor(), evidencia)) {
                estado = EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE;
                if (clave.obtenerValor().obtenerRevocadaDesde() != 0) {
                    estado = EstadoFirmaConsultada.INDETERMINADA;
                }
            }
        }
        return estado;
    }

    /** Auditoria distingue falta de clave historica y firma matematicamente invalida. */
    public EstadoFirmaConsultada verificarAuditoria(OrdenFirmada evidencia, long instanteRegistrado)
            throws IOException, GeneralSecurityException {
        if (!registro.sigueInstalado()) {
            throw new GeneralSecurityException("Registro de claves cambio; reinicio requerido");
        }
        EstadoFirmaConsultada estado = EstadoFirmaConsultada.INDETERMINADA;
        OrdenCanonica orden = evidencia.obtenerOrden();
        ResultadoOperacion<ClavePublicaFirma> clave = registro.buscarHistorica(
                UUID.fromString(orden.obtenerIdentificadorOperador()), orden.obtenerIdentificadorClaveOperador());
        if (clave.esAceptado()) {
            ClavePublicaFirma encontrada = clave.obtenerValor();
            estado = EstadoFirmaConsultada.INVALIDA;
            if (verificarFirma(encontrada, evidencia)) {
                estado = evaluarVigenciaHistorica(encontrada, instanteRegistrado);
            }
        }
        return estado;
    }

    public static EstadoFirmaConsultada evaluarVigenciaHistorica(ClavePublicaFirma clave, long instanteRegistrado) {
        EstadoFirmaConsultada estado = EstadoFirmaConsultada.INDETERMINADA;
        if (clave.obtenerRevocadaDesde() == 0 && instanteRegistrado >= clave.obtenerVigenteDesde()
                && instanteRegistrado < clave.obtenerVigenteHasta()) {
            estado = EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE;
        }
        return estado;
    }

    private static boolean correspondeAlTitular(IdentidadSesion identidad, OrdenFirmada solicitud) {
        boolean corresponde = identidad != null && solicitud != null && solicitud.estaAbierta();
        if (corresponde) {
            UUID titular = identidad.obtenerIdentificadorUsuario();
            corresponde = titular != null && titular.toString().equals(solicitud.obtenerOrden()
                    .obtenerIdentificadorOperador());
        }
        return corresponde;
    }

    private static boolean verificarFirma(ClavePublicaFirma clave, OrdenFirmada solicitud)
            throws IOException, GeneralSecurityException {
        boolean esValida = false;
        ResultadoOperacion<byte[]> firma = solicitud.copiarFirma();
        if (firma.esAceptado()) {
            byte[] bytesFirma = firma.obtenerValor();
            try {
                byte[] bytesCanonicos = solicitud.obtenerOrden().obtenerBytesCanonicos();
                try {
                    esValida = FirmaDigital.verificar(clave.obtenerClave(), bytesCanonicos, bytesFirma);
                } finally {
                    Arrays.fill(bytesCanonicos, (byte) 0);
                }
            } finally {
                Arrays.fill(bytesFirma, (byte) 0);
            }
        }
        return esValida;
    }

    private long obtenerInstante() throws GeneralSecurityException {
        long instante = reloj.instant().getEpochSecond();
        if (instante <= 0) {
            throw new GeneralSecurityException("Reloj de verificacion de orden invalido");
        }
        return instante;
    }
}
