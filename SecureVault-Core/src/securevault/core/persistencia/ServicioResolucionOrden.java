package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.protocolo.SolicitudTransporte;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.IdentidadSesion;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.VerificadorOrdenFirmada;

/** Coordinacion de la decision; solo se invoca desde la autoridad con cuenta y rol vigente bloqueados. */
final class ServicioResolucionOrden {
    private final RepositorioOrdenesJdbc ordenes;
    private final CifradoReposo cifrado;
    private final RegistroClavesFirma registro;
    private final VerificadorOrdenFirmada verificador;
    private final BitacoraSeguridadJdbc bitacora;
    private final Clock reloj;
    private final SecureRandom generadorSeguro = new SecureRandom();

    ServicioResolucionOrden(RepositorioOrdenesJdbc ordenes, CifradoReposo cifrado, RegistroClavesFirma registro,
            UUID instalacion, Clock reloj) {
        this(ordenes, cifrado, registro, new BitacoraSeguridadJdbc(instalacion), reloj);
    }

    ServicioResolucionOrden(RepositorioOrdenesJdbc ordenes, CifradoReposo cifrado, RegistroClavesFirma registro,
            BitacoraSeguridadJdbc bitacora, Clock reloj) {
        if (ordenes == null || cifrado == null || registro == null || reloj == null) {
            throw new IllegalArgumentException("Configuracion de resolucion incompleta");
        }
        this.ordenes = ordenes;
        this.cifrado = cifrado;
        this.registro = registro;
        this.reloj = reloj;
        verificador = new VerificadorOrdenFirmada(registro, reloj);
        if (bitacora == null) {
            throw new IllegalArgumentException("Bitacora requerida");
        }
        this.bitacora = bitacora;
    }

    // Cuatro parametros: la solicitud posee el OTP, la identidad y cuenta provienen de la autoridad transaccional.
    ResultadoAutorizacion procesar(Connection conexion, SolicitudSesion solicitud, IdentidadSesion identidad,
            AccesoUsuarioJdbc usuario) throws SQLException, IOException, GeneralSecurityException {
        ResultadoOperacion<SolicitudDecision> contexto = solicitud.obtenerTransporte().obtenerSolicitudDecision();
        ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INVALID_REQUEST);
        if (contexto.esAceptado()) {
            resultado = new OperacionDecision(conexion, solicitud, identidad, usuario, contexto.obtenerValor())
                    .procesar();
        }
        return resultado;
    }

    /** Estado de una sola peticion y transaccion; nunca se comparte entre conexiones. */
    private final class OperacionDecision {
        private final Connection conexion;
        private final SolicitudSesion solicitud;
        private final SolicitudTransporte transporte;
        private final IdentidadSesion identidad;
        private final AccesoUsuarioJdbc usuario;
        private final SolicitudDecision contexto;
        private final RepositorioResolucionesJdbc resoluciones;

        OperacionDecision(Connection conexion, SolicitudSesion solicitud, IdentidadSesion identidad,
                AccesoUsuarioJdbc usuario, SolicitudDecision contexto) {
            this.conexion = conexion;
            this.solicitud = solicitud;
            this.transporte = solicitud.obtenerTransporte();
            this.identidad = identidad;
            this.usuario = usuario;
            this.contexto = contexto;
            this.resoluciones = new RepositorioResolucionesJdbc(conexion, cifrado);
        }

        ResultadoAutorizacion procesar() throws SQLException, IOException, GeneralSecurityException {
            ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.INVALID_REQUEST);
            if (transporte.obtenerAccion() == AccionProtocolo.DECISION_CHALLENGE) {
                resultado = emitirDesafio();
            } else if (transporte.obtenerAccion() == AccionProtocolo.RESOLVE_ORDER) {
                resultado = resolver();
            }
            return resultado;
        }

        private ResultadoAutorizacion emitirDesafio()
                throws SQLException, IOException, GeneralSecurityException {
            ResultadoOperacion<RepositorioResolucionesJdbc.OrdenBloqueada> orden = resoluciones.bloquearOrden(
                    contexto.obtenerOrden(), identidad.obtenerIdentificadorUsuario());
            ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.FORBIDDEN);
            if (orden.esAceptado()) {
                if (orden.obtenerValor().esPendiente()) {
                    resoluciones.exigirSinResolucionPrevia(contexto.obtenerOrden());
                    if (verificarOriginal(true)) {
                        resultado = prepararDesafio(orden.obtenerValor().obtenerVersion());
                    }
                } else {
                    resultado = new ResultadoAutorizacion(CodigoRespuesta.CONFLICT);
                }
            }
            return auditarDesafio(resultado);
        }

        private ResultadoAutorizacion prepararDesafio(long version) throws SQLException {
            long instante = obtenerInstante();
            ResultadoAutorizacion resultado = new ResultadoAutorizacion(CodigoRespuesta.RATE_LIMITED);
            if (usuario.consultarControl(instante).admiteMfa(instante)) {
                RepositorioDesafiosDecisionJdbc desafios = new RepositorioDesafiosDecisionJdbc(conexion, identidad,
                        instante);
                ResultadoOperacion<DesafioDecision> desafio = desafios.emitir(
                        transporte.obtenerSolicitudDecision().obtenerValor(), version, generadorSeguro);
                if (desafio.esAceptado()) {
                    resultado = new ResultadoAutorizacion(RespuestaTransporte.crearDesafioDecision(transporte,
                            desafio.obtenerValor()));
                }
            }
            return resultado;
        }

        private ResultadoAutorizacion auditarDesafio(ResultadoAutorizacion resultado)
                throws SQLException, GeneralSecurityException {
            boolean esAuditado = false;
            try {
                String motivo = "DESAFIO_RECHAZADO";
                if (resultado.obtenerCodigo() == CodigoRespuesta.OK) {
                    motivo = "DESAFIO_EMITIDO";
                }
                byte[] digest = null;
                if (resultado.obtenerCodigo() == CodigoRespuesta.OK) {
                    digest = contexto.obtenerHashOrden();
                }
                registrarEvento(resultado.obtenerCodigo(), motivo, obtenerInstante(), digest);
                esAuditado = true;
            } finally {
                if (!esAuditado) {
                    resultado.close();
                }
            }
            return resultado;
        }

        private ResultadoAutorizacion resolver() throws SQLException, IOException, GeneralSecurityException {
            CodigoRespuesta codigo = CodigoRespuesta.FORBIDDEN;
            if (contexto.obtenerEvidencia().esAceptado() && correspondeSupervisor()) {
                codigo = resolverIntencion();
            }
            if (codigo != CodigoRespuesta.OK) {
                registrarEvento(codigo, motivoRechazo(codigo), obtenerInstante(), null);
            }
            return new ResultadoAutorizacion(codigo);
        }

        private CodigoRespuesta resolverIntencion()
                throws SQLException, IOException, GeneralSecurityException {
            DecisionFirmada evidencia = contexto.obtenerEvidencia().obtenerValor();
            ResultadoOperacion<CodigoRespuesta> previa = resoluciones.buscarConfirmacion(transporte,
                    identidad.obtenerIdentificadorUsuario(), evidencia);
            CodigoRespuesta codigo = CodigoRespuesta.FORBIDDEN;
            if (previa.esAceptado()) {
                codigo = previa.obtenerValor();
                if (codigo == CodigoRespuesta.OK) {
                    codigo = reconciliar();
                }
            } else {
                codigo = resolverNueva();
            }
            return codigo;
        }

        private CodigoRespuesta reconciliar() throws SQLException, IOException, GeneralSecurityException {
            DecisionFirmada evidencia = contexto.obtenerEvidencia().obtenerValor();
            ResultadoOperacion<RepositorioResolucionesJdbc.OrdenBloqueada> orden = resoluciones.bloquearOrden(
                    contexto.obtenerOrden(), identidad.obtenerIdentificadorUsuario());
            CodigoRespuesta codigo = CodigoRespuesta.FORBIDDEN;
            if (orden.esAceptado()) {
                if (orden.obtenerValor().esPendiente()) {
                    throw new GeneralSecurityException("Resolucion confirmada con estado pendiente");
                }
                if (verificarOriginal(false)
                        && verificarFirmaSupervisor(evidencia, true)) {
                    resoluciones.comprobarResolucion(transporte, evidencia);
                    registrarEvento(CodigoRespuesta.OK, "INTENCION_RECONCILIADA",
                            obtenerInstante(), evidencia.calcularDigestIntencion());
                    codigo = CodigoRespuesta.OK;
                }
            }
            return codigo;
        }

        private CodigoRespuesta resolverNueva()
                throws SQLException, IOException, GeneralSecurityException {
            DecisionFirmada evidencia = contexto.obtenerEvidencia().obtenerValor();
            DecisionCanonica decision = evidencia.obtenerDecision();
            ResultadoOperacion<RepositorioResolucionesJdbc.OrdenBloqueada> orden = resoluciones.bloquearOrden(
                    contexto.obtenerOrden(), identidad.obtenerIdentificadorUsuario());
            CodigoRespuesta codigo = CodigoRespuesta.FORBIDDEN;
            if (orden.esAceptado()) {
                if (!orden.obtenerValor().esPendiente()
                        || orden.obtenerValor().obtenerVersion() != decision.obtenerVersion()) {
                    codigo = CodigoRespuesta.CONFLICT;
                } else {
                    resoluciones.exigirSinResolucionPrevia(contexto.obtenerOrden());
                    if (identidad.obtenerIdentificadorSesion().toString().equals(decision.obtenerIdentificadorSesion())
                            && verificarOriginal(true)
                            && verificarFirmaSupervisor(evidencia, false)) {
                        codigo = confirmarMfa();
                    }
                }
            }
            return codigo;
        }

        private CodigoRespuesta confirmarMfa()
                throws SQLException, IOException, GeneralSecurityException {
            DecisionFirmada evidencia = contexto.obtenerEvidencia().obtenerValor();
            DecisionCanonica decision = evidencia.obtenerDecision();
            long instante = obtenerInstante();
            RepositorioDesafiosDecisionJdbc desafios = new RepositorioDesafiosDecisionJdbc(conexion, identidad,
                    instante);
            CodigoRespuesta codigo = CodigoRespuesta.RATE_LIMITED;
            if (usuario.consultarControl(instante).admiteMfa(instante)) {
                codigo = CodigoRespuesta.FORBIDDEN;
                if (desafios.admiteCodigo(contexto, decision) && solicitud.obtenerCodigoDecision().esAceptado()) {
                    ResultadoOperacion<Long> intervalo = usuario.verificarCodigoTotp(
                            solicitud.obtenerCodigoDecision().obtenerValor(), cifrado, instante);
                    if (intervalo.esAceptado()) {
                        if (!usuario.consumirIntervaloTotp(intervalo.obtenerValor(), instante)) {
                            throw new GeneralSecurityException("Intervalo verificado no pudo consumirse");
                        }
                        desafios.consumir(decision);
                        resoluciones.guardar(transporte, evidencia, instante);
                        registrarEvento(CodigoRespuesta.OK, "ORDEN_RESUELTA",
                                instante, evidencia.calcularDigestIntencion());
                        codigo = CodigoRespuesta.OK;
                    } else {
                        if (intervalo.obtenerEstado() != ResultadoOperacion.Estado.RECHAZADO) {
                            throw new GeneralSecurityException("No se pudo verificar el factor TOTP");
                        }
                        persistirFalloMfa(desafios, decision, instante);
                        codigo = CodigoRespuesta.UNAUTHENTICATED;
                    }
                }
            }
            return codigo;
        }

        private void persistirFalloMfa(RepositorioDesafiosDecisionJdbc desafios, DecisionCanonica decision,
                long instante) throws SQLException, GeneralSecurityException {
            desafios.registrarFallo(decision);
            if (!usuario.registrarFalloMfaDecision(instante)) {
                throw new GeneralSecurityException("No se pudo registrar el fallo global MFA");
            }
            // No hay mutacion financiera. El fallo queda durable antes de intentar registrar el evento de rechazo.
            conexion.commit();
        }

        private boolean verificarOriginal(boolean esPendiente)
                throws SQLException, IOException, GeneralSecurityException {
            ResultadoOperacion<OrdenFirmada> lectura;
            if (esPendiente) {
                lectura = ordenes.recuperarPendiente(conexion, identidad.obtenerIdentificadorUsuario(),
                        contexto.obtenerOrden());
            } else {
                lectura = ordenes.recuperarResuelta(conexion, identidad.obtenerIdentificadorUsuario(),
                        contexto.obtenerOrden());
            }
            boolean esValida = false;
            if (lectura.esAceptado()) {
                try (OrdenFirmada original = lectura.obtenerValor()) {
                    byte[] hash = original.obtenerOrden().obtenerHash();
                    esValida = MessageDigest.isEqual(hash, contexto.obtenerHashOrden())
                            && verificador.verificarConsulta(original) == EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE;
                    if (esValida && contexto.obtenerEvidencia().esAceptado()) {
                        ResultadoOperacion<byte[]> firma = original.copiarFirma();
                        if (firma.esAceptado()) {
                            byte[] bytesFirma = firma.obtenerValor();
                            try {
                                esValida = contexto.obtenerEvidencia().obtenerValor().obtenerDecision()
                                        .coincideEvidencia(hash, bytesFirma);
                            } finally {
                                Arrays.fill(bytesFirma, (byte) 0);
                            }
                        } else {
                            esValida = false;
                        }
                    }
                }
            }
            return esValida;
        }

        private boolean verificarFirmaSupervisor(DecisionFirmada evidencia, boolean esHistorica)
                throws IOException, GeneralSecurityException {
            String clave = evidencia.obtenerDecision().obtenerIdentificadorClaveSupervisor();
            ResultadoOperacion<ClavePublicaFirma> encontrada;
            if (esHistorica) {
                encontrada = registro.buscarHistorica(identidad.obtenerIdentificadorUsuario(), clave);
            } else {
                encontrada = registro.buscarActiva(identidad.obtenerIdentificadorUsuario(), clave, obtenerInstante());
            }
            boolean esValida = false;
            if (encontrada.esAceptado() && encontrada.obtenerValor().obtenerRevocadaDesde() == 0) {
                esValida = FirmaDigital.verificar(encontrada.obtenerValor().obtenerClave(),
                        evidencia.obtenerDecision().obtenerBytesCanonicos(), evidencia.copiarFirma());
            }
            return esValida;
        }

        private boolean correspondeSupervisor() {
            return identidad.obtenerIdentificadorUsuario().toString().equals(contexto.obtenerEvidencia().obtenerValor()
                    .obtenerDecision().obtenerIdentificadorSupervisor());
        }

        private String motivoRechazo(CodigoRespuesta codigo) {
            String motivo = "RESOLUCION_RECHAZADA";
            if (codigo == CodigoRespuesta.UNAUTHENTICATED) {
                motivo = "MFA_NO_VALIDO";
            } else if (codigo == CodigoRespuesta.RATE_LIMITED) {
                motivo = "CUOTA_MFA_AGOTADA";
            } else if (codigo == CodigoRespuesta.CONFLICT) {
                motivo = "CONFLICTO_RESOLUCION";
            }
            return motivo;
        }

        private void registrarEvento(CodigoRespuesta codigo, String motivo, long instante, byte[] digest)
                throws SQLException, GeneralSecurityException {
            try {
                bitacora.registrar(conexion, new EventoBitacora(instante,
                        transporte.obtenerIdentificadorSolicitud().toString(), identidad.obtenerIdentificadorUsuario()
                                .toString(), "SUPERVISOR", transporte.obtenerAccion().name(),
                        transporte.obtenerSolicitudDecision().obtenerValor().obtenerOrden().toString(), codigo.name(),
                        motivo, digest));
            } finally {
                if (digest != null) {
                    Arrays.fill(digest, (byte) 0);
                }
            }
        }

    }

    private long obtenerInstante() {
        long instante = reloj.instant().getEpochSecond();
        if (instante <= 0 || instante > 253402300799L - VerificacionMfaAcceso.SEGUNDOS_VIGENCIA) {
            throw new IllegalStateException("Reloj financiero invalido");
        }
        return instante;
    }
}
