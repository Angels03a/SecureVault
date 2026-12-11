package securevault.client.aplicacion;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.RespuestaConsultaOrden;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;

/** Evidencia copiada de un detalle autorizado; conserva la firma original para construir DECISION-v1. */
public final class DetalleOrden implements AutoCloseable {
    private final OrdenCanonica orden;
    private final EstadoFirmaConsultada estado;
    private final byte[] firmaOriginal;
    private boolean cerrada;

    private DetalleOrden(OrdenCanonica orden, EstadoFirmaConsultada estado, byte[] firmaOriginal) {
        this.orden = orden;
        this.estado = estado;
        this.firmaOriginal = firmaOriginal;
    }

    public static ResultadoOperacion<DetalleOrden> copiar(RespuestaConsultaOrden respuesta) {
        ResultadoOperacion<DetalleOrden> resultado = ResultadoOperacion.rechazado();
        if (respuesta != null && respuesta.obtenerDetalle().esAceptado()
                && respuesta.obtenerEstadoFirma().esAceptado()) {
            ResultadoOperacion<byte[]> firma = respuesta.copiarFirma();
            if (firma.esAceptado()) {
                resultado = ResultadoOperacion.aceptado(new DetalleOrden(respuesta.obtenerDetalle().obtenerValor(),
                        respuesta.obtenerEstadoFirma().obtenerValor(), firma.obtenerValor()));
            }
        }
        return resultado;
    }

    public OrdenCanonica obtenerOrden() {
        return orden;
    }

    public EstadoFirmaConsultada obtenerEstado() {
        return estado;
    }

    public boolean admiteDecision() {
        return !cerrada && estado == EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE;
    }

    public ResultadoOperacion<SolicitudDecision> prepararDesafio(DecisionCanonica.Decision decision)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<SolicitudDecision> resultado = ResultadoOperacion.rechazado();
        if (admiteDecision()) {
            resultado = SolicitudDecision.crearDesafio(UUID.fromString(orden.obtenerIdentificadorOrden()),
                    orden.obtenerHash(), decision);
        }
        return resultado;
    }

    public ResultadoOperacion<DecisionCanonica> construirDecision(DesafioDecision desafio,
            DecisionCanonica.Decision decision, IdentidadDecision identidad)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<DecisionCanonica> resultado = ResultadoOperacion.rechazado();
        if (admiteDecision() && desafio != null && identidad.esValida() && decision != null) {
            resultado = DecisionCanonica.crear(orden.obtenerIdentificadorOrden(), orden.obtenerHash(), firmaOriginal,
                    identidad.obtenerPerfil().obtenerUsuario().toString(),
                    identidad.obtenerFirma().obtenerIdentificador(),
                    decision, desafio.obtenerSesion().toString(), desafio.obtenerIdentificador(),
                    desafio.obtenerVersion());
        }
        return resultado;
    }

    public boolean guardarRespaldo(RespuestaConsultaOrden descarga, Path destino)
            throws IOException, GeneralSecurityException {
        boolean guardado = false;
        if (!cerrada && descarga != null && destino != null && descarga.coincideConDetalle(orden)) {
            ResultadoOperacion<byte[]> contenido = descarga.copiarContenido();
            if (contenido.esAceptado()) {
                byte[] bytes = contenido.obtenerValor();
                try {
                    Files.write(destino, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                    guardado = true;
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
            }
        }
        return guardado;
    }

    @Override
    public void close() {
        Arrays.fill(firmaOriginal, (byte) 0);
        cerrada = true;
    }
}
