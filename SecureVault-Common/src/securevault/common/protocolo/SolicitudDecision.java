package securevault.common.protocolo;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;

/** Contexto de solicitud de desafio o resolucion, sin token ni TOTP. */
public final class SolicitudDecision {
    private final UUID orden;
    private final byte[] hashOrden;
    private final DecisionCanonica.Decision decision;
    private final DecisionFirmada evidencia;

    private SolicitudDecision(UUID orden, byte[] hashOrden, DecisionCanonica.Decision decision,
            DecisionFirmada evidencia) {
        this.orden = orden;
        this.hashOrden = hashOrden.clone();
        this.decision = decision;
        this.evidencia = evidencia;
    }

    public static ResultadoOperacion<SolicitudDecision> crearDesafio(UUID orden, byte[] hashOrden,
            DecisionCanonica.Decision decision) {
        ResultadoOperacion<SolicitudDecision> solicitud = ResultadoOperacion.rechazado();
        if (orden != null && hashOrden != null && hashOrden.length == 32 && decision != null) {
            solicitud = ResultadoOperacion.aceptado(new SolicitudDecision(orden, hashOrden, decision, null));
        }
        return solicitud;
    }

    public static ResultadoOperacion<SolicitudDecision> crearResolucion(DecisionFirmada evidencia) {
        ResultadoOperacion<SolicitudDecision> solicitud = ResultadoOperacion.rechazado();
        if (evidencia != null) {
            DecisionCanonica canonica = evidencia.obtenerDecision();
            solicitud = ResultadoOperacion.aceptado(new SolicitudDecision(
                    UUID.fromString(canonica.obtenerIdentificadorOrden()), canonica.obtenerHashOrden(),
                    canonica.obtenerDecision(), evidencia));
        }
        return solicitud;
    }

    public UUID obtenerOrden() {
        return orden;
    }

    public byte[] obtenerHashOrden() {
        return hashOrden.clone();
    }

    public DecisionCanonica.Decision obtenerDecision() {
        return decision;
    }

    public ResultadoOperacion<DecisionFirmada> obtenerEvidencia() {
        return ResultadoOperacion.desdeTransferencia(evidencia);
    }

    boolean coincideCon(SolicitudDecision otra) {
        boolean coincide = otra != null && orden.equals(otra.orden) && decision == otra.decision
                && MessageDigest.isEqual(hashOrden, otra.hashOrden);
        if (coincide && evidencia != null) {
            coincide = evidencia.coincideCon(otra.evidencia);
        } else if (coincide) {
            coincide = otra.evidencia == null;
        }
        return coincide;
    }

    String codificarDesafio() {
        return "{\"orderId\":\"" + orden + "\",\"orderHash\":\"" + Base64.getEncoder().encodeToString(hashOrden)
                + "\",\"decision\":\"" + decision.name() + "\"}";
    }
}
