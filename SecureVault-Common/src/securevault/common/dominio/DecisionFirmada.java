package securevault.common.dominio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import securevault.common.protocolo.ResultadoOperacion;

/** Evidencia inmutable; no contiene el codigo TOTP ni el token. */
public final class DecisionFirmada {
    private final DecisionCanonica decision;
    private final byte[] firma;

    private DecisionFirmada(DecisionCanonica decision, byte[] firma) {
        this.decision = decision;
        this.firma = firma.clone();
    }

    public static ResultadoOperacion<DecisionFirmada> crear(DecisionCanonica decision, byte[] firma) {
        ResultadoOperacion<DecisionFirmada> firmada = ResultadoOperacion.rechazado();
        if (decision != null && firma != null && firma.length >= 256 && firma.length <= 1024) {
            firmada = ResultadoOperacion.aceptado(new DecisionFirmada(decision, firma));
        }
        return firmada;
    }

    public DecisionCanonica obtenerDecision() {
        return decision;
    }

    public byte[] copiarFirma() {
        return firma.clone();
    }

    public byte[] calcularDigestIntencion() throws IOException, NoSuchAlgorithmException {
        MessageDigest calculador = MessageDigest.getInstance("SHA-256");
        byte[] canonica = decision.obtenerBytesCanonicos();
        try {
            CodificacionCanonica.actualizarBloque(calculador, "SV-IDEMPOTENCY-v1".getBytes(StandardCharsets.US_ASCII));
            CodificacionCanonica.actualizarBloque(calculador, "RESOLVE_ORDER".getBytes(StandardCharsets.US_ASCII));
            CodificacionCanonica.actualizarBloque(calculador, canonica);
            CodificacionCanonica.actualizarBloque(calculador, firma);
            // El hash de ORDER-v1 compromete el manifiesto completo de respaldos.
            calculador.update(decision.obtenerHashOrden());
        } finally {
            Arrays.fill(canonica, (byte) 0);
        }
        return calculador.digest();
    }

    public boolean coincideCon(DecisionFirmada otra) {
        boolean coincide = false;
        if (otra != null) {
            try {
                coincide = Arrays.equals(decision.obtenerBytesCanonicos(), otra.decision.obtenerBytesCanonicos())
                        && MessageDigest.isEqual(firma, otra.firma);
            } catch (IOException excepcion) {
                throw new IllegalStateException("No se pudo comparar evidencia canonica", excepcion);
            }
        }
        return coincide;
    }
}
