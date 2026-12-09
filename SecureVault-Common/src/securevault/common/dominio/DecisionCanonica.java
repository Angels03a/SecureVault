package securevault.common.dominio;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import securevault.common.protocolo.ResultadoOperacion;

/** Representacion SV-DECISION-v1; no sustituye la verificacion de estado, identidad ni MFA en Core. */
public final class DecisionCanonica {
    public enum Decision {
        AUTORIZADA, RECHAZADA
    }

    private final String identificadorOrden;
    private final byte[] hashOrden;
    private final byte[] hashFirmaOriginal;
    private final String identificadorSupervisor;
    private final String identificadorClaveSupervisor;
    private final Decision decision;
    private final String identificadorSesion;
    private final String identificadorDesafio;
    private final long version;

    private DecisionCanonica(String identificadorOrden, byte[] hashOrden, byte[] hashFirmaOriginal,
            String identificadorSupervisor,
            String identificadorClaveSupervisor, Decision decision,
            String identificadorSesion, String identificadorDesafio, long version) {
        this.identificadorOrden = identificadorOrden;
        this.hashOrden = hashOrden.clone();
        this.hashFirmaOriginal = hashFirmaOriginal;
        this.identificadorSupervisor = identificadorSupervisor;
        this.identificadorClaveSupervisor = identificadorClaveSupervisor;
        this.decision = decision;
        this.identificadorSesion = identificadorSesion;
        this.identificadorDesafio = identificadorDesafio;
        this.version = version;
    }

    // Excepcion de 9 parametros: campos independientes de DECISION-v1; no se duplica el modelo firmado.
    public static ResultadoOperacion<DecisionCanonica> crear(
            String identificadorOrden, byte[] hashOrden, byte[] firmaOriginal,
            String identificadorSupervisor, String identificadorClaveSupervisor, Decision decision,
            String identificadorSesion,
            String identificadorDesafio, long version) throws NoSuchAlgorithmException {
        ResultadoOperacion<DecisionCanonica> decisionCanonica = ResultadoOperacion.rechazado();
        if (esContextoValido(identificadorOrden, identificadorSupervisor, identificadorClaveSupervisor)
                && esEvidenciaValida(hashOrden, firmaOriginal)
                && decision != null && esRetoValido(identificadorSesion, identificadorDesafio, version)) {
            byte[] hashFirmaOriginal = MessageDigest.getInstance("SHA-256").digest(firmaOriginal);
            decisionCanonica = ResultadoOperacion.aceptado(new DecisionCanonica(identificadorOrden,
                    hashOrden, hashFirmaOriginal,
                    identificadorSupervisor, identificadorClaveSupervisor, decision, identificadorSesion,
                    identificadorDesafio, version));
        }
        return decisionCanonica;
    }

    private static boolean esContextoValido(String identificadorOrden, String identificadorSupervisor,
            String identificadorClave) {
        return CodificacionCanonica.esUuidCanonico(identificadorOrden)
                && CodificacionCanonica.esUuidCanonico(identificadorSupervisor)
                && CodificacionCanonica.esIdentificadorClave(identificadorClave);
    }

    private static boolean esEvidenciaValida(byte[] hashOrden, byte[] firmaOriginal) {
        return hashOrden != null && hashOrden.length == 32 && firmaOriginal != null
                && firmaOriginal.length >= 256 && firmaOriginal.length <= 1024;
    }

    private static boolean esRetoValido(String identificadorSesion, String identificadorDesafio, long version) {
        return CodificacionCanonica.esUuidCanonico(identificadorSesion) && identificadorDesafio != null
                && identificadorDesafio.matches("[0-9a-f]{32}")
                && version >= 1 && version <= 0xffffffffL;
    }

    public byte[] obtenerBytesCanonicos() throws IOException {
        ByteArrayOutputStream bytesCanonicos = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(bytesCanonicos)) {
            CodificacionCanonica.escribirTexto(salida, "SV-DECISION-v1");
            CodificacionCanonica.escribirTexto(salida, identificadorOrden);
            salida.write(hashOrden);
            salida.write(hashFirmaOriginal);
            CodificacionCanonica.escribirTexto(salida, identificadorSupervisor);
            CodificacionCanonica.escribirTexto(salida, identificadorClaveSupervisor);
            CodificacionCanonica.escribirTexto(salida, decision.name());
            CodificacionCanonica.escribirTexto(salida, identificadorSesion);
            CodificacionCanonica.escribirTexto(salida, identificadorDesafio);
            salida.writeInt((int) version);
        }
        return bytesCanonicos.toByteArray();
    }
}
