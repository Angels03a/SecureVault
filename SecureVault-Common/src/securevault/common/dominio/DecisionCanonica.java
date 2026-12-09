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

    private final String orden;
    private final byte[] hashOrden;
    private final byte[] hashFirmaOriginal;
    private final String supervisor;
    private final String llaveSupervisor;
    private final Decision decision;
    private final String sesion;
    private final String desafio;
    private final long version;

    private DecisionCanonica(String orden, byte[] hashOrden, byte[] hashFirmaOriginal, String supervisor,
            String llaveSupervisor, Decision decision, String sesion, String desafio, long version) {
        this.orden = orden;
        this.hashOrden = hashOrden.clone();
        this.hashFirmaOriginal = hashFirmaOriginal;
        this.supervisor = supervisor;
        this.llaveSupervisor = llaveSupervisor;
        this.decision = decision;
        this.sesion = sesion;
        this.desafio = desafio;
        this.version = version;
    }

    // Los campos independientes pertenecen al contrato firmado, no a un DTO de transporte mutable.
    public static ResultadoOperacion<DecisionCanonica> crear(String orden, byte[] hashOrden, byte[] firmaOriginal,
            String supervisor, String llaveSupervisor, Decision decision, String sesion, String desafio,
            long version) throws NoSuchAlgorithmException {
        ResultadoOperacion<DecisionCanonica> resultado = ResultadoOperacion.rechazado();
        if (esContextoValido(orden, supervisor, llaveSupervisor) && esEvidenciaValida(hashOrden, firmaOriginal)
                && decision != null && esRetoValido(sesion, desafio, version)) {
            byte[] hashFirma = MessageDigest.getInstance("SHA-256").digest(firmaOriginal);
            resultado = ResultadoOperacion.aceptado(new DecisionCanonica(orden, hashOrden, hashFirma,
                    supervisor, llaveSupervisor, decision, sesion, desafio, version));
        }
        return resultado;
    }

    private static boolean esContextoValido(String orden, String supervisor, String llave) {
        return CodificacionCanonica.esUuidCanonico(orden) && CodificacionCanonica.esUuidCanonico(supervisor)
                && CodificacionCanonica.esIdentificadorClave(llave);
    }

    private static boolean esEvidenciaValida(byte[] hashOrden, byte[] firmaOriginal) {
        return hashOrden != null && hashOrden.length == 32 && firmaOriginal != null
                && firmaOriginal.length >= 256 && firmaOriginal.length <= 1024;
    }

    private static boolean esRetoValido(String sesion, String desafio, long version) {
        return CodificacionCanonica.esUuidCanonico(sesion) && desafio != null && desafio.matches("[0-9a-f]{32}")
                && version >= 1 && version <= 0xffffffffL;
    }

    public byte[] obtenerBytesCanonicos() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(bytes)) {
            CodificacionCanonica.escribirTexto(salida, "SV-DECISION-v1");
            CodificacionCanonica.escribirTexto(salida, orden);
            salida.write(hashOrden);
            salida.write(hashFirmaOriginal);
            CodificacionCanonica.escribirTexto(salida, supervisor);
            CodificacionCanonica.escribirTexto(salida, llaveSupervisor);
            CodificacionCanonica.escribirTexto(salida, decision.name());
            CodificacionCanonica.escribirTexto(salida, sesion);
            CodificacionCanonica.escribirTexto(salida, desafio);
            salida.writeInt((int) version);
        }
        return bytes.toByteArray();
    }
}
