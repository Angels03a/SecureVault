package securevault.common.dominio;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.security.NoSuchAlgorithmException;
import securevault.common.protocolo.ResultadoOperacion;

/** Representacion SV-DECISION-v1; no sustituye la verificacion de estado, identidad ni MFA en Core. */
public final class DecisionCanonica {
    public static final int MAX_BYTES_CANONICOS = 512;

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
        this.hashFirmaOriginal = hashFirmaOriginal.clone();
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

    /** Solo acepta la representacion binaria exacta del contrato. La firma se comprueba aparte. */
    public static ResultadoOperacion<DecisionCanonica> interpretar(byte[] contenido) {
        ResultadoOperacion<DecisionCanonica> resultado = ResultadoOperacion.rechazado();
        if (contenido != null && contenido.length <= MAX_BYTES_CANONICOS) {
            resultado = interpretarCampos(ByteBuffer.wrap(contenido).asReadOnlyBuffer());
        }
        return resultado;
    }

    private static ResultadoOperacion<DecisionCanonica> interpretarCampos(ByteBuffer lector) {
        String etiqueta = leerAscii(lector, 14);
        String orden = leerAscii(lector, 36);
        byte[] hash = leerBytes(lector, 32);
        byte[] hashFirma = leerBytes(lector, 32);
        String supervisor = leerAscii(lector, 36);
        String clave = leerAscii(lector, 64);
        String nombreDecision = leerAscii(lector, 10);
        String sesion = leerAscii(lector, 36);
        String desafio = leerAscii(lector, 32);
        long version = 0;
        if (lector.remaining() == Integer.BYTES) {
            version = Integer.toUnsignedLong(lector.getInt());
        }
        ResultadoOperacion<DecisionCanonica> resultado = ResultadoOperacion.rechazado();
        if ("SV-DECISION-v1".equals(etiqueta) && esContextoValido(orden, supervisor, clave)
                && hash.length == 32 && hashFirma.length == 32 && esRetoValido(sesion, desafio, version)) {
            for (Decision candidata : Decision.values()) {
                if (candidata.name().equals(nombreDecision)) {
                    resultado = ResultadoOperacion.aceptado(new DecisionCanonica(orden, hash, hashFirma,
                            supervisor, clave, candidata, sesion, desafio, version));
                }
            }
        }
        return resultado;
    }

    private static String leerAscii(ByteBuffer lector, int maximo) {
        String texto = "";
        if (lector.remaining() >= Integer.BYTES) {
            int longitud = lector.getInt();
            if (longitud > 0 && longitud <= maximo) {
                byte[] bytes = leerBytes(lector, longitud);
                boolean esAscii = bytes.length == longitud;
                for (byte caracter : bytes) {
                    esAscii = esAscii && caracter >= 33 && caracter <= 126;
                }
                if (esAscii) {
                    texto = new String(bytes, StandardCharsets.US_ASCII);
                }
            }
        }
        if (texto.isEmpty()) {
            lector.position(lector.limit());
        }
        return texto;
    }

    private static byte[] leerBytes(ByteBuffer lector, int longitud) {
        byte[] bytes = new byte[0];
        if (lector.remaining() >= longitud) {
            bytes = new byte[longitud];
            lector.get(bytes);
        } else {
            lector.position(lector.limit());
        }
        return bytes;
    }

    public String obtenerIdentificadorOrden() {
        return identificadorOrden;
    }

    public byte[] obtenerHashOrden() {
        return hashOrden.clone();
    }

    public String obtenerIdentificadorSupervisor() {
        return identificadorSupervisor;
    }

    public String obtenerIdentificadorClaveSupervisor() {
        return identificadorClaveSupervisor;
    }

    public Decision obtenerDecision() {
        return decision;
    }

    public String obtenerIdentificadorSesion() {
        return identificadorSesion;
    }

    public String obtenerIdentificadorDesafio() {
        return identificadorDesafio;
    }

    public long obtenerVersion() {
        return version;
    }

    public boolean coincideEvidencia(byte[] hash, byte[] firmaOriginal) throws NoSuchAlgorithmException {
        boolean coincide = esEvidenciaValida(hash, firmaOriginal);
        if (coincide) {
            byte[] digestFirma = MessageDigest.getInstance("SHA-256").digest(firmaOriginal);
            try {
                coincide = MessageDigest.isEqual(hashOrden, hash) && MessageDigest.isEqual(hashFirmaOriginal,
                        digestFirma);
            } finally {
                Arrays.fill(digestFirma, (byte) 0);
            }
        }
        return coincide;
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
