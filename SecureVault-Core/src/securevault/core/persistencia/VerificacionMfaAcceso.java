package securevault.core.persistencia;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import java.util.regex.Pattern;

/** Metadatos de la verificacion; no contiene contrasena, semilla ni codigo TOTP. */
final class VerificacionMfaAcceso {
    static final int MAX_FALLOS = 3;
    static final long SEGUNDOS_VIGENCIA = 90;
    private static final Pattern FORMATO_IDENTIFICADOR = Pattern.compile("[0-9a-f]{32}");
    private static final char[] HEXADECIMAL = "0123456789abcdef".toCharArray();

    private final String identificador;
    private final UUID identificadorUsuario;
    private final long creadaUtc;
    private final long venceUtc;
    private final int intentosFallidos;
    private final boolean completada;

    VerificacionMfaAcceso(String identificador, UUID identificadorUsuario, long creadaUtc, long venceUtc,
            int intentosFallidos, boolean completada) {
        if (!esIdentificadorValido(identificador) || identificadorUsuario == null || creadaUtc < 0
                || venceUtc <= creadaUtc || intentosFallidos < 0 || intentosFallidos > MAX_FALLOS) {
            throw new IllegalArgumentException("Verificacion MFA almacenada invalida");
        }
        this.identificador = identificador;
        this.identificadorUsuario = identificadorUsuario;
        this.creadaUtc = creadaUtc;
        this.venceUtc = venceUtc;
        this.intentosFallidos = intentosFallidos;
        this.completada = completada;
    }

    static VerificacionMfaAcceso crear(UUID identificadorUsuario, long instante, SecureRandom generadorSeguro) {
        return new VerificacionMfaAcceso(generarIdentificador(generadorSeguro), identificadorUsuario, instante,
                Math.addExact(instante, SEGUNDOS_VIGENCIA), 0, false);
    }

    /** Identificador de 128 bits aleatorios, compartido por los retos de acceso y decision. */
    static String generarIdentificador(SecureRandom generadorSeguro) {
        byte[] aleatorios = new byte[16];
        char[] caracteres = new char[32];
        String identificador;
        generadorSeguro.nextBytes(aleatorios);
        try {
            for (int indice = 0; indice < aleatorios.length; indice++) {
                int valor = aleatorios[indice] & 0xff;
                caracteres[indice * 2] = HEXADECIMAL[valor >>> 4];
                caracteres[indice * 2 + 1] = HEXADECIMAL[valor & 0x0f];
            }
            // El identificador no contiene la semilla ni el codigo TOTP.
            identificador = new String(caracteres);
        } finally {
            Arrays.fill(aleatorios, (byte) 0);
            Arrays.fill(caracteres, '\0');
        }
        return identificador;
    }

    static boolean esIdentificadorValido(String identificador) {
        return identificador != null && FORMATO_IDENTIFICADOR.matcher(identificador).matches();
    }

    boolean admiteCodigo(long instante) {
        return !completada && intentosFallidos < MAX_FALLOS && instante >= creadaUtc && instante < venceUtc;
    }

    String obtenerIdentificador() {
        return identificador;
    }

    UUID obtenerIdentificadorUsuario() {
        return identificadorUsuario;
    }

    long obtenerCreadaUtc() {
        return creadaUtc;
    }

    long obtenerVenceUtc() {
        return venceUtc;
    }
}
