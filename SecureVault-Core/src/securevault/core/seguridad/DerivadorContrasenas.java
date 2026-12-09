package securevault.core.seguridad;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import securevault.common.protocolo.ResultadoOperacion;

/** Esquema v1: PBKDF2-HMAC-SHA256 con sal individual y coste acotado. */
public final class DerivadorContrasenas {
    public static final int VERSION_DERIVACION = 1;
    public static final int ITERACIONES_PBKDF2 = 600000;
    public static final int BYTES_SAL = 16;
    public static final int BYTES_HASH = 32;
    private static final int MAX_CARACTERES = 128;
    private final SecureRandom generadorSeguro = new SecureRandom();

    public byte[] generarSal() {
        byte[] sal = new byte[BYTES_SAL];
        generadorSeguro.nextBytes(sal);
        return sal;
    }

    /** El consumidor limpia la contrasena y el hash devuelto; no se modifican sus caracteres. */
    public ResultadoOperacion<byte[]> derivar(char[] contrasena, byte[] sal, int iteraciones)
            throws GeneralSecurityException {
        ResultadoOperacion<byte[]> hash = ResultadoOperacion.rechazado();
        if (esEntradaValida(contrasena, sal, iteraciones)) {
            PBEKeySpec especificacion = new PBEKeySpec(contrasena, sal, iteraciones, BYTES_HASH * Byte.SIZE);
            try {
                SecretKeyFactory fabrica = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                hash = ResultadoOperacion.aceptado(fabrica.generateSecret(especificacion).getEncoded());
            } finally {
                especificacion.clearPassword();
            }
        }
        return hash;
    }

    /** La version 1 fija el coste; una futura politica requiere revision explicita. */
    public boolean esConfiguracionValida(int version, int iteraciones) {
        return version == VERSION_DERIVACION && iteraciones == ITERACIONES_PBKDF2;
    }

    public boolean coincideHash(byte[] hashCalculado, byte[] hashAlmacenado) {
        return hashCalculado != null && hashAlmacenado != null && hashCalculado.length == BYTES_HASH
                && hashAlmacenado.length == BYTES_HASH && MessageDigest.isEqual(hashCalculado, hashAlmacenado);
    }

    private boolean esEntradaValida(char[] contrasena, byte[] sal, int iteraciones) {
        return contrasena != null && contrasena.length > 0 && contrasena.length <= MAX_CARACTERES
                && sal != null && sal.length == BYTES_SAL && iteraciones == ITERACIONES_PBKDF2;
    }
}
