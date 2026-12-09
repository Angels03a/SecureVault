package securevault.common.seguridad;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAKey;
import securevault.common.protocolo.ResultadoOperacion;

/** Firma SHA256withRSA de bytes canonicos; no autentica por si sola la procedencia de la clave. */
public final class FirmaDigital {
    private static final int MIN_BITS_RSA = 2048;
    private static final int MAX_BITS_RSA = 8192;

    private FirmaDigital() {
    }

    public static ResultadoOperacion<byte[]> firmar(PrivateKey clave, byte[] contenido)
            throws GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = ResultadoOperacion.rechazado();
        if (esClaveValida(clave) && contenido != null && contenido.length > 0) {
            Signature mecanismo = Signature.getInstance("SHA256withRSA");
            mecanismo.initSign(clave);
            mecanismo.update(contenido);
            firma = ResultadoOperacion.aceptado(mecanismo.sign());
        }
        return firma;
    }

    public static boolean verificar(PublicKey clave, byte[] contenido, byte[] firma)
            throws GeneralSecurityException {
        boolean valida = false;
        if (esClaveValida(clave) && contenido != null && contenido.length > 0 && firma != null
                && esFirmaValida((RSAKey) clave, firma)) {
            Signature mecanismo = Signature.getInstance("SHA256withRSA");
            mecanismo.initVerify(clave);
            mecanismo.update(contenido);
            valida = mecanismo.verify(firma);
        }
        return valida;
    }

    private static boolean esFirmaValida(RSAKey clave, byte[] firma) {
        int longitud = (clave.getModulus().bitLength() + 7) / 8;
        return firma.length == longitud && new BigInteger(1, firma).compareTo(clave.getModulus()) < 0;
    }

    private static boolean esClaveValida(Key clave) {
        boolean valida = false;
        if (clave instanceof RSAKey && "RSA".equals(clave.getAlgorithm())) {
            int bits = ((RSAKey) clave).getModulus().bitLength();
            valida = bits >= MIN_BITS_RSA && bits <= MAX_BITS_RSA;
        }
        return valida;
    }
}
