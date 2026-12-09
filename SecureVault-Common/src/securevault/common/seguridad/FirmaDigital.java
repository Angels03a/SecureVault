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

    public static ResultadoOperacion<byte[]> firmar(PrivateKey claveRsa, byte[] contenidoFirmado)
            throws GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = ResultadoOperacion.rechazado();
        if (esClaveValida(claveRsa) && contenidoFirmado != null && contenidoFirmado.length > 0) {
            Signature algoritmoFirma = Signature.getInstance("SHA256withRSA");
            algoritmoFirma.initSign(claveRsa);
            algoritmoFirma.update(contenidoFirmado);
            firma = ResultadoOperacion.aceptado(algoritmoFirma.sign());
        }
        return firma;
    }

    public static boolean verificar(PublicKey claveRsa, byte[] contenidoFirmado, byte[] firma)
            throws GeneralSecurityException {
        boolean esValida = false;
        if (esClaveValida(claveRsa) && contenidoFirmado != null && contenidoFirmado.length > 0 && firma != null
                && esFirmaBienFormada((RSAKey) claveRsa, firma)) {
            Signature algoritmoFirma = Signature.getInstance("SHA256withRSA");
            algoritmoFirma.initVerify(claveRsa);
            algoritmoFirma.update(contenidoFirmado);
            esValida = algoritmoFirma.verify(firma);
        }
        return esValida;
    }

    private static boolean esFirmaBienFormada(RSAKey claveRsa, byte[] firma) {
        int longitud = (claveRsa.getModulus().bitLength() + 7) / 8;
        return firma.length == longitud && new BigInteger(1, firma).compareTo(claveRsa.getModulus()) < 0;
    }

    private static boolean esClaveValida(Key claveRsa) {
        boolean esValida = false;
        if (claveRsa instanceof RSAKey && "RSA".equals(claveRsa.getAlgorithm())) {
            int bits = ((RSAKey) claveRsa).getModulus().bitLength();
            esValida = bits >= MIN_BITS_RSA && bits <= MAX_BITS_RSA;
        }
        return esValida;
    }
}
