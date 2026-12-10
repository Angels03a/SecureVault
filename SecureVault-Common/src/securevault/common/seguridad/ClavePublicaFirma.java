package securevault.common.seguridad;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.protocolo.ResultadoOperacion;

/** Identidad y vigencia de una clave publica; no implica confianza hasta autenticar el manifiesto. */
public final class ClavePublicaFirma {
    static final int MAX_BYTES_SPKI = 2048;
    private final UUID identificadorUsuario;
    private final String identificadorClave;
    private final RSAPublicKey clave;
    private final byte[] huella;
    private final long vigenteDesde;
    private final long vigenteHasta;
    private final long revocadaDesde;

    private ClavePublicaFirma(UUID identificadorUsuario, String identificadorClave, RSAPublicKey clave,
            byte[] huella, long vigenteDesde, long vigenteHasta, long revocadaDesde) {
        this.identificadorUsuario = identificadorUsuario;
        this.identificadorClave = identificadorClave;
        this.clave = clave;
        this.huella = huella;
        this.vigenteDesde = vigenteDesde;
        this.vigenteHasta = vigenteHasta;
        this.revocadaDesde = revocadaDesde;
    }

    // Excepcion de seis parametros: campos independientes del registro firmado, sin duplicar su modelo.
    public static ResultadoOperacion<ClavePublicaFirma> crear(UUID usuario, String identificadorClave,
            byte[] spki, long vigenteDesde, long vigenteHasta, long revocadaDesde) throws GeneralSecurityException {
        ResultadoOperacion<ClavePublicaFirma> resultado = ResultadoOperacion.rechazado();
        if (usuario != null && esIdentificadorValido(identificadorClave)
                && esPeriodoValido(vigenteDesde, vigenteHasta, revocadaDesde)) {
            ResultadoOperacion<RSAPublicKey> clave = interpretarClave(spki);
            if (clave.esAceptado()) {
                RSAPublicKey publica = clave.obtenerValor();
                byte[] huella = calcularHuella(publica.getEncoded());
                resultado = ResultadoOperacion.aceptado(new ClavePublicaFirma(usuario, identificadorClave,
                        publica, huella, vigenteDesde, vigenteHasta, revocadaDesde));
            }
        }
        return resultado;
    }

    public static ResultadoOperacion<RSAPublicKey> interpretarClave(byte[] spki) throws GeneralSecurityException {
        ResultadoOperacion<RSAPublicKey> resultado = ResultadoOperacion.rechazado();
        if (spki != null && spki.length > 0 && spki.length <= MAX_BYTES_SPKI) {
            byte[] copia = spki.clone();
            try {
                PublicKey publica = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(copia));
                if (publica instanceof RSAPublicKey && Arrays.equals(copia, publica.getEncoded())) {
                    RSAPublicKey rsa = (RSAPublicKey) publica;
                    if (esRsaValida(rsa)) {
                        resultado = ResultadoOperacion.aceptado(rsa);
                    }
                }
            } catch (InvalidKeySpecException excepcion) {
                // DER no reconocido: entrada invalida, no un fallo del proveedor.
                resultado = ResultadoOperacion.rechazado();
            }
        }
        return resultado;
    }

    public static boolean esRsaValida(RSAPublicKey clave) {
        return clave != null && "RSA".equals(clave.getAlgorithm()) && clave.getModulus().bitLength() >= 2048
                && clave.getModulus().bitLength() <= 8192 && clave.getModulus().testBit(0)
                && clave.getPublicExponent().compareTo(BigInteger.valueOf(65537)) >= 0
                && clave.getPublicExponent().testBit(0)
                && clave.getPublicExponent().compareTo(clave.getModulus()) < 0;
    }

    public static byte[] calcularHuella(byte[] spki) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(spki);
    }

    static boolean esIdentificadorValido(String identificador) {
        return identificador != null && identificador.matches("[!-~]{1,64}");
    }

    private static boolean esPeriodoValido(long desde, long hasta, long revocada) {
        return desde > 0 && hasta > desde && (revocada == 0 || revocada >= desde);
    }

    public UUID obtenerUsuario() {
        return identificadorUsuario;
    }

    public String obtenerIdentificadorClave() {
        return identificadorClave;
    }

    public RSAPublicKey obtenerClave() {
        return clave;
    }

    public byte[] obtenerHuella() {
        return huella.clone();
    }

    public long obtenerVigenteDesde() {
        return vigenteDesde;
    }

    public long obtenerVigenteHasta() {
        return vigenteHasta;
    }

    public long obtenerRevocadaDesde() {
        return revocadaDesde;
    }

    /** Una revocacion bloquea nuevas firmas aunque su fecha declarada sea posterior. */
    public boolean estaActiva(long instanteUtc) {
        return revocadaDesde == 0 && instanteUtc >= vigenteDesde && instanteUtc < vigenteHasta;
    }

    public boolean conservaHistoria(ClavePublicaFirma anterior) {
        return identificadorUsuario.equals(anterior.identificadorUsuario)
                && identificadorClave.equals(anterior.identificadorClave) && clave.equals(anterior.clave)
                && vigenteDesde == anterior.vigenteDesde && vigenteHasta == anterior.vigenteHasta
                && (anterior.revocadaDesde == 0 || revocadaDesde == anterior.revocadaDesde);
    }
}
