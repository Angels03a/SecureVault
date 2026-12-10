package securevault.common.transporte;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Enumeration;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;

public final class IdentidadTls {

    private final KeyManager[] gestoresClaves;

    private IdentidadTls(KeyManager[] gestoresClaves) {
        this.gestoresClaves = gestoresClaves.clone();
    }

    /**
     * Carga una identidad privada exclusiva y limpia la contrasena incluso si falla la carga.
     */
    public static IdentidadTls cargar(Path rutaAlmacen, char[] contrasena)
            throws IOException, GeneralSecurityException {
        if (contrasena == null) {
            throw new IllegalArgumentException("Contraseña de almacén requerida");
        }
        IdentidadTls identidad;
        try (InputStream entrada = Files.newInputStream(rutaAlmacen)) {
            KeyStore almacen = KeyStore.getInstance("PKCS12");
            almacen.load(entrada, contrasena);
            validarAlmacen(almacen);
            KeyManagerFactory fabricaGestores = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            fabricaGestores.init(almacen, contrasena);
            identidad = new IdentidadTls(fabricaGestores.getKeyManagers());
        } finally {
            Arrays.fill(contrasena, '\0');
        }
        return identidad;
    }

    private static void validarAlmacen(KeyStore almacen) throws GeneralSecurityException {
        Enumeration<String> aliasDisponibles = almacen.aliases();
        if (almacen.size() != 1 || !aliasDisponibles.hasMoreElements()) {
            throw new KeyStoreException("Se requiere una identidad TLS exclusiva");
        }
        String alias = aliasDisponibles.nextElement();
        if (!almacen.isKeyEntry(alias) || !(almacen.getCertificate(alias) instanceof X509Certificate)) {
            throw new KeyStoreException("Identidad TLS inválida");
        }
        X509Certificate certificado = (X509Certificate) almacen.getCertificate(alias);
        validarCertificado(certificado);
    }

    static void validarCertificado(X509Certificate certificado) throws GeneralSecurityException {
        certificado.checkValidity();
        if (!(certificado.getPublicKey() instanceof RSAPublicKey) || certificado.getBasicConstraints() >= 0) {
            throw new CertificateException("Se requiere certificado final RSA");
        }
        RSAPublicKey clavePublica = (RSAPublicKey) certificado.getPublicKey();
        if (clavePublica.getModulus().bitLength() < 2048) {
            throw new CertificateException("Longitud de clave RSA insuficiente");
        }
    }

    KeyManager[] obtenerGestoresClaves() {
        return gestoresClaves.clone();
    }
}
