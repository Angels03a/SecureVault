package securevault.common.transport;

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

public final class TlsIdentity {

    private final KeyManager[] keyManagers;

    private TlsIdentity(KeyManager[] keyManagers) {
        this.keyManagers = keyManagers.clone();
    }

    /**
     * Loads a single private identity. Takes ownership of the password and clears it even on failure.
     */
    public static TlsIdentity load(Path path, char[] password) throws IOException, GeneralSecurityException {
        if (password == null) {
            throw new IllegalArgumentException("Contraseña de almacén requerida");
        }
        TlsIdentity identity;
        try (InputStream input = Files.newInputStream(path)) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(input, password);
            validateStore(store);
            KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            factory.init(store, password);
            identity = new TlsIdentity(factory.getKeyManagers());
        } finally {
            Arrays.fill(password, '\0');
        }
        return identity;
    }

    private static void validateStore(KeyStore store) throws GeneralSecurityException {
        Enumeration<String> aliases = store.aliases();
        if (store.size() != 1 || !aliases.hasMoreElements()) {
            throw new KeyStoreException("Se requiere una identidad TLS exclusiva");
        }
        String alias = aliases.nextElement();
        if (!store.isKeyEntry(alias) || !(store.getCertificate(alias) instanceof X509Certificate)) {
            throw new KeyStoreException("Identidad TLS inválida");
        }
        X509Certificate certificate = (X509Certificate) store.getCertificate(alias);
        validateCertificate(certificate);
    }

    static void validateCertificate(X509Certificate certificate) throws GeneralSecurityException {
        certificate.checkValidity();
        if (!(certificate.getPublicKey() instanceof RSAPublicKey) || certificate.getBasicConstraints() >= 0) {
            throw new CertificateException("Se requiere certificado final RSA");
        }
        RSAPublicKey publicKey = (RSAPublicKey) certificate.getPublicKey();
        if (publicKey.getModulus().bitLength() < 2048) {
            throw new CertificateException("Longitud de clave RSA insuficiente");
        }
    }

    KeyManager[] getKeyManagers() {
        return keyManagers.clone();
    }
}
