package securevault.client.seguridad;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;

/** Custodia local PKCS12 exclusiva de firma. No entrega privadas ni conserva la contrasena recibida. */
public final class CustodiaClaveFirma {
    private static final String ALIAS_FIRMA = "firma";
    private static final int MAX_BYTES_ALMACEN = 1024 * 1024;

    private CustodiaClaveFirma() {
    }

    public static ResultadoOperacion<byte[]> firmar(Path archivo, char[] contrasena, byte[] contenido)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<byte[]> firma = ResultadoOperacion.rechazado();
        try {
            if (contenido != null && contenido.length > 0) {
                KeyPair par = cargar(archivo, contrasena);
                firma = FirmaDigital.firmar(par.getPrivate(), contenido);
            }
        } finally {
            limpiar(contrasena);
        }
        return firma;
    }

    public static byte[] exportarPublica(Path archivo, char[] contrasena) throws IOException, GeneralSecurityException {
        byte[] spki;
        try {
            spki = cargar(archivo, contrasena).getPublic().getEncoded();
        } finally {
            limpiar(contrasena);
        }
        return spki;
    }

    private static KeyPair cargar(Path archivo, char[] contrasena) throws IOException, GeneralSecurityException {
        if (archivo == null || !archivo.isAbsolute() || contrasena == null || contrasena.length == 0) {
            throw new IllegalArgumentException("Configuracion de custodia incompleta");
        }
        if (!Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Almacen de firma no regular o ausente");
        }
        byte[] almacen = leerAcotado(archivo);
        KeyPair par;
        try (InputStream entrada = new ByteArrayInputStream(almacen)) {
            KeyStore custodia = KeyStore.getInstance("PKCS12");
            custodia.load(entrada, contrasena);
            par = extraerPar(custodia, contrasena);
        } finally {
            Arrays.fill(almacen, (byte) 0);
        }
        return par;
    }

    private static byte[] leerAcotado(Path archivo) throws IOException {
        byte[] buffer = new byte[MAX_BYTES_ALMACEN + 1];
        byte[] almacen;
        try (InputStream entrada = Files.newInputStream(archivo, LinkOption.NOFOLLOW_LINKS)) {
            int leidos = 0;
            int cantidad = entrada.read(buffer, leidos, buffer.length - leidos);
            while (cantidad > 0 && leidos + cantidad < buffer.length) {
                leidos += cantidad;
                cantidad = entrada.read(buffer, leidos, buffer.length - leidos);
            }
            if (cantidad > 0 || leidos == 0) {
                throw new IOException("Tamano de almacen de firma invalido");
            }
            almacen = Arrays.copyOf(buffer, leidos);
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
        return almacen;
    }

    private static KeyPair extraerPar(KeyStore custodia, char[] contrasena) throws GeneralSecurityException {
        if (custodia.size() != 1 || !custodia.isKeyEntry(ALIAS_FIRMA)) {
            throw new KeyStoreException("Se requiere una identidad de firma exclusiva");
        }
        Certificate certificado = custodia.getCertificate(ALIAS_FIRMA);
        Key privada = custodia.getKey(ALIAS_FIRMA, contrasena);
        if (!(certificado instanceof X509Certificate) || !(privada instanceof PrivateKey)) {
            throw new KeyStoreException("Identidad PKCS12 de firma invalida");
        }
        X509Certificate identidad = (X509Certificate) certificado;
        comprobarCertificado(identidad);
        KeyPair par = new KeyPair(identidad.getPublicKey(), (PrivateKey) privada);
        comprobarPar(par);
        return par;
    }

    private static void comprobarCertificado(X509Certificate certificado) throws GeneralSecurityException {
        certificado.checkValidity();
        boolean[] usos = certificado.getKeyUsage();
        if (!(certificado.getPublicKey() instanceof RSAPublicKey) || certificado.getBasicConstraints() >= 0
                || !esUsoExclusivoFirma(usos) || certificado.getExtendedKeyUsage() != null) {
            throw new KeyStoreException("Certificado no exclusivo de firma de documentos");
        }
        if (!ClavePublicaFirma.esRsaValida((RSAPublicKey) certificado.getPublicKey())) {
            throw new KeyStoreException("Longitud RSA de firma invalida");
        }
    }

    private static boolean esUsoExclusivoFirma(boolean[] usos) {
        boolean esExclusivo = usos != null && usos.length > 0 && usos[0];
        int indice = 1;
        while (esExclusivo && indice < usos.length) {
            esExclusivo = !usos[indice];
            indice++;
        }
        return esExclusivo;
    }

    private static void comprobarPar(KeyPair par) throws GeneralSecurityException {
        byte[] reto = new byte[32];
        new SecureRandom().nextBytes(reto);
        ResultadoOperacion<byte[]> prueba = FirmaDigital.firmar(par.getPrivate(), reto);
        if (!prueba.esAceptado() || !FirmaDigital.verificar(par.getPublic(), reto, prueba.obtenerValor())) {
            throw new KeyStoreException("La privada no corresponde a la identidad de firma");
        }
    }

    private static void limpiar(char[] contrasena) {
        if (contrasena != null) {
            Arrays.fill(contrasena, '\0');
        }
    }
}
