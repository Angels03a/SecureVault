package securevault.common.transporte;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;

/** Categorias de diagnostico sin mensajes de proveedores, rutas ni material secreto. */
public final class DiagnosticoArranque {
    private DiagnosticoArranque() {
    }

    public static String describirEntradaSalida(IOException excepcion) {
        String motivo = "Fallo de entrada/salida";
        if (excepcion instanceof NoSuchFileException) {
            motivo = "Archivo de identidad o confianza no encontrado";
        } else if (excepcion instanceof AccessDeniedException) {
            motivo = "Acceso denegado al archivo de seguridad";
        } else if (excepcion.getCause() instanceof UnrecoverableKeyException) {
            motivo = "No se pudo recuperar la clave del almacen";
        }
        return motivo;
    }

    public static String describirCriptografia(GeneralSecurityException excepcion) {
        String motivo = "Fallo criptografico no clasificado";
        if (excepcion instanceof CertificateExpiredException) {
            motivo = "Certificado caducado";
        } else if (excepcion instanceof CertificateNotYetValidException) {
            motivo = "Certificado aun no vigente";
        } else if (excepcion instanceof CertificateException) {
            motivo = "Certificado invalido";
        } else if (excepcion instanceof UnrecoverableKeyException) {
            motivo = "No se pudo recuperar la clave privada";
        } else if (excepcion instanceof KeyStoreException) {
            motivo = "Almacen criptografico invalido";
        } else if (excepcion instanceof InvalidKeyException) {
            motivo = "Clave criptografica invalida o no admitida";
        } else if (excepcion instanceof NoSuchAlgorithmException) {
            motivo = "Algoritmo criptografico no disponible";
        }
        return motivo;
    }
}
