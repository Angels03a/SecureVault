package securevault.core.persistencia;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.protocolo.AccionProtocolo;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;

/** Reutiliza AES-GCM y concentra comprobacion de evidencia y limpieza de texto claro financiero. */
final class CifradoEvidenciaFinanciera {
    private final CifradoReposo cifrado;

    CifradoEvidenciaFinanciera(CifradoReposo cifrado) {
        this.cifrado = cifrado;
    }

    byte[] descifrarCampo(CampoCifrado campo, UUID fila, byte[] sobre) throws GeneralSecurityException {
        ResultadoOperacion<byte[]> lectura = cifrado.descifrar(campo, fila, sobre);
        if (!lectura.esAceptado()) {
            throw new GeneralSecurityException("Campo almacenado no autenticado");
        }
        return lectura.obtenerValor();
    }

    byte[] cifrarCampo(CampoCifrado campo, UUID fila, byte[] claro) throws GeneralSecurityException {
        byte[] contenidoCifrado;
        try {
            ResultadoOperacion<byte[]> resultado = cifrado.cifrar(campo, fila, claro);
            if (!resultado.esAceptado()) {
                throw new GeneralSecurityException("Cifrado de evidencia no confirmado: " + resultado.obtenerEstado());
            }
            contenidoCifrado = resultado.obtenerValor();
        } finally {
            Arrays.fill(claro, (byte) 0);
        }
        return contenidoCifrado;
    }

    // Cuatro parametros: contexto AAD (campo y fila), evidencia esperada y sobre almacenado.
    void comprobarCifrado(CampoCifrado campo, UUID fila, byte[] esperado, byte[] sobre)
            throws GeneralSecurityException {
        try {
            byte[] claro = descifrarCampo(campo, fila, sobre);
            try {
                if (!MessageDigest.isEqual(esperado, claro)) {
                    throw new GeneralSecurityException("Campo almacenado no coincide con la evidencia");
                }
            } finally {
                Arrays.fill(claro, (byte) 0);
            }
        } finally {
            Arrays.fill(esperado, (byte) 0);
        }
    }

    // Cinco campos independientes; conserva el formato de creacion y separa el dominio de resolucion.
    static byte[] construirVinculo(AccionProtocolo accion, String actor, UUID solicitud, String orden,
            byte[] digest)
            throws GeneralSecurityException {
        String formatoUuid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
        if (actor == null || !actor.matches(formatoUuid) || orden == null || !orden.matches(formatoUuid)
                || solicitud == null || digest == null || digest.length != 32) {
            throw new GeneralSecurityException("Vinculo de idempotencia invalido");
        }
        byte[] etiqueta = obtenerDominio(accion).getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(etiqueta.length + 3 * 36 + 32).put(etiqueta)
                .put(actor.getBytes(StandardCharsets.US_ASCII))
                .put(solicitud.toString().getBytes(StandardCharsets.US_ASCII))
                .put(orden.getBytes(StandardCharsets.US_ASCII)).put(digest).array();
    }

    private static String obtenerDominio(AccionProtocolo accion) throws GeneralSecurityException {
        String dominio;
        if (accion == AccionProtocolo.CREATE_ORDER) {
            dominio = "SV-IDEMPOTENCY-CREATE-RECORD-v1";
        } else if (accion == AccionProtocolo.RESOLVE_ORDER) {
            dominio = "SV-IDEMPOTENCY-RESOLVE-RECORD-v1";
        } else {
            throw new GeneralSecurityException("Accion de idempotencia invalida");
        }
        return dominio;
    }
}
