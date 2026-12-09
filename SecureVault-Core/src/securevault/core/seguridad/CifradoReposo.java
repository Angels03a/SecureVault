package securevault.core.seguridad;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ConfiguracionInvalidaException;
import securevault.common.protocolo.LimitesProtocolo;
import securevault.common.protocolo.ResultadoOperacion;

/** AES-256-GCM; el contexto esperado lo determina el Core, no el contenido almacenado. */
public final class CifradoReposo {
    private static final String ALGORITMO = "AES/GCM/NoPadding";
    private static final int VERSION = 1;
    private static final int BYTES_IV = 12;
    private static final int BYTES_TAG = 16;
    private static final int MAX_BYTES_CONTENIDO_CLARO = LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE;
    private final String identificadorClaveAes;
    private final byte[] identificadorClaveAscii;
    private final SecretKeySpec clave;
    private final byte[] huellaClaveAes;
    private final RegistroIv registroIv;
    private final SecureRandom generadorSeguro = new SecureRandom();

    public CifradoReposo(String identificadorClaveAes, byte[] clave, RegistroIv registroIv)
            throws GeneralSecurityException {
        if (identificadorClaveAes == null || !identificadorClaveAes.matches("[!-~]{1,64}") || clave == null
                || clave.length != 32 || registroIv == null) {
            throw new IllegalArgumentException("Configuracion AES invalida");
        }
        if (Cipher.getMaxAllowedKeyLength(ALGORITMO) < 256) {
            throw new InvalidKeyException("AES de 256 bits no disponible");
        }
        this.identificadorClaveAes = identificadorClaveAes;
        identificadorClaveAscii = identificadorClaveAes.getBytes(StandardCharsets.US_ASCII);
        this.clave = new SecretKeySpec(clave, "AES");
        huellaClaveAes = MessageDigest.getInstance("SHA-256").digest(clave);
        this.registroIv = registroIv;
    }

    public static CifradoReposo cargar(RegistroIv registroIv) throws GeneralSecurityException {
        String identificadorClaveAes = ConfiguracionEntorno.obtenerValorObligatorio("SV_AES_KID");
        String secreto = ConfiguracionEntorno.obtenerValorObligatorio("SV_AES_KEY_BASE64");
        if (!secreto.matches("[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")) {
            throw new ConfiguracionInvalidaException("Formato de clave AES invalido");
        }
        byte[] clave = Base64.getDecoder().decode(secreto);
        CifradoReposo cifrado;
        try {
            cifrado = new CifradoReposo(identificadorClaveAes, clave, registroIv);
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
        return cifrado;
    }

    /** El consumidor conserva la responsabilidad de limpiar el arreglo claro. */
    public ResultadoOperacion<byte[]> cifrar(CampoCifrado campo, UUID identificadorFila, byte[] contenidoClaro)
            throws GeneralSecurityException {
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        if (campo != null && identificadorFila != null && contenidoClaro != null
                && contenidoClaro.length <= MAX_BYTES_CONTENIDO_CLARO) {
            byte[] iv = new byte[BYTES_IV];
            generadorSeguro.nextBytes(iv);
            // Reservar incluso si el proceso falla despues: no reutilizar un IV ya consumido.
            ResultadoOperacion.Estado estadoReserva = registroIv.reservar(identificadorClaveAes,
                    huellaClaveAes.clone(), iv.clone());
            if (estadoReserva == ResultadoOperacion.Estado.ACEPTADO) {
                Cipher cifrador = prepararCifrador(Cipher.ENCRYPT_MODE, campo, identificadorFila, iv);
                byte[] contenidoCifrado = cifrador.doFinal(contenidoClaro);
                int longitud = 2 * Integer.BYTES + identificadorClaveAscii.length + BYTES_IV + contenidoCifrado.length;
                ByteBuffer sobreCifrado = ByteBuffer.allocate(longitud);
                sobreCifrado.putInt(VERSION).putInt(identificadorClaveAscii.length).put(identificadorClaveAscii)
                        .put(iv).put(contenidoCifrado);
                resultado = ResultadoOperacion.aceptado(sobreCifrado.array());
            } else if (estadoReserva != ResultadoOperacion.Estado.RECHAZADO) {
                resultado = ResultadoOperacion.fallido(estadoReserva);
            }
        }
        return resultado;
    }

    /** No entrega texto claro si la version, KID, contexto o etiqueta no coinciden. */
    public ResultadoOperacion<byte[]> descifrar(CampoCifrado campo, UUID identificadorFila, byte[] sobreCifrado)
            throws GeneralSecurityException {
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        int longitudCabecera = 2 * Integer.BYTES + identificadorClaveAscii.length + BYTES_IV;
        if (campo != null && identificadorFila != null && sobreCifrado != null
                && sobreCifrado.length >= longitudCabecera + BYTES_TAG
                && sobreCifrado.length <= longitudCabecera + MAX_BYTES_CONTENIDO_CLARO + BYTES_TAG) {
            ByteBuffer lectorSobre = ByteBuffer.wrap(sobreCifrado);
            if (lectorSobre.getInt() == VERSION && lectorSobre.getInt() == identificadorClaveAscii.length
                    && coincideIdentificadorClave(lectorSobre)) {
                resultado = descifrarYVerificarEtiqueta(campo, identificadorFila, lectorSobre);
            }
        }
        return resultado;
    }

    private boolean coincideIdentificadorClave(ByteBuffer lectorSobre) {
        byte[] identificadorRecibido = new byte[identificadorClaveAscii.length];
        lectorSobre.get(identificadorRecibido);
        return MessageDigest.isEqual(identificadorClaveAscii, identificadorRecibido);
    }

    private ResultadoOperacion<byte[]> descifrarYVerificarEtiqueta(CampoCifrado campo, UUID identificadorFila,
            ByteBuffer lectorSobre)
            throws GeneralSecurityException {
        byte[] iv = new byte[BYTES_IV];
        lectorSobre.get(iv);
        Cipher cifrador = prepararCifrador(Cipher.DECRYPT_MODE, campo, identificadorFila, iv);
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        try {
            byte[] contenidoClaro = cifrador.doFinal(lectorSobre.array(), lectorSobre.position(),
                    lectorSobre.remaining());
            resultado = ResultadoOperacion.aceptado(contenidoClaro);
        } catch (AEADBadTagException excepcion) {
            // La autenticacion falla: no se devuelve ningun texto claro.
            resultado = ResultadoOperacion.rechazado();
        }
        return resultado;
    }

    // Cuatro parametros: modo, contexto de dominio (campo y fila) e IV del algoritmo.
    private Cipher prepararCifrador(int modo, CampoCifrado campo, UUID identificadorFila, byte[] iv)
            throws GeneralSecurityException {
        Cipher cifrador = Cipher.getInstance(ALGORITMO);
        cifrador.init(modo, clave, new GCMParameterSpec(BYTES_TAG * Byte.SIZE, iv));
        cifrador.updateAAD(construirAad(campo, identificadorFila));
        return cifrador;
    }

    private byte[] construirAad(CampoCifrado campo, UUID identificadorFila) {
        String[] componentesAad = {"SV-ATREST-v1", campo.tabla(), identificadorFila.toString(), campo.columna(),
                identificadorClaveAes, "1"};
        int longitud = 0;
        for (String componenteAad : componentesAad) {
            longitud += Integer.BYTES + componenteAad.getBytes(StandardCharsets.UTF_8).length;
        }
        ByteBuffer aad = ByteBuffer.allocate(longitud);
        for (String componenteAad : componentesAad) {
            byte[] bytes = componenteAad.getBytes(StandardCharsets.UTF_8);
            aad.putInt(bytes.length).put(bytes);
        }
        return aad.array();
    }
}
