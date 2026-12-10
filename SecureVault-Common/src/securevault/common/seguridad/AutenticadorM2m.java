package securevault.common.seguridad;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.protocolo.LimitesProtocolo;

public final class AutenticadorM2m {

    private static final String ALGORITMO = "HmacSHA256";
    private static final byte[] ETIQUETA = "SV-M2M-REQ-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int BYTES_NONCE = 16;
    private static final int BYTES_MAC = 32;
    public static final int VENTANA_SEGUNDOS = 60;

    private final String identificadorClaveM2m;
    private final byte[] identificadorClaveAscii;
    private final SecretKeySpec claveHmac;
    private final Clock reloj;
    private final SecureRandom generadorSeguro = new SecureRandom();

    public AutenticadorM2m(String identificadorClaveM2m, byte[] claveCompartida, Clock reloj) {
        if (identificadorClaveM2m == null || !identificadorClaveM2m.matches("[!-~]{1,64}")) {
            throw new IllegalArgumentException("Identificador M2M invalido");
        }
        if (claveCompartida == null || claveCompartida.length != BYTES_MAC || reloj == null) {
            throw new IllegalArgumentException("Configuracion M2M invalida");
        }
        this.identificadorClaveM2m = identificadorClaveM2m;
        identificadorClaveAscii = identificadorClaveM2m.getBytes(StandardCharsets.US_ASCII);
        claveHmac = new SecretKeySpec(claveCompartida, ALGORITMO);
        this.reloj = reloj;
    }

    /** Solo los procesos Proxy y Core deben invocar este metodo. */
    public static AutenticadorM2m cargar() {
        String identificadorClaveM2m = ConfiguracionEntorno.obtenerValorObligatorio("SV_M2M_AKID");
        String claveCompartidaBase64 = ConfiguracionEntorno.obtenerValorObligatorio("SV_M2M_PSK_BASE64");
        if (!claveCompartidaBase64.matches("[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")) {
            throw new ExcepcionConfiguracionInvalida("Formato PSK invalido");
        }
        byte[] claveCompartida = Base64.getDecoder().decode(claveCompartidaBase64);
        AutenticadorM2m autenticador;
        try {
            autenticador = new AutenticadorM2m(identificadorClaveM2m, claveCompartida, Clock.systemUTC());
        } finally {
            Arrays.fill(claveCompartida, (byte) 0);
        }
        return autenticador;
    }

    public byte[] crearSobreAutenticado(byte[] cuerpoJson) throws NoSuchAlgorithmException, InvalidKeyException {
        if (cuerpoJson == null || cuerpoJson.length == 0
                || cuerpoJson.length > LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE) {
            throw new IllegalArgumentException("Longitud de cuerpo M2M invalida");
        }
        byte[] nonce = new byte[BYTES_NONCE];
        generadorSeguro.nextBytes(nonce);
        int longitud = 3 * Integer.BYTES + ETIQUETA.length + identificadorClaveAscii.length
                + Long.BYTES + BYTES_NONCE + cuerpoJson.length + BYTES_MAC;
        ByteBuffer sobreM2m = ByteBuffer.allocate(longitud);
        escribirCampo(sobreM2m, ETIQUETA);
        escribirCampo(sobreM2m, identificadorClaveAscii);
        sobreM2m.putLong(reloj.instant().getEpochSecond()).put(nonce);
        escribirCampo(sobreM2m, cuerpoJson);
        byte[] mac = calcularMac(sobreM2m.array(), sobreM2m.position());
        sobreM2m.put(mac);
        Arrays.fill(mac, (byte) 0);
        return sobreM2m.array();
    }

    /** Devuelve un rechazo explicito sin exponer el cuerpo antes de autenticar y registrar el nonce. */
    public ResultadoM2m verificar(byte[] sobreM2m, RegistroNonces registroNonces)
            throws NoSuchAlgorithmException, InvalidKeyException {
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
        if (sobreM2m != null && registroNonces != null && sobreM2m.length <= LimitesProtocolo.MAX_BYTES_TRAMA_M2M) {
            ByteBuffer lectorSobre = ByteBuffer.wrap(sobreM2m);
            if (coincideCampo(lectorSobre, ETIQUETA)) {
                resultado = verificarIdentificadorClave(lectorSobre, registroNonces);
            }
        }
        return resultado;
    }

    private ResultadoM2m verificarIdentificadorClave(ByteBuffer lectorSobre, RegistroNonces registroNonces)
            throws NoSuchAlgorithmException, InvalidKeyException {
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.IDENTIDAD_INVALIDA);
        if (coincideCampo(lectorSobre, identificadorClaveAscii)) {
            resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
            if (lectorSobre.remaining() >= Long.BYTES + BYTES_NONCE + Integer.BYTES + 1 + BYTES_MAC) {
                resultado = verificarSolicitudAutenticada(lectorSobre, registroNonces);
            }
        }
        return resultado;
    }

    private ResultadoM2m verificarSolicitudAutenticada(ByteBuffer lectorSobre, RegistroNonces registroNonces)
            throws NoSuchAlgorithmException, InvalidKeyException {
        long instanteSolicitud = lectorSobre.getLong();
        byte[] nonce = new byte[BYTES_NONCE];
        lectorSobre.get(nonce);
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
        int longitud = lectorSobre.getInt();
        if (longitud > 0 && longitud <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE
                && lectorSobre.remaining() == longitud + BYTES_MAC) {
            long ahora = reloj.instant().getEpochSecond();
            if (instanteSolicitud < ahora - VENTANA_SEGUNDOS || instanteSolicitud > ahora + VENTANA_SEGUNDOS) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FUERA_DE_VENTANA);
            } else if (!esMacValido(lectorSobre.array())) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.MAC_INVALIDO);
            } else if (!registroNonces.registrar(identificadorClaveM2m, nonce, instanteSolicitud)) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.NONCE_RECHAZADO);
            } else {
                byte[] cuerpoJson = new byte[longitud];
                lectorSobre.get(cuerpoJson);
                resultado = ResultadoM2m.aceptado(cuerpoJson);
            }
        }
        return resultado;
    }

    private boolean esMacValido(byte[] sobreM2m) throws NoSuchAlgorithmException, InvalidKeyException {
        int inicioMac = sobreM2m.length - BYTES_MAC;
        byte[] macEsperado = calcularMac(sobreM2m, inicioMac);
        byte[] macRecibido = Arrays.copyOfRange(sobreM2m, inicioMac, sobreM2m.length);
        boolean esValido = MessageDigest.isEqual(macEsperado, macRecibido);
        Arrays.fill(macEsperado, (byte) 0);
        Arrays.fill(macRecibido, (byte) 0);
        return esValido;
    }

    private byte[] calcularMac(byte[] sobreM2m, int longitud) throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(claveHmac);
        mac.update(sobreM2m, 0, longitud);
        return mac.doFinal();
    }

    private static void escribirCampo(ByteBuffer destino, byte[] campo) {
        destino.putInt(campo.length).put(campo);
    }

    private static boolean coincideCampo(ByteBuffer lectorSobre, byte[] campoEsperado) {
        boolean coincide = lectorSobre.remaining() >= Integer.BYTES + campoEsperado.length;
        if (coincide) {
            coincide = lectorSobre.getInt() == campoEsperado.length;
            for (int indice = 0; coincide && indice < campoEsperado.length; indice++) {
                coincide = lectorSobre.get() == campoEsperado[indice];
            }
        }
        return coincide;
    }
}
