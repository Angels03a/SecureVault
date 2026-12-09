package securevault.common.seguridad;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.LimitesProtocolo;

public final class AutenticadorM2m {

    private static final String ALGORITMO = "HmacSHA256";
    private static final byte[] ETIQUETA = "SV-M2M-REQ-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int BYTES_NONCE = 16;
    private static final int BYTES_MAC = 32;
    public static final int VENTANA_SEGUNDOS = 60;

    private final String identificador;
    private final byte[] identificadorAscii;
    private final SecretKeySpec clave;
    private final Clock reloj;
    private final SecureRandom aleatorio = new SecureRandom();

    public AutenticadorM2m(String identificador, byte[] secreto, Clock reloj) {
        if (identificador == null || !identificador.matches("[!-~]{1,64}")) {
            throw new IllegalArgumentException("Identificador M2M invalido");
        }
        if (secreto == null || secreto.length != BYTES_MAC || reloj == null) {
            throw new IllegalArgumentException("Configuracion M2M invalida");
        }
        this.identificador = identificador;
        identificadorAscii = identificador.getBytes(StandardCharsets.US_ASCII);
        clave = new SecretKeySpec(secreto, ALGORITMO);
        this.reloj = reloj;
    }

    /** Solo los procesos Proxy y Core deben invocar este metodo. */
    public static AutenticadorM2m cargar() {
        String identificador = ConfiguracionEntorno.obtenerValorObligatorio("SV_M2M_AKID");
        String secretoBase64 = ConfiguracionEntorno.obtenerValorObligatorio("SV_M2M_PSK_BASE64");
        if (!secretoBase64.matches("[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")) {
            throw new IllegalStateException("Formato PSK invalido");
        }
        byte[] secreto = Base64.getDecoder().decode(secretoBase64);
        AutenticadorM2m autenticador;
        try {
            autenticador = new AutenticadorM2m(identificador, secreto, Clock.systemUTC());
        } finally {
            Arrays.fill(secreto, (byte) 0);
        }
        return autenticador;
    }

    public byte[] firmar(byte[] cuerpo) throws GeneralSecurityException {
        if (cuerpo == null || cuerpo.length == 0 || cuerpo.length > LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE) {
            throw new IllegalArgumentException("Longitud de cuerpo M2M invalida");
        }
        byte[] nonce = new byte[BYTES_NONCE];
        aleatorio.nextBytes(nonce);
        int longitud = 3 * Integer.BYTES + ETIQUETA.length + identificadorAscii.length
                + Long.BYTES + BYTES_NONCE + cuerpo.length + BYTES_MAC;
        ByteBuffer sobre = ByteBuffer.allocate(longitud);
        escribirCampo(sobre, ETIQUETA);
        escribirCampo(sobre, identificadorAscii);
        sobre.putLong(reloj.instant().getEpochSecond()).put(nonce);
        escribirCampo(sobre, cuerpo);
        byte[] mac = calcularMac(sobre.array(), sobre.position());
        sobre.put(mac);
        Arrays.fill(mac, (byte) 0);
        return sobre.array();
    }

    /** Devuelve un rechazo explicito sin exponer el cuerpo antes de autenticar y registrar el nonce. */
    public ResultadoM2m verificar(byte[] sobre, RegistroNonces registro) throws GeneralSecurityException {
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
        if (sobre != null && registro != null && sobre.length <= LimitesProtocolo.MAX_BYTES_TRAMA_M2M) {
            ByteBuffer lector = ByteBuffer.wrap(sobre);
            if (coincideCampo(lector, ETIQUETA)) {
                resultado = verificarIdentidad(lector, registro);
            }
        }
        return resultado;
    }

    private ResultadoM2m verificarIdentidad(ByteBuffer lector, RegistroNonces registro)
            throws GeneralSecurityException {
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.IDENTIDAD_INVALIDA);
        if (coincideCampo(lector, identificadorAscii)) {
            resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
            if (lector.remaining() >= Long.BYTES + BYTES_NONCE + Integer.BYTES + 1 + BYTES_MAC) {
                resultado = verificarCuerpo(lector, registro);
            }
        }
        return resultado;
    }

    private ResultadoM2m verificarCuerpo(ByteBuffer lector, RegistroNonces registro)
            throws GeneralSecurityException {
        long instante = lector.getLong();
        byte[] nonce = new byte[BYTES_NONCE];
        lector.get(nonce);
        ResultadoM2m resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FORMATO_INVALIDO);
        int longitud = lector.getInt();
        if (longitud > 0 && longitud <= LimitesProtocolo.MAX_BYTES_TRAMA_CLIENTE
                && lector.remaining() == longitud + BYTES_MAC) {
            long ahora = reloj.instant().getEpochSecond();
            if (instante < ahora - VENTANA_SEGUNDOS || instante > ahora + VENTANA_SEGUNDOS) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.FUERA_DE_VENTANA);
            } else if (!esMacValido(lector.array())) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.MAC_INVALIDO);
            } else if (!registro.registrar(identificador, nonce, instante)) {
                resultado = ResultadoM2m.rechazo(ResultadoM2m.Estado.NONCE_RECHAZADO);
            } else {
                byte[] cuerpo = new byte[longitud];
                lector.get(cuerpo);
                resultado = ResultadoM2m.aceptado(cuerpo);
            }
        }
        return resultado;
    }

    private boolean esMacValido(byte[] sobre) throws GeneralSecurityException {
        int inicioMac = sobre.length - BYTES_MAC;
        byte[] esperado = calcularMac(sobre, inicioMac);
        byte[] recibido = Arrays.copyOfRange(sobre, inicioMac, sobre.length);
        boolean esValido = MessageDigest.isEqual(esperado, recibido);
        Arrays.fill(esperado, (byte) 0);
        Arrays.fill(recibido, (byte) 0);
        return esValido;
    }

    private byte[] calcularMac(byte[] sobre, int longitud) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(clave);
        mac.update(sobre, 0, longitud);
        return mac.doFinal();
    }

    private static void escribirCampo(ByteBuffer destino, byte[] campo) {
        destino.putInt(campo.length).put(campo);
    }

    private static boolean coincideCampo(ByteBuffer lector, byte[] esperado) {
        boolean coincide = lector.remaining() >= Integer.BYTES + esperado.length;
        if (coincide) {
            coincide = lector.getInt() == esperado.length;
            for (int indice = 0; coincide && indice < esperado.length; indice++) {
                coincide = lector.get() == esperado[indice];
            }
        }
        return coincide;
    }
}
