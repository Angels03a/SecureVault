package securevault.core.seguridad;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.protocolo.ResultadoOperacion;

/** RFC 6238, seis digitos y HMAC-SHA1 para interoperabilidad con autenticadores TOTP. */
public final class VerificadorTotp {
    public static final int BYTES_SEMILLA = 20;
    public static final int SEGUNDOS_INTERVALO = 30;
    private static final int DIGITOS = 6;
    private static final int MODULO_CODIGO = 1000000;
    private final Clock reloj;
    private final SecureRandom generadorSeguro = new SecureRandom();

    public VerificadorTotp(Clock reloj) {
        if (reloj == null) {
            throw new IllegalArgumentException("Reloj TOTP requerido");
        }
        this.reloj = reloj;
    }

    public byte[] generarSemilla() {
        byte[] semilla = new byte[BYTES_SEMILLA];
        generadorSeguro.nextBytes(semilla);
        return semilla;
    }

    /** Devuelve el intervalo coincidente mayor; el servicio debe consumirlo atomicamente en MySQL. */
    public ResultadoOperacion<Long> verificar(byte[] semilla, char[] codigo, long ultimoIntervaloAceptado)
            throws GeneralSecurityException {
        ResultadoOperacion<Long> intervalo = ResultadoOperacion.rechazado();
        long instante = reloj.instant().getEpochSecond();
        if (semilla != null && semilla.length == BYTES_SEMILLA && esCodigoValido(codigo)
                && ultimoIntervaloAceptado >= -1 && instante >= 0) {
            long actual = instante / SEGUNDOS_INTERVALO;
            intervalo = buscarIntervalo(semilla, codigo, actual, ultimoIntervaloAceptado);
        }
        return intervalo;
    }

    // Excepcion de 4 parametros: semilla, codigo y ambos intervalos; no se conserva el secreto en otro objeto.
    // Se conserva un unico instante por verificacion, incluso si cambia el reloj durante el calculo.
    private ResultadoOperacion<Long> buscarIntervalo(byte[] semilla, char[] codigo, long actual,
            long ultimoIntervalo)
            throws GeneralSecurityException {
        long encontrado = -1;
        byte[] recibido = new byte[DIGITOS];
        for (int indice = 0; indice < DIGITOS; indice++) {
            recibido[indice] = (byte) codigo[indice];
        }
        try {
            for (long candidato = Math.max(0, actual - 1); candidato <= actual + 1; candidato++) {
                byte[] esperado = calcularCodigo(semilla, candidato);
                try {
                    if (MessageDigest.isEqual(recibido, esperado) && candidato > ultimoIntervalo) {
                        encontrado = candidato;
                    }
                } finally {
                    Arrays.fill(esperado, (byte) 0);
                }
            }
        } finally {
            Arrays.fill(recibido, (byte) 0);
        }
        ResultadoOperacion<Long> intervalo = ResultadoOperacion.rechazado();
        if (encontrado >= 0) {
            intervalo = ResultadoOperacion.aceptado(encontrado);
        }
        return intervalo;
    }

    private boolean esCodigoValido(char[] codigo) {
        boolean valido = codigo != null && codigo.length == DIGITOS;
        if (valido) {
            for (char digito : codigo) {
                valido = valido && digito >= '0' && digito <= '9';
            }
        }
        return valido;
    }

    private byte[] calcularCodigo(byte[] semilla, long intervalo) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(semilla, "HmacSHA1"));
        byte[] mensaje = ByteBuffer.allocate(Long.BYTES).putLong(intervalo).array();
        byte[] autenticador = mac.doFinal(mensaje);
        byte[] codigo = new byte[DIGITOS];
        try {
            int desplazamiento = autenticador[autenticador.length - 1] & 0x0f;
            int valor = (ByteBuffer.wrap(autenticador).getInt(desplazamiento) & 0x7fffffff) % MODULO_CODIGO;
            for (int indice = DIGITOS - 1; indice >= 0; indice--) {
                codigo[indice] = (byte) ('0' + valor % 10);
                valor /= 10;
            }
        } finally {
            Arrays.fill(mensaje, (byte) 0);
            Arrays.fill(autenticador, (byte) 0);
        }
        return codigo;
    }
}
