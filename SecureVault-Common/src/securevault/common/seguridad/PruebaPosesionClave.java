package securevault.common.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.protocolo.ResultadoOperacion;

/** Reto administrativo de un uso; acredita posesion, no identidad personal ni autorizacion. */
public final class PruebaPosesionClave {
    private static final byte[] ETIQUETA = "SV-KEY-POP-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int VIGENCIA_SEGUNDOS = 300;
    private final ClavePublicaFirma clave;
    private final Clock reloj;
    private final long emitidoUtc;
    private final long venceUtc;
    private final byte[] contenido;
    private boolean consumido;

    private PruebaPosesionClave(ClavePublicaFirma clave, Clock reloj, long emitidoUtc, long venceUtc,
            byte[] contenido) {
        this.clave = clave;
        this.reloj = reloj;
        this.emitidoUtc = emitidoUtc;
        this.venceUtc = venceUtc;
        this.contenido = contenido;
    }

    public static ResultadoOperacion<PruebaPosesionClave> emitir(UUID instalacion, ClavePublicaFirma clave,
            Clock reloj) throws IOException {
        ResultadoOperacion<PruebaPosesionClave> resultado = ResultadoOperacion.rechazado();
        if (instalacion != null && clave != null && reloj != null) {
            long ahora = reloj.instant().getEpochSecond();
            if (ahora > 0 && ahora <= Long.MAX_VALUE - VIGENCIA_SEGUNDOS && clave.estaActiva(ahora)) {
                long vence = ahora + VIGENCIA_SEGUNDOS;
                byte[] contenido = codificar(instalacion, clave, ahora, vence);
                resultado = ResultadoOperacion.aceptado(new PruebaPosesionClave(clave, reloj, ahora, vence, contenido));
            }
        }
        return resultado;
    }

    // Cuatro parametros: instalacion, identidad de clave e intervalo fijo del reto autenticado.
    private static byte[] codificar(UUID instalacion, ClavePublicaFirma clave, long emitido, long vence)
            throws IOException {
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        ByteArrayOutputStream contenido = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(contenido)) {
            salida.write(codificarIdentidad(instalacion, clave.obtenerUsuario(), clave.obtenerIdentificadorClave(),
                    clave.obtenerHuella()));
            salida.writeLong(emitido);
            salida.writeLong(vence);
            salida.write(nonce);
        }
        return contenido.toByteArray();
    }

    // Cuatro parametros: identidad completa del titular, instalacion, keyId y huella SPKI.
    private static byte[] codificarIdentidad(UUID instalacion, UUID usuario, String identificadorClave,
            byte[] huella) throws IOException {
        ByteArrayOutputStream contenido = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(contenido)) {
            salida.write(ETIQUETA);
            ManifiestoClavesFirma.escribirUuid(salida, instalacion);
            ManifiestoClavesFirma.escribirUuid(salida, usuario);
            ManifiestoClavesFirma.escribirBloque(salida, identificadorClave.getBytes(StandardCharsets.US_ASCII));
            salida.write(huella);
        }
        return contenido.toByteArray();
    }

    // Cinco parametros: el usuario confirma todos los campos independientes de su identidad antes de firmar.
    public static boolean corresponde(byte[] reto, UUID instalacion, UUID usuario, String identificadorClave,
            byte[] spki) throws IOException, GeneralSecurityException {
        boolean corresponde = false;
        if (reto != null && instalacion != null && usuario != null
                && ClavePublicaFirma.esIdentificadorValido(identificadorClave)
                && ClavePublicaFirma.interpretarClave(spki).esAceptado()) {
            byte[] prefijo = codificarIdentidad(instalacion, usuario, identificadorClave,
                    ClavePublicaFirma.calcularHuella(spki));
            if (reto.length == prefijo.length + 2 * Long.BYTES + 32
                    && Arrays.equals(prefijo, Arrays.copyOf(reto, prefijo.length))) {
                ByteBuffer intervalo = ByteBuffer.wrap(reto, prefijo.length, 2 * Long.BYTES);
                corresponde = esIntervaloVigente(intervalo.getLong(), intervalo.getLong());
            }
        }
        return corresponde;
    }

    private static boolean esIntervaloVigente(long emitido, long vence) {
        long ahora = Clock.systemUTC().instant().getEpochSecond();
        return emitido > 0 && emitido <= Long.MAX_VALUE - VIGENCIA_SEGUNDOS
                && vence == emitido + VIGENCIA_SEGUNDOS && ahora >= emitido && ahora < vence;
    }

    public byte[] obtenerReto() {
        return contenido.clone();
    }

    /** El primer intento consume el reto incluso si la firma es incorrecta o falla el proveedor. */
    public synchronized boolean verificar(byte[] firma) throws GeneralSecurityException {
        boolean esValida = false;
        if (!consumido) {
            consumido = true;
            long ahora = reloj.instant().getEpochSecond();
            if (ahora >= emitidoUtc && ahora < venceUtc && clave.estaActiva(ahora)) {
                esValida = FirmaDigital.verificar(clave.obtenerClave(), contenido, firma);
            }
        }
        return esValida;
    }
}
