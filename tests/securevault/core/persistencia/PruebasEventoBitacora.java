package securevault.core.persistencia;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public final class PruebasEventoBitacora {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final String SOLICITUD = "00000000-0000-4000-8000-000000000002";
    private static final long INSTANTE = 1800000000L;

    @Test
    public void calcularHash_vectorCanonico_coincide() throws GeneralSecurityException {
        EventoBitacora evento = crearEvento(null, null, "CREDENCIALES_RECHAZADAS");
        byte[] hash = evento.calcularHash(INSTALACION, 1, new byte[32]);
        StringBuilder hexadecimal = new StringBuilder();
        for (byte valor : hash) {
            hexadecimal.append(String.format("%02x", valor & 0xff));
        }
        assertEquals("ca17a6aa3afca544d499b90ffcab36e981461fab19ced13e84129a2ddb580e0d", hexadecimal.toString());
    }

    @Test
    public void calcularHash_cambiaInstalacionSecuenciaOEnlace_cambiaHash() throws GeneralSecurityException {
        EventoBitacora evento = crearEvento(null, null, "CREDENCIALES_RECHAZADAS");
        byte[] anterior = new byte[32];
        byte[] original = evento.calcularHash(INSTALACION, 1, anterior);
        assertFalse(Arrays.equals(original, evento.calcularHash(INSTALACION, 2, anterior)));
        UUID otraInstalacion = UUID.fromString("00000000-0000-4000-8000-000000000003");
        assertFalse(Arrays.equals(original, evento.calcularHash(otraInstalacion, 1, anterior)));
        anterior[0] = 1;
        assertFalse(Arrays.equals(original, evento.calcularHash(INSTALACION, 1, anterior)));
    }

    @Test
    public void calcularHash_cambiaActorMotivoODigest_cambiaHash() throws GeneralSecurityException {
        byte[] anterior = new byte[32];
        byte[] original = crearEvento(null, null, "CREDENCIALES_RECHAZADAS")
                .calcularHash(INSTALACION, 1, anterior);
        assertFalse(Arrays.equals(original, crearEvento(SOLICITUD, null, "CREDENCIALES_RECHAZADAS")
                .calcularHash(INSTALACION, 1, anterior)));
        assertFalse(Arrays.equals(original, crearEvento(null, null, "CUOTA_AGOTADA")
                .calcularHash(INSTALACION, 1, anterior)));
        assertFalse(Arrays.equals(original, crearEvento(null, new byte[32], "CREDENCIALES_RECHAZADAS")
                .calcularHash(INSTALACION, 1, anterior)));
    }

    @Test
    public void calcularHash_digestDefensivo_conservaContenido() throws GeneralSecurityException {
        byte[] digest = new byte[32];
        EventoBitacora evento = crearEvento(null, digest, "CREDENCIALES_RECHAZADAS");
        byte[] original = evento.calcularHash(INSTALACION, 1, new byte[32]);
        digest[0] = 1;
        evento.obtenerDigestEvidencia()[0] = 2;
        assertArrayEquals(original, evento.calcularHash(INSTALACION, 1, new byte[32]));
    }

    @Test(expected = IllegalArgumentException.class)
    public void construirEvento_motivoNoCanonico_rechaza() {
        crearEvento(null, null, "contenido no permitido");
    }

    private static EventoBitacora crearEvento(String actor, byte[] digest, String motivo) {
        return new EventoBitacora(INSTANTE, SOLICITUD, actor, null, "LOGIN", null, "UNAUTHENTICATED", motivo,
                digest);
    }
}
