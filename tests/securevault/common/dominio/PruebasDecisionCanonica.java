package securevault.common.dominio;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import org.junit.Test;
import static securevault.common.dominio.PruebasOrdenCanonica.obtenerAceptado;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public final class PruebasDecisionCanonica {
    private static final String ORDEN = "00000000-0000-4000-8000-000000000001";
    private static final String SUPERVISOR = "00000000-0000-4000-8000-000000000004";
    private static final String SESION = "00000000-0000-4000-8000-000000000005";
    private static final String RETO = "00112233445566778899aabbccddeeff";

    @Test
    public void obtenerBytesCanonicos_vectorIndependiente_coincide() throws IOException, NoSuchAlgorithmException {
        byte[] hash = new byte[] {65, 23, (byte) 164, (byte) 249, (byte) 248, 38, (byte) 222, (byte) 132,
            85, 26, (byte) 214, (byte) 172, 42, (byte) 208, (byte) 128, (byte) 179,
            (byte) 194, (byte) 223, (byte) 236, (byte) 135, 35, 70, 110, 69, 19, 46, 110, (byte) 248,
            (byte) 205, (byte) 180, (byte) 141, 61};
        DecisionCanonica decision = crear(hash, new byte[256], DecisionCanonica.Decision.AUTORIZADA);
        byte[] bytes = decision.obtenerBytesCanonicos();
        assertEquals(272, bytes.length);
        assertEquals("a88a959cf58f7f43c21ad1707f5fae4b88b1b52ca1f75f4d49fc857bfc977577",
                PruebasOrdenCanonica.hexadecimal(MessageDigest.getInstance("SHA-256").digest(bytes)));
    }

    @Test
    public void crear_hashIncorrecto_rechazado() throws NoSuchAlgorithmException {
        assertFalse(DecisionCanonica.crear(ORDEN, new byte[31], new byte[256], SUPERVISOR, "supervisor-1",
                DecisionCanonica.Decision.AUTORIZADA, SESION, RETO, 1).esAceptado());
    }

    @Test
    public void crear_versionCero_rechazada() throws NoSuchAlgorithmException {
        assertFalse(DecisionCanonica.crear(ORDEN, new byte[32], new byte[256], SUPERVISOR, "supervisor-1",
                DecisionCanonica.Decision.AUTORIZADA, SESION, RETO, 0).esAceptado());
    }

    @Test
    public void crear_versionFueraDeRango_rechazada() throws NoSuchAlgorithmException {
        assertFalse(DecisionCanonica.crear(ORDEN, new byte[32], new byte[256], SUPERVISOR, "supervisor-1",
                DecisionCanonica.Decision.AUTORIZADA, SESION, RETO, 0x100000000L).esAceptado());
    }

    @Test
    public void crear_retoInvalido_rechazado() throws NoSuchAlgorithmException {
        assertFalse(DecisionCanonica.crear(ORDEN, new byte[32], new byte[256], SUPERVISOR, "supervisor-1",
                DecisionCanonica.Decision.AUTORIZADA, SESION, "reto", 1).esAceptado());
    }

    @Test
    public void obtenerBytesCanonicos_firmaOriginalAlterada_cambia() throws IOException, NoSuchAlgorithmException {
        byte[] firma = new byte[256];
        DecisionCanonica original = crear(new byte[32], firma, DecisionCanonica.Decision.AUTORIZADA);
        firma[0] = 1;
        DecisionCanonica alterada = crear(new byte[32], firma, DecisionCanonica.Decision.AUTORIZADA);
        assertFalse(Arrays.equals(original.obtenerBytesCanonicos(), alterada.obtenerBytesCanonicos()));
    }

    @Test
    public void obtenerBytesCanonicos_decisionAlterada_cambia() throws IOException, NoSuchAlgorithmException {
        DecisionCanonica original = crear(new byte[32], new byte[256], DecisionCanonica.Decision.AUTORIZADA);
        DecisionCanonica alterada = crear(new byte[32], new byte[256], DecisionCanonica.Decision.RECHAZADA);
        assertFalse(Arrays.equals(original.obtenerBytesCanonicos(), alterada.obtenerBytesCanonicos()));
    }

    @Test
    public void obtenerBytesCanonicos_mutacionHashYFirma_noCambia() throws IOException, NoSuchAlgorithmException {
        byte[] hash = new byte[32];
        byte[] firma = new byte[256];
        DecisionCanonica decision = crear(hash, firma, DecisionCanonica.Decision.AUTORIZADA);
        byte[] bytes = decision.obtenerBytesCanonicos();
        hash[0] = 1;
        firma[0] = 1;
        assertArrayEquals(bytes, decision.obtenerBytesCanonicos());
    }

    private static DecisionCanonica crear(byte[] hash, byte[] firma, DecisionCanonica.Decision decision)
            throws NoSuchAlgorithmException {
        return obtenerAceptado(DecisionCanonica.crear(ORDEN, hash, firma, SUPERVISOR, "supervisor-1", decision,
                SESION, RETO, 1));
    }
}
