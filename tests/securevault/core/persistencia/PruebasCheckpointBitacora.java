package securevault.core.persistencia;

import java.security.GeneralSecurityException;
import java.util.UUID;
import javax.crypto.spec.SecretKeySpec;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasCheckpointBitacora {
    private static final UUID INSTALACION = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private final SecretKeySpec clave = new SecretKeySpec(new byte[32], "HmacSHA256");

    @Test
    public void interpretar_checkpointAutenticado_recupera() throws GeneralSecurityException {
        CheckpointBitacora checkpoint = CheckpointBitacora.interpretar(crear().codificar(clave), clave).obtenerValor();
        assertEquals(8L, checkpoint.obtenerSecuencia());
        assertTrue(checkpoint.corresponde(INSTALACION, "prueba"));
    }

    @Test
    public void interpretar_contenidoManipulado_rechaza() throws GeneralSecurityException {
        byte[] contenido = crear().codificar(clave);
        contenido[20] ^= 1;
        assertFalse(CheckpointBitacora.interpretar(contenido, clave).esAceptado());
    }

    @Test
    public void interpretar_macManipulado_rechaza() throws GeneralSecurityException {
        byte[] contenido = crear().codificar(clave);
        contenido[contenido.length - 1] ^= 1;
        assertFalse(CheckpointBitacora.interpretar(contenido, clave).esAceptado());
    }

    @Test
    public void interpretar_claveDistinta_rechaza() throws GeneralSecurityException {
        byte[] bytes = new byte[32];
        bytes[0] = 1;
        assertFalse(CheckpointBitacora.interpretar(crear().codificar(clave),
                new SecretKeySpec(bytes, "HmacSHA256")).esAceptado());
    }

    @Test
    public void corresponde_instalacionDistinta_rechaza() {
        assertFalse(crear().corresponde(UUID.randomUUID(), "prueba"));
    }

    @Test
    public void corresponde_identificadorDistinto_rechaza() {
        assertFalse(crear().corresponde(INSTALACION, "otro"));
    }

    @Test
    public void interpretar_archivoTruncado_rechaza() throws GeneralSecurityException {
        assertFalse(CheckpointBitacora.interpretar(new byte[10], clave).esAceptado());
    }

    @Test
    public void codificar_mismosCampos_mismosBytes() throws GeneralSecurityException {
        assertArrayEquals(crear().codificar(clave), crear().codificar(clave));
    }

    private static CheckpointBitacora crear() {
        return new CheckpointBitacora(INSTALACION, 8, new byte[32], 1, "prueba");
    }
}
