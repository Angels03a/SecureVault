package securevault.pruebas;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import securevault.core.seguridad.VerificadorTotp;

public final class PruebasTotp {
    // Semilla publica de los vectores RFC 6238, nunca usada en cuentas reales.
    private final byte[] semilla = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    public void verificar_vectorRfc6238_acepta() throws GeneralSecurityException {
        assertEquals(Long.valueOf(1), verificador(59).verificar(semilla, "287082".toCharArray(), -1).obtenerValor());
        assertEquals(Long.valueOf(37037036), verificador(1111111109).verificar(
                semilla, "081804".toCharArray(), -1).obtenerValor());
    }

    @Test
    public void verificar_ventanaAnterior_acepta() throws GeneralSecurityException {
        assertEquals(Long.valueOf(1), verificador(60).verificar(semilla, "287082".toCharArray(), -1).obtenerValor());
    }

    @Test
    public void verificar_ventanaSiguiente_acepta() throws GeneralSecurityException {
        assertEquals(Long.valueOf(1), verificador(29).verificar(semilla, "287082".toCharArray(), -1).obtenerValor());
    }

    @Test
    public void verificar_intervaloFueraDeVentana_rechaza() throws GeneralSecurityException {
        assertFalse(verificador(90).verificar(semilla, "287082".toCharArray(), -1).esAceptado());
    }

    @Test
    public void verificar_intervaloConsumido_rechaza() throws GeneralSecurityException {
        assertFalse(verificador(59).verificar(semilla, "287082".toCharArray(), 1).esAceptado());
    }

    @Test
    public void verificar_intervaloAnteriorAlConsumido_rechaza() throws GeneralSecurityException {
        assertFalse(verificador(59).verificar(semilla, "287082".toCharArray(), 2).esAceptado());
    }

    @Test
    public void verificar_codigoIncorrectoOInvalido_rechaza() throws GeneralSecurityException {
        assertFalse(verificador(59).verificar(semilla, "000000".toCharArray(), -1).esAceptado());
        assertFalse(verificador(59).verificar(semilla, "28a082".toCharArray(), -1).esAceptado());
        assertFalse(verificador(59).verificar(semilla, "28708".toCharArray(), -1).esAceptado());
        assertFalse(verificador(59).verificar(new byte[19], "287082".toCharArray(), -1).esAceptado());
    }

    private VerificadorTotp verificador(long segundos) {
        return new VerificadorTotp(Clock.fixed(Instant.ofEpochSecond(segundos), ZoneOffset.UTC));
    }
}
