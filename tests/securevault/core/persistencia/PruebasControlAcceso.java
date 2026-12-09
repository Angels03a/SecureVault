package securevault.core.persistencia;

import java.security.SecureRandom;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public final class PruebasControlAcceso {
    private static final long INICIO = 1000;
    private static final String IDENTIFICADOR = "0123456789abcdef0123456789abcdef";

    @Test
    public void registrarFalloContrasena_cincoFallos_bloqueaSoloContrasena() {
        ControlIntentosAcceso control = new ControlIntentosAcceso(INICIO, 0, 0);
        for (int intento = 0; intento < 5; intento++) {
            assertTrue(control.admiteContrasena(INICIO));
            control = control.registrarFalloContrasena();
        }
        assertFalse(control.admiteContrasena(INICIO));
        assertTrue(control.admiteMfa(INICIO));
        assertEquals(5, control.registrarFalloContrasena().obtenerFallosContrasena());
    }

    @Test
    public void registrarFalloMfa_cincoFallos_bloqueaSoloMfa() {
        ControlIntentosAcceso control = new ControlIntentosAcceso(INICIO, 0, 4).registrarFalloMfa();
        assertFalse(control.admiteMfa(INICIO));
        assertTrue(control.admiteContrasena(INICIO));
        assertEquals(5, control.registrarFalloMfa().obtenerFallosMfa());
    }

    @Test
    public void actualizarVentana_limiteExacto_reiniciaAmbosContadores() {
        ControlIntentosAcceso control = new ControlIntentosAcceso(INICIO, 5, 5);
        assertFalse(control.actualizarVentana(INICIO + 299).admiteContrasena(INICIO + 299));
        ControlIntentosAcceso vigente = control.actualizarVentana(INICIO + 300);
        assertTrue(vigente.admiteContrasena(INICIO + 300));
        assertTrue(vigente.admiteMfa(INICIO + 300));
        assertEquals(INICIO + 300, vigente.obtenerInicioVentana());
    }

    @Test
    public void actualizarVentana_retrocesoReloj_noAdmiteIntentos() {
        ControlIntentosAcceso control = new ControlIntentosAcceso(INICIO, 0, 0).actualizarVentana(INICIO - 1);
        assertFalse(control.admiteContrasena(INICIO - 1));
        assertFalse(control.admiteMfa(INICIO - 1));
        assertEquals(INICIO, control.obtenerInicioVentana());
    }

    @Test
    public void crear_identificadoresAleatorios_respetaFormatoYVigencia() {
        UUID usuario = UUID.randomUUID();
        SecureRandom generadorSeguro = new SecureRandom();
        VerificacionMfaAcceso primera = VerificacionMfaAcceso.crear(usuario, INICIO, generadorSeguro);
        VerificacionMfaAcceso segunda = VerificacionMfaAcceso.crear(usuario, INICIO, generadorSeguro);
        assertTrue(VerificacionMfaAcceso.esIdentificadorValido(primera.obtenerIdentificador()));
        assertNotEquals(primera.obtenerIdentificador(), segunda.obtenerIdentificador());
        assertEquals(usuario, primera.obtenerIdentificadorUsuario());
        assertEquals(INICIO + 90, primera.obtenerVenceUtc());
    }

    @Test
    public void esIdentificadorValido_formatoIncorrecto_rechaza() {
        assertFalse(VerificacionMfaAcceso.esIdentificadorValido(null));
        assertFalse(VerificacionMfaAcceso.esIdentificadorValido("0123456789ABCDEF0123456789ABCDEF"));
        assertFalse(VerificacionMfaAcceso.esIdentificadorValido("' OR 1=1 --"));
        assertFalse(VerificacionMfaAcceso.esIdentificadorValido(UUID.randomUUID().toString()));
    }

    @Test
    public void admiteCodigo_fronteraTemporal_rechazaAntesYAlVencer() {
        VerificacionMfaAcceso verificacion = new VerificacionMfaAcceso(IDENTIFICADOR, UUID.randomUUID(),
                INICIO, INICIO + 90, 0, false);
        assertFalse(verificacion.admiteCodigo(INICIO - 1));
        assertTrue(verificacion.admiteCodigo(INICIO));
        assertTrue(verificacion.admiteCodigo(INICIO + 89));
        assertFalse(verificacion.admiteCodigo(INICIO + 90));
    }

    @Test
    public void admiteCodigo_consumidaOAgotada_rechaza() {
        UUID usuario = UUID.randomUUID();
        assertTrue(new VerificacionMfaAcceso(IDENTIFICADOR, usuario, INICIO, INICIO + 90, 2, false)
                .admiteCodigo(INICIO));
        assertFalse(new VerificacionMfaAcceso(IDENTIFICADOR, usuario, INICIO, INICIO + 90, 3, false)
                .admiteCodigo(INICIO));
        assertFalse(new VerificacionMfaAcceso(IDENTIFICADOR, usuario, INICIO, INICIO + 90, 0, true)
                .admiteCodigo(INICIO));
    }
}
