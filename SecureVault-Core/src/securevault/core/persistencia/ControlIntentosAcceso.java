package securevault.core.persistencia;

/** Cuota por usuario, compartida por todas sus verificaciones MFA de acceso. */
final class ControlIntentosAcceso {
    static final int MAX_FALLOS_CONTRASENA = 5;
    static final int MAX_FALLOS_MFA = 5;
    static final long SEGUNDOS_VENTANA = 300;

    private final long inicioVentana;
    private final int fallosContrasena;
    private final int fallosMfa;

    ControlIntentosAcceso(long inicioVentana, int fallosContrasena, int fallosMfa) {
        if (inicioVentana < 0 || fallosContrasena < 0 || fallosContrasena > MAX_FALLOS_CONTRASENA
                || fallosMfa < 0 || fallosMfa > MAX_FALLOS_MFA) {
            throw new IllegalArgumentException("Estado de intentos de acceso invalido");
        }
        this.inicioVentana = inicioVentana;
        this.fallosContrasena = fallosContrasena;
        this.fallosMfa = fallosMfa;
    }

    boolean admiteInstante(long instante) {
        return instante >= inicioVentana;
    }

    ControlIntentosAcceso actualizarVentana(long instante) {
        ControlIntentosAcceso control = this;
        if (admiteInstante(instante) && instante - inicioVentana >= SEGUNDOS_VENTANA) {
            control = new ControlIntentosAcceso(instante, 0, 0);
        }
        return control;
    }

    boolean admiteContrasena(long instante) {
        return admiteInstante(instante) && fallosContrasena < MAX_FALLOS_CONTRASENA;
    }

    boolean admiteMfa(long instante) {
        return admiteInstante(instante) && fallosMfa < MAX_FALLOS_MFA;
    }

    ControlIntentosAcceso registrarFalloContrasena() {
        return new ControlIntentosAcceso(inicioVentana,
                Math.min(MAX_FALLOS_CONTRASENA, fallosContrasena + 1), fallosMfa);
    }

    ControlIntentosAcceso registrarFalloMfa() {
        return new ControlIntentosAcceso(inicioVentana, fallosContrasena,
                Math.min(MAX_FALLOS_MFA, fallosMfa + 1));
    }

    long obtenerInicioVentana() {
        return inicioVentana;
    }

    int obtenerFallosContrasena() {
        return fallosContrasena;
    }

    int obtenerFallosMfa() {
        return fallosMfa;
    }
}
