package securevault.core.seguridad;

import java.time.Clock;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.RegistroNonces;

/** Registro provisional: no conserva nonces al reiniciar el proceso. */
public final class RegistroNoncesMemoria implements RegistroNonces {
    private static final int MARGEN_SEGUNDOS = 5;
    private final Map<String, Long> vencimientos = new HashMap<>();
    private final Clock reloj;
    private final int capacidad;
    private long ultimoInstante = Long.MIN_VALUE;
    private long ultimaLimpieza = Long.MIN_VALUE;

    public RegistroNoncesMemoria(Clock reloj, int capacidad) {
        if (reloj == null || capacidad <= 0) {
            throw new IllegalArgumentException("Configuracion de nonces invalida");
        }
        this.reloj = reloj;
        this.capacidad = capacidad;
    }

    @Override
    public synchronized boolean registrar(String identificador, byte[] nonce, long instante) {
        long ahora = reloj.instant().getEpochSecond();
        boolean esAceptado = false;
        if (ahora >= ultimoInstante) {
            ultimoInstante = ahora;
            limpiar(ahora);
            String clave = identificador + ":" + Base64.getEncoder().encodeToString(nonce);
            if (vencimientos.size() < capacidad && !vencimientos.containsKey(clave)
                    && instante >= ahora - AutenticadorM2m.VENTANA_SEGUNDOS
                    && instante <= ahora + AutenticadorM2m.VENTANA_SEGUNDOS) {
                vencimientos.put(clave, instante + AutenticadorM2m.VENTANA_SEGUNDOS + MARGEN_SEGUNDOS);
                esAceptado = true;
            }
        }
        return esAceptado;
    }

    private void limpiar(long ahora) {
        if (ahora > ultimaLimpieza) {
            vencimientos.values().removeIf(vencimiento -> vencimiento < ahora);
            ultimaLimpieza = ahora;
        }
    }
}
