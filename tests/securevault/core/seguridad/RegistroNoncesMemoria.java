package securevault.core.seguridad;

import java.time.Clock;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.seguridad.RegistroNonces;

/** Registro provisional: no conserva nonces al reiniciar el proceso. */
public final class RegistroNoncesMemoria implements RegistroNonces {
    private static final int MARGEN_SEGUNDOS = 5;
    private final Map<String, Long> vencimientosPorNonce = new HashMap<>();
    private final Clock reloj;
    private final int maxNoncesRegistrados;
    private long ultimoInstante = Long.MIN_VALUE;
    private long ultimaLimpieza = Long.MIN_VALUE;

    public RegistroNoncesMemoria(Clock reloj, int maxNoncesRegistrados) {
        if (reloj == null || maxNoncesRegistrados <= 0) {
            throw new IllegalArgumentException("Configuracion de nonces invalida");
        }
        this.reloj = reloj;
        this.maxNoncesRegistrados = maxNoncesRegistrados;
    }

    @Override
    public synchronized boolean registrar(String identificadorClaveM2m, byte[] nonce, long instanteSolicitud) {
        long ahora = reloj.instant().getEpochSecond();
        boolean esAceptado = false;
        if (ahora >= ultimoInstante) {
            ultimoInstante = ahora;
            eliminarNoncesVencidos(ahora);
            String claveRegistroNonce = identificadorClaveM2m + ":" + Base64.getEncoder().encodeToString(nonce);
            if (vencimientosPorNonce.size() < maxNoncesRegistrados
                    && !vencimientosPorNonce.containsKey(claveRegistroNonce)
                    && instanteSolicitud >= ahora - AutenticadorM2m.VENTANA_SEGUNDOS
                    && instanteSolicitud <= ahora + AutenticadorM2m.VENTANA_SEGUNDOS) {
                vencimientosPorNonce.put(claveRegistroNonce,
                        instanteSolicitud + AutenticadorM2m.VENTANA_SEGUNDOS + MARGEN_SEGUNDOS);
                esAceptado = true;
            }
        }
        return esAceptado;
    }

    private void eliminarNoncesVencidos(long ahora) {
        if (ahora > ultimaLimpieza) {
            Iterator<Long> iterador = vencimientosPorNonce.values().iterator();
            while (iterador.hasNext()) {
                if (iterador.next() < ahora) {
                    iterador.remove();
                }
            }
            ultimaLimpieza = ahora;
        }
    }
}
