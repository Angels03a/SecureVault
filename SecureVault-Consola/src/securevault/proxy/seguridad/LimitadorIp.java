package securevault.proxy.seguridad;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** Cubeta de tokens por IP, con capacidad finita y reloj monotonico. */
public final class LimitadorIp {
    private static final int SOLICITUDES_POR_SEGUNDO = 10;
    private static final int RAFAGA = 15;
    private static final int MAX_DIRECCIONES = 4096;
    private static final long RETENCION_NANOS = TimeUnit.MINUTES.toNanos(1);
    private static final long LIMPIEZA_NANOS = TimeUnit.SECONDS.toNanos(1);
    private static final double NANOS_POR_SEGUNDO = TimeUnit.SECONDS.toNanos(1);
    private final Map<InetAddress, Cubeta> cubetas = new HashMap<>();
    private final LongSupplier reloj;
    private long ultimaLimpieza;

    public LimitadorIp(LongSupplier reloj) {
        this.reloj = reloj;
        ultimaLimpieza = reloj.getAsLong();
    }

    public synchronized boolean admitir(InetAddress direccion) {
        long ahora = reloj.getAsLong();
        limpiar(ahora);
        Cubeta cubeta = cubetas.get(direccion);
        if (cubeta == null && cubetas.size() < MAX_DIRECCIONES) {
            cubeta = new Cubeta(ahora);
            cubetas.put(direccion, cubeta);
        }
        boolean esAceptada = false;
        if (cubeta != null) {
            esAceptada = cubeta.consumir(ahora);
        }
        return esAceptada;
    }

    private void limpiar(long ahora) {
        if (ahora - ultimaLimpieza >= LIMPIEZA_NANOS) {
            cubetas.values().removeIf(cubeta -> ahora - cubeta.ultimaPeticion >= RETENCION_NANOS);
            ultimaLimpieza = ahora;
        }
    }

    private static final class Cubeta {
        private double tokens = RAFAGA;
        private long ultimaPeticion;

        private Cubeta(long ahora) {
            ultimaPeticion = ahora;
        }

        private boolean consumir(long ahora) {
            double segundos = Math.max(0L, ahora - ultimaPeticion) / NANOS_POR_SEGUNDO;
            tokens = Math.min(RAFAGA, tokens + segundos * SOLICITUDES_POR_SEGUNDO);
            ultimaPeticion = ahora;
            boolean tieneToken = tokens >= 1;
            if (tieneToken) {
                tokens--;
            }
            return tieneToken;
        }
    }
}
