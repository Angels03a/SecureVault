package securevault.proxy.seguridad;

import java.net.InetAddress;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** Cuota de conexiones por IP mediante token bucket, con capacidad finita y reloj monotonico. */
public final class LimitadorIp {
    private static final int SOLICITUDES_POR_SEGUNDO = 10;
    private static final int CAPACIDAD_RAFAGA = 15;
    private static final int AUTENTICACIONES_POR_MINUTO = 10;
    private static final int MAX_DIRECCIONES = 4096;
    private static final long RETENCION_NANOS = TimeUnit.MINUTES.toNanos(1);
    private static final long LIMPIEZA_NANOS = TimeUnit.SECONDS.toNanos(1);
    private static final double NANOS_POR_SEGUNDO = TimeUnit.SECONDS.toNanos(1);
    private final Map<InetAddress, CuotaConexionesIp> cuotasPorIp = new HashMap<>();
    private final LongSupplier relojMonotonico;
    private final double solicitudesPorSegundo;
    private final int capacidadRafaga;
    private long ultimaLimpieza;

    public LimitadorIp(LongSupplier relojMonotonico) {
        this(relojMonotonico, SOLICITUDES_POR_SEGUNDO, CAPACIDAD_RAFAGA);
    }

    private LimitadorIp(LongSupplier relojMonotonico, double solicitudesPorSegundo, int capacidadRafaga) {
        this.relojMonotonico = relojMonotonico;
        this.solicitudesPorSegundo = solicitudesPorSegundo;
        this.capacidadRafaga = capacidadRafaga;
        ultimaLimpieza = relojMonotonico.getAsLong();
    }

    /** Cuota independiente para LOGIN y MFA_VERIFY; se recarga por completo en un minuto. */
    public static LimitadorIp paraAutenticacion(LongSupplier relojMonotonico) {
        return new LimitadorIp(relojMonotonico, AUTENTICACIONES_POR_MINUTO / 60.0, AUTENTICACIONES_POR_MINUTO);
    }

    public synchronized boolean admitir(InetAddress direccionIp) {
        long ahora = relojMonotonico.getAsLong();
        eliminarCuotasInactivas(ahora);
        CuotaConexionesIp cuotaIp = cuotasPorIp.get(direccionIp);
        if (cuotaIp == null && cuotasPorIp.size() < MAX_DIRECCIONES) {
            cuotaIp = new CuotaConexionesIp(ahora);
            cuotasPorIp.put(direccionIp, cuotaIp);
        }
        boolean esAceptada = false;
        if (cuotaIp != null) {
            esAceptada = cuotaIp.consumirCredito(ahora);
        }
        return esAceptada;
    }

    private void eliminarCuotasInactivas(long ahora) {
        if (ahora - ultimaLimpieza >= LIMPIEZA_NANOS) {
            Iterator<CuotaConexionesIp> iterador = cuotasPorIp.values().iterator();
            while (iterador.hasNext()) {
                CuotaConexionesIp cuotaIp = iterador.next();
                if (ahora - cuotaIp.ultimaPeticion >= RETENCION_NANOS) {
                    iterador.remove();
                }
            }
            ultimaLimpieza = ahora;
        }
    }

    private final class CuotaConexionesIp {
        private double creditosDisponibles = capacidadRafaga;
        private long ultimaPeticion;

        private CuotaConexionesIp(long ahora) {
            ultimaPeticion = ahora;
        }

        private boolean consumirCredito(long ahora) {
            double segundos = Math.max(0L, ahora - ultimaPeticion) / NANOS_POR_SEGUNDO;
            creditosDisponibles = Math.min(capacidadRafaga, creditosDisponibles + segundos * solicitudesPorSegundo);
            ultimaPeticion = ahora;
            boolean tieneCredito = creditosDisponibles >= 1;
            if (tieneCredito) {
                creditosDisponibles--;
            }
            return tieneCredito;
        }
    }
}
