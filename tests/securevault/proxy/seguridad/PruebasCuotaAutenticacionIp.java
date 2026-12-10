package securevault.proxy.seguridad;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import org.junit.Test;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class PruebasCuotaAutenticacionIp {
    private long instante;
    private final LongSupplier reloj = new LongSupplier() {
        @Override
        public long getAsLong() {
            return instante;
        }
    };

    @Test
    public void admitir_diezSolicitudes_mismaIpAgotaCuota() throws UnknownHostException {
        LimitadorIp limitador = LimitadorIp.paraAutenticacion(reloj);
        InetAddress direccion = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        agotar(limitador, direccion);
        assertFalse(limitador.admitir(direccion));
    }

    @Test
    public void admitir_seisSegundos_recargaUnCredito() throws UnknownHostException {
        LimitadorIp limitador = LimitadorIp.paraAutenticacion(reloj);
        InetAddress direccion = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        agotar(limitador, direccion);
        instante += TimeUnit.SECONDS.toNanos(6);
        assertTrue(limitador.admitir(direccion));
        assertFalse(limitador.admitir(direccion));
    }

    @Test
    public void admitir_ipDistintaYCuotaGeneral_independientes() throws UnknownHostException {
        LimitadorIp limitador = LimitadorIp.paraAutenticacion(reloj);
        InetAddress primera = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        InetAddress segunda = InetAddress.getByAddress(new byte[]{127, 0, 0, 2});
        agotar(limitador, primera);
        assertFalse(limitador.admitir(primera));
        assertTrue(limitador.admitir(segunda));
        assertTrue(new LimitadorIp(reloj).admitir(primera));
    }

    @Test
    public void admitir_unMinuto_recuperaCuotaCompleta() throws UnknownHostException {
        LimitadorIp limitador = LimitadorIp.paraAutenticacion(reloj);
        InetAddress direccion = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        agotar(limitador, direccion);
        instante += TimeUnit.MINUTES.toNanos(1);
        agotar(limitador, direccion);
        assertFalse(limitador.admitir(direccion));
    }

    private static void agotar(LimitadorIp limitador, InetAddress direccion) {
        for (int intento = 0; intento < 10; intento++) {
            assertTrue(limitador.admitir(direccion));
        }
    }
}
