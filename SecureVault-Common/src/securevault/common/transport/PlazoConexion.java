package securevault.common.transport;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/** Deadline absoluto de una solicitud, incluyendo la espera en cola. */
public final class PlazoConexion implements AutoCloseable {
    private static final Logger REGISTRO = Logger.getLogger(PlazoConexion.class.getName());
    private static final int PLAZO_SEGUNDOS = 20;
    private final Socket entrada;
    private final long inicio = System.nanoTime();
    private final ScheduledFuture<?> vencimiento;
    private Socket salida;
    private boolean haTerminado;

    public PlazoConexion(Socket entrada, ScheduledExecutorService temporizador) {
        this.entrada = entrada;
        vencimiento = temporizador.schedule(this::cerrarConexiones, PLAZO_SEGUNDOS, TimeUnit.SECONDS);
    }

    public synchronized boolean asociarSalida(Socket conexion) {
        boolean esAceptada = estaVigente() && salida == null;
        if (esAceptada) {
            salida = conexion;
        } else {
            cerrarSocket(conexion);
        }
        return esAceptada;
    }

    public synchronized boolean estaVigente() {
        return !haTerminado && System.nanoTime() - inicio < TimeUnit.SECONDS.toNanos(PLAZO_SEGUNDOS);
    }

    private void cerrarConexiones() {
        Socket conexionSalida;
        synchronized (this) {
            haTerminado = true;
            conexionSalida = salida;
        }
        // Cerrar el socket TCP saliente desbloquea tambien la capa TLS.
        cerrarSocket(conexionSalida);
        cerrarSocket(entrada);
    }

    public static void cerrarSocket(Socket conexion) {
        if (conexion != null) {
            try {
                conexion.close();
            } catch (IOException excepcion) {
                REGISTRO.fine("No fue posible cerrar el socket");
            }
        }
    }

    @Override
    public void close() {
        vencimiento.cancel(false);
        cerrarConexiones();
    }
}
