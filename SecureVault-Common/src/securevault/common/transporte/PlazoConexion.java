package securevault.common.transporte;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Deadline absoluto de una solicitud, incluyendo la espera en cola. */
public final class PlazoConexion implements AutoCloseable {
    private static final Logger REGISTRO = Logger.getLogger(PlazoConexion.class.getName());
    private static final int PLAZO_SEGUNDOS = 20;
    private final Socket socketEntrante;
    private final long inicioConexionNanos = System.nanoTime();
    private final ScheduledFuture<?> tareaVencimiento;
    private Socket socketSaliente;
    private boolean haTerminado;

    public PlazoConexion(Socket socketEntrante, ScheduledExecutorService temporizador) {
        this.socketEntrante = socketEntrante;
        tareaVencimiento = temporizador.schedule(new Runnable() {
            @Override
            public void run() {
                cerrarConexiones();
            }
        }, PLAZO_SEGUNDOS, TimeUnit.SECONDS);
    }

    public synchronized boolean asociarSalida(Socket conexion) {
        boolean esAceptada = estaVigente() && socketSaliente == null;
        if (esAceptada) {
            socketSaliente = conexion;
        } else {
            cerrarSocket(conexion);
        }
        return esAceptada;
    }

    public synchronized boolean estaVigente() {
        return !haTerminado && System.nanoTime() - inicioConexionNanos < TimeUnit.SECONDS.toNanos(PLAZO_SEGUNDOS);
    }

    private void cerrarConexiones() {
        Socket socketSalienteCapturado;
        synchronized (this) {
            haTerminado = true;
            socketSalienteCapturado = socketSaliente;
        }
        // Cerrar el socket TCP saliente desbloquea tambien la capa TLS.
        cerrarSocket(socketSalienteCapturado);
        cerrarSocket(socketEntrante);
    }

    public static void cerrarSocket(Socket conexion) {
        if (conexion != null) {
            try {
                conexion.close();
            } catch (IOException excepcion) {
                DiagnosticoFallo.registrar(REGISTRO, Level.FINE, "No fue posible cerrar el socket", excepcion);
            }
        }
    }

    @Override
    public void close() {
        tareaVencimiento.cancel(false);
        cerrarConexiones();
    }
}
