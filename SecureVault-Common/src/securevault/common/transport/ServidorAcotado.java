package securevault.common.transport;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Predicate;
import java.util.logging.Logger;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/** Limita la admision antes de cualquier handshake o reserva de cuerpos. */
public final class ServidorAcotado {
    private static final Logger REGISTRO = Logger.getLogger(ServidorAcotado.class.getName());
    private static final int TRABAJADORES = 4;
    private static final int MAX_COLA = 8;
    private static final int INTERVALO_REGISTRO_SEGUNDOS = 30;

    @FunctionalInterface
    public interface Procesador {
        boolean procesar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador)
                throws IOException, GeneralSecurityException;
    }

    private final TlsTransport transporte;
    private final Predicate<InetAddress> admitir;
    private final Procesador procesador;
    private final LongAdder rechazos = new LongAdder();
    private final LongAdder fallos = new LongAdder();
    private final ThreadPoolExecutor trabajadores = new ThreadPoolExecutor(TRABAJADORES, TRABAJADORES,
            0L, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(MAX_COLA));
    private final ScheduledThreadPoolExecutor temporizador = new ScheduledThreadPoolExecutor(2);

    public ServidorAcotado(TlsTransport transporte, Predicate<InetAddress> admitir, Procesador procesador) {
        this.transporte = transporte;
        this.admitir = admitir;
        this.procesador = procesador;
        temporizador.setRemoveOnCancelPolicy(true);
    }

    public void escuchar(InetSocketAddress direccion) throws IOException {
        temporizador.scheduleAtFixedRate(this::registrarResumen, INTERVALO_REGISTRO_SEGUNDOS,
                INTERVALO_REGISTRO_SEGUNDOS, TimeUnit.SECONDS);
        try (SSLServerSocket servidor = transporte.listen(direccion)) {
            REGISTRO.info("Servidor TLS en escucha");
            while (!servidor.isClosed() && !Thread.currentThread().isInterrupted()) {
                SSLSocket conexion = (SSLSocket) servidor.accept();
                admitirConexion(conexion);
            }
        } finally {
            trabajadores.shutdownNow().forEach(tarea -> ((TareaConexion) tarea).plazo.close());
            // Los trabajadores activos conservan sus deadlines hasta terminar.
            temporizador.shutdown();
        }
    }

    private void admitirConexion(SSLSocket conexion) {
        if (admitir.test(conexion.getInetAddress())) {
            PlazoConexion plazo = new PlazoConexion(conexion, temporizador);
            try {
                trabajadores.execute(new TareaConexion(conexion, plazo));
            } catch (RejectedExecutionException excepcion) {
                rechazos.increment();
                plazo.close();
            }
        } else {
            rechazos.increment();
            PlazoConexion.cerrarSocket(conexion);
        }
    }

    private void registrarResumen() {
        long totalRechazos = rechazos.sumThenReset();
        long totalFallos = fallos.sumThenReset();
        if (totalRechazos > 0 || totalFallos > 0) {
            REGISTRO.warning("Conexiones rechazadas: " + totalRechazos + "; fallos de transporte: " + totalFallos);
        }
    }

    private final class TareaConexion implements Runnable {
        private final SSLSocket conexion;
        private final PlazoConexion plazo;

        private TareaConexion(SSLSocket conexion, PlazoConexion plazo) {
            this.conexion = conexion;
            this.plazo = plazo;
        }

        @Override
        public void run() {
            try (PlazoConexion recurso = plazo) {
                if (recurso.estaVigente()) {
                    transporte.autenticarAceptado(conexion, temporizador);
                    if (recurso.estaVigente()) {
                        if (!procesador.procesar(conexion, recurso, temporizador)) {
                            rechazos.increment();
                        }
                    }
                }
            } catch (IOException | GeneralSecurityException | RuntimeException excepcion) {
                // Frontera de red: no registrar cuerpos ni excepciones potencialmente sensibles.
                fallos.increment();
            }
        }
    }
}
