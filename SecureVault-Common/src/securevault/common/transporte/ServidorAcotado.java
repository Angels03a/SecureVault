package securevault.common.transporte;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/** Limita la admision antes de cualquier handshake o reserva de cuerpos. */
public final class ServidorAcotado {
    private static final Logger REGISTRO = Logger.getLogger(ServidorAcotado.class.getName());
    private static final int MAX_CONEXIONES_EN_PROCESO = 4;
    private static final int MAX_CONEXIONES_EN_COLA = 8;
    private static final int INTERVALO_REGISTRO_SEGUNDOS = 30;

    @FunctionalInterface
    public interface Procesador {
        boolean procesar(SSLSocket conexion, PlazoConexion plazo, ScheduledThreadPoolExecutor temporizador)
                throws IOException, GeneralSecurityException;
    }

    private final TransporteTls transporte;
    private final Predicate<InetAddress> criterioAdmision;
    private final Procesador procesador;
    private final LongAdder rechazos = new LongAdder();
    private final LongAdder fallosEntradaSalida = new LongAdder();
    private final LongAdder tiemposAgotados = new LongAdder();
    private final LongAdder fallosTls = new LongAdder();
    private final LongAdder fallosHandshake = new LongAdder();
    private final LongAdder fallosCriptograficos = new LongAdder();
    private final LongAdder fallosInesperados = new LongAdder();
    private final AtomicBoolean diagnosticoInesperadoEmitido = new AtomicBoolean();
    private final AtomicBoolean diagnosticoCriptograficoEmitido = new AtomicBoolean();
    private final ThreadPoolExecutor ejecutorConexiones = new ThreadPoolExecutor(MAX_CONEXIONES_EN_PROCESO,
            MAX_CONEXIONES_EN_PROCESO,
            0L, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(MAX_CONEXIONES_EN_COLA));
    private final ScheduledThreadPoolExecutor temporizador = new ScheduledThreadPoolExecutor(2);

    public ServidorAcotado(TransporteTls transporte, Predicate<InetAddress> criterioAdmision, Procesador procesador) {
        this.transporte = transporte;
        this.criterioAdmision = criterioAdmision;
        this.procesador = procesador;
        temporizador.setRemoveOnCancelPolicy(true);
    }

    public void escuchar(InetSocketAddress direccion) throws IOException {
        temporizador.scheduleAtFixedRate(new Runnable() {
            @Override
            public void run() {
                registrarResumen();
            }
        }, INTERVALO_REGISTRO_SEGUNDOS,
                INTERVALO_REGISTRO_SEGUNDOS, TimeUnit.SECONDS);
        try (SSLServerSocket servidor = transporte.escuchar(direccion)) {
            REGISTRO.info("Servidor TLS en escucha");
            while (!servidor.isClosed() && !Thread.currentThread().isInterrupted()) {
                SSLSocket conexion = (SSLSocket) servidor.accept();
                admitirConexion(conexion);
            }
        } finally {
            for (Runnable tarea : ejecutorConexiones.shutdownNow()) {
                ((TareaConexion) tarea).plazo.close();
            }
            // Los trabajadores activos conservan sus deadlines hasta terminar.
            temporizador.shutdown();
        }
    }

    private void admitirConexion(SSLSocket conexion) {
        if (criterioAdmision.test(conexion.getInetAddress())) {
            PlazoConexion plazo = new PlazoConexion(conexion, temporizador);
            try {
                ejecutorConexiones.execute(new TareaConexion(conexion, plazo));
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
        diagnosticoInesperadoEmitido.set(false);
        diagnosticoCriptograficoEmitido.set(false);
        long totalRechazos = rechazos.sumThenReset();
        long totalFallos = fallosEntradaSalida.sumThenReset();
        long totalTiempos = tiemposAgotados.sumThenReset();
        long totalTls = fallosTls.sumThenReset();
        long totalHandshake = fallosHandshake.sumThenReset();
        long totalCriptograficos = fallosCriptograficos.sumThenReset();
        long totalInesperados = fallosInesperados.sumThenReset();
        if (totalRechazos + totalFallos + totalTiempos + totalTls + totalHandshake
                + totalCriptograficos + totalInesperados > 0) {
            REGISTRO.warning("Rechazos: " + totalRechazos + "; entrada/salida: " + totalFallos
                    + "; tiempos agotados: " + totalTiempos + "; TLS: " + totalTls + "; handshake: " + totalHandshake
                    + "; criptografia: " + totalCriptograficos + "; inesperados: " + totalInesperados);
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
            try (PlazoConexion plazoActivo = plazo) {
                procesarConexion(plazoActivo);
            } catch (SocketTimeoutException excepcion) {
                tiemposAgotados.increment();
                DiagnosticoFallo.registrar(REGISTRO, Level.FINE, "Tiempo de espera de conexion agotado", excepcion);
            } catch (SSLHandshakeException excepcion) {
                fallosHandshake.increment();
                DiagnosticoFallo.registrar(REGISTRO, Level.FINE, "Negociacion TLS rechazada", excepcion);
            } catch (SSLException excepcion) {
                fallosTls.increment();
                DiagnosticoFallo.registrar(REGISTRO, Level.FINE, "Fallo TLS durante la conexion", excepcion);
            } catch (IOException excepcion) {
                fallosEntradaSalida.increment();
                DiagnosticoFallo.registrar(REGISTRO, Level.FINE, "Fallo de entrada/salida en conexion", excepcion);
            } catch (GeneralSecurityException excepcion) {
                fallosCriptograficos.increment();
                if (diagnosticoCriptograficoEmitido.compareAndSet(false, true)) {
                    DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Fallo criptografico en conexion", excepcion);
                }
            } catch (RuntimeException excepcion) {
                fallosInesperados.increment();
                if (diagnosticoInesperadoEmitido.compareAndSet(false, true)) {
                    DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado al procesar conexion",
                            excepcion);
                }
            }
        }

        private void procesarConexion(PlazoConexion plazoActivo) throws IOException, GeneralSecurityException {
            if (plazoActivo.estaVigente()) {
                transporte.autenticarAceptado(conexion, temporizador);
                if (plazoActivo.estaVigente() && !procesador.procesar(conexion, plazoActivo, temporizador)) {
                    rechazos.increment();
                }
            }
        }
    }
}
