package securevault.pruebas;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import static org.junit.Assert.assertTrue;

/** Cierra los trabajadores de una prueba concurrente sin sustituir su fallo principal. */
public final class CierreEjecutorPruebas implements AutoCloseable {
    private final ExecutorService ejecutor;
    private final CountDownLatch salida;
    private final int segundosEspera;

    public CierreEjecutorPruebas(ExecutorService ejecutor, CountDownLatch salida, int segundosEspera) {
        this.ejecutor = ejecutor;
        this.salida = salida;
        this.segundosEspera = segundosEspera;
    }

    @Override
    public void close() throws InterruptedException {
        salida.countDown();
        ejecutor.shutdownNow();
        try {
            assertTrue("Hilos de prueba deben terminar", ejecutor.awaitTermination(segundosEspera, TimeUnit.SECONDS));
        } catch (InterruptedException excepcion) {
            Thread.currentThread().interrupt();
            throw excepcion;
        }
    }
}
