package securevault.common.transporte;

import java.io.IOException;
import java.security.cert.CertificateExpiredException;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public final class DiagnosticoFalloTest {
    @Test
    public void describir_falloEncadenado_conservaOrigenYOmiteSecretos() {
        SQLException cierre = new SQLException("secreto-cierre");
        cierre.setNextException(new SQLTimeoutException("secreto-jdbc"));
        CertificateExpiredException certificado = new CertificateExpiredException("secreto-certificado");
        IOException fallo = new IOException("secreto-principal", certificado);
        fallo.addSuppressed(cierre);
        fallo.setStackTrace(new StackTraceElement[]{new StackTraceElement("securevault.Prueba", "conectar",
            "ruta-confidencial", 42)});

        String detalle = DiagnosticoFallo.describir(fallo);

        assertTrue(detalle.contains("java.io.IOException"));
        assertTrue(detalle.contains("java.security.cert.CertificateExpiredException"));
        assertTrue(detalle.contains("securevault.Prueba.conectar:42"));
        assertTrue(detalle.contains("Suprimida:"));
        assertTrue(detalle.contains("java.sql.SQLTimeoutException"));
        assertTrue(detalle.contains("Encadenada JDBC:"));
        assertTrue(detalle.contains("Causa:"));
        assertFalse(detalle.contains("secreto-"));
        assertFalse(detalle.contains("ruta-confidencial"));
    }

    @Test
    public void describir_causasCiclicas_terminaSinRepetir() {
        IOException primera = new IOException("primera");
        IOException segunda = new IOException("segunda");
        primera.initCause(segunda);
        segunda.initCause(primera);

        String detalle = DiagnosticoFallo.describir(primera);

        assertTrue(detalle.contains("[cadena limitada o repetida]"));
        assertFalse(detalle.contains("primera"));
        assertFalse(detalle.contains("segunda"));
    }

    @Test
    public void registrar_falloInesperado_publicaTrazaSaneada() {
        Logger registro = Logger.getAnonymousLogger();
        registro.setUseParentHandlers(false);
        registro.setLevel(Level.ALL);
        CapturaRegistro captura = new CapturaRegistro();
        registro.addHandler(captura);
        try {
            IllegalStateException fallo = new IllegalStateException("secreto-no-publicable");
            DiagnosticoFallo.registrar(registro, Level.SEVERE, "Operacion fallida", fallo);

            assertNotNull(captura.ultimoRegistro);
            assertEquals(Level.SEVERE, captura.ultimoRegistro.getLevel());
            assertTrue(captura.ultimoRegistro.getMessage().contains("Operacion fallida"));
            assertTrue(captura.ultimoRegistro.getMessage().contains("java.lang.IllegalStateException"));
            assertFalse(captura.ultimoRegistro.getMessage().contains("secreto-no-publicable"));
            assertNull(captura.ultimoRegistro.getThrown());
        } finally {
            registro.removeHandler(captura);
        }
    }

    private static final class CapturaRegistro extends Handler {
        private LogRecord ultimoRegistro;

        @Override
        public void publish(LogRecord registro) {
            ultimoRegistro = registro;
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    }
}
