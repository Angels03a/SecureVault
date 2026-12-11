package securevault.common.transporte;

import java.io.IOException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.junit.Test;
import static org.junit.Assert.assertEquals;

public final class PruebasPlazoAuditoria {
    @Test
    public void ampliarEsperaAuditoria_proxy_esperaAcotada() throws IOException {
        try (SSLSocket conexion = (SSLSocket) SSLSocketFactory.getDefault().createSocket()) {
            conexion.setSoTimeout(5000);
            TransporteTls.ampliarEsperaAuditoria(conexion, false);
            assertEquals(12000, conexion.getSoTimeout());
        }
    }

    @Test
    public void ampliarEsperaAuditoria_cliente_esperaAcotada() throws IOException {
        try (SSLSocket conexion = (SSLSocket) SSLSocketFactory.getDefault().createSocket()) {
            conexion.setSoTimeout(5000);
            TransporteTls.ampliarEsperaAuditoria(conexion, true);
            assertEquals(16000, conexion.getSoTimeout());
        }
    }
}
