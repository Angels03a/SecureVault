package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Map;
import java.util.function.Function;
import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.assertTrue;
import securevault.client.comunicacion.ConexionProxy;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.pruebas.PruebasRed;

/** Procesos reales, esquema aislado y autenticacion humana real y registro firmado de laboratorio. */
public final class PruebasFinanzasRed {
    private final PruebasResolucionOrdenJdbc escenario = new PruebasResolucionOrdenJdbc();
    private final PruebasRed red = new PruebasRed();

    @BeforeClass
    public static void abrirAdministracion() throws SQLException, GeneralSecurityException {
        PruebasResolucionOrdenJdbc.abrirAdministracion();
    }

    @Before
    public void preparar() throws SQLException, IOException, GeneralSecurityException, InterruptedException {
        Map<String, String> configuracion = escenario.prepararParaRed();
        try {
            final ConexionProxy cliente = red.iniciarFinanzas(configuracion);
            escenario.conectarRed(new Function<byte[], RespuestaTransporte>() {
                @Override
                public RespuestaTransporte apply(byte[] trama) {
                    ResultadoOperacion<RespuestaTransporte> respuesta = cliente.enviarConRespuesta(trama);
                    assertTrue("La red debe devolver una respuesta correlacionada", respuesta.esAceptado());
                    return respuesta.obtenerValor();
                }
            });
        } finally {
            configuracion.clear();
        }
    }

    @After
    public void limpiar() throws InterruptedException, SQLException {
        try {
            red.limpiar();
        } finally {
            try {
                escenario.desactivarSupervisor();
            } finally {
                escenario.directorio.delete();
            }
        }
    }

    @AfterClass
    public static void cerrarAdministracion() throws SQLException {
        PruebasResolucionOrdenJdbc.cerrarAdministracion();
    }

    @Test
    public void resolver_porRed_autorizaOrdenFirmadaUnaVez()
            throws SQLException, IOException, GeneralSecurityException, InterruptedException {
        escenario.comprobarFlujoRed(DecisionCanonica.Decision.AUTORIZADA);
    }

    @Test
    public void resolver_porRed_rechazaOrdenFirmadaUnaVez()
            throws SQLException, IOException, GeneralSecurityException, InterruptedException {
        escenario.comprobarFlujoRed(DecisionCanonica.Decision.RECHAZADA);
    }
}
