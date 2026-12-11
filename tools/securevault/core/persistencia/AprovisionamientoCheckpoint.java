package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;

/** Inicializacion explicita y unica, con el Core detenido y un directorio protegido vacio. */
public final class AprovisionamientoCheckpoint {
    private static final Logger REGISTRO = Logger.getLogger(AprovisionamientoCheckpoint.class.getName());

    private AprovisionamientoCheckpoint() {
    }

    public static void main(String[] argumentos) {
        boolean inicializado = false;
        try {
            if (argumentos.length == 1 && "--inicializar".equals(argumentos[0])) {
                inicializado = inicializar();
            }
        } catch (IOException | SQLException | GeneralSecurityException | RuntimeException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Inicializacion de checkpoint rechazada", excepcion);
        }
        if (!inicializado) {
            System.exit(1);
        }
    }

    private static boolean inicializar() throws IOException, SQLException, GeneralSecurityException {
        ConexionesMysql conexiones = ConexionesMysql.cargar();
        conexiones.verificar();
        CifradoReposo cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        ResultadoOperacion<RegistroClavesFirma> registro = RegistroClavesFirma.cargarConfigurado();
        if (!registro.esAceptado()) {
            throw new GeneralSecurityException("Registro de firmas no autenticado");
        }
        UUID instalacion = UUID.fromString(ConfiguracionEntorno.obtenerValorObligatorio("SV_INSTALLATION_ID"));
        Clock reloj = Clock.systemUTC();
        AnclajeBitacora anclaje = AnclajeBitacora.cargar(instalacion, reloj);
        VerificadorEvidenciaAuditoria evidencia = new VerificadorEvidenciaAuditoria(new RepositorioOrdenesJdbc(cifrado),
                cifrado, registro.obtenerValor(), reloj);
        boolean inicializado;
        try (Connection conexion = conexiones.abrir()) {
            conexion.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            conexion.setAutoCommit(false);
            try {
                long inicio = System.nanoTime();
                BitacoraSeguridadJdbc.CabezaBitacora cabeza =
                        new BitacoraSeguridadJdbc(instalacion).obtenerCabezaVerificada(conexion);
                inicializado = evidencia.verificar(conexion, inicio) == EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE
                        && anclaje.inicializar(cabeza);
                conexion.commit();
            } catch (SQLException | IOException | GeneralSecurityException | RuntimeException excepcion) {
                conexiones.revertir(conexion, excepcion);
                throw excepcion;
            }
        }
        return inicializado;
    }
}
