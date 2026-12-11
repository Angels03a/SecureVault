package securevault.client;

import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.control.Alert;
import javafx.stage.Stage;
import securevault.client.vista.CoordinadorVistas;
import securevault.common.configuracion.ConfiguracionLocal;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.transporte.DiagnosticoFallo;

/** Punto de entrada del cliente de escritorio. */
public final class AplicacionCliente extends Application {
    private static final Logger REGISTRO = Logger.getLogger(AplicacionCliente.class.getName());
    private CoordinadorVistas coordinador;

    @Override
    public void start(Stage ventanaPrincipal) {
        try {
            ConfiguracionLocal.cargarCliente();
            coordinador = new CoordinadorVistas(ventanaPrincipal);
            coordinador.iniciar();
        } catch (IOException | ExcepcionConfiguracionInvalida excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Configuracion del cliente no disponible", excepcion);
            Alert aviso = new Alert(Alert.AlertType.ERROR);
            aviso.setTitle("SecureVault");
            aviso.setHeaderText("No se pudo iniciar el cliente");
            aviso.setContentText("Revise cliente.properties y proxy.cer en la configuración local.");
            aviso.showAndWait();
            Platform.exit();
        }
    }

    @Override
    public void stop() {
        if (coordinador != null) {
            coordinador.cerrar();
        }
    }

    public static void main(String[] argumentos) {
        launch(argumentos);
    }
}
