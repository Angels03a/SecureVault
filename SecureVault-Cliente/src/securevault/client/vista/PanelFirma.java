package securevault.client.vista;

import java.io.File;
import java.nio.file.Path;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.stage.FileChooser;
import securevault.client.aplicacion.IdentidadFirmaLocal;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Seleccion de un PKCS12 provisionado. La contrasena se pide en cada firma. */
final class PanelFirma extends GridPane implements AutoCloseable {
    private final TextField identificador = new TextField();
    private final TextField ubicacion = new TextField();
    private final PasswordField contrasena = new PasswordField();
    private Path archivo;

    PanelFirma(final CoordinadorVistas coordinador) {
        setHgap(12);
        setVgap(8);
        setPadding(new Insets(8, 0, 8, 0));
        identificador.setPromptText("Identificador de clave registrado en Core");
        ubicacion.setEditable(false);
        ubicacion.setPromptText("Almacén local .p12");
        contrasena.setPromptText("Contraseña del almacén de firma");
        Button elegir = new Button("Seleccionar…");
        elegir.getStyleClass().add("secundario");
        elegir.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                FileChooser selector = new FileChooser();
                selector.setTitle("Seleccionar identidad privada de firma");
                selector.getExtensionFilters().add(new FileChooser.ExtensionFilter("PKCS12", "*.p12", "*.pfx"));
                File seleccion = selector.showOpenDialog(coordinador.obtenerVentana());
                if (seleccion != null) {
                    archivo = seleccion.toPath().toAbsolutePath().normalize();
                    ubicacion.setText(archivo.getFileName().toString());
                }
            }
        });
        HBox fila = new HBox(8, ubicacion, elegir);
        HBox.setHgrow(ubicacion, Priority.ALWAYS);
        addRow(0, new Label("ID de clave"), identificador);
        addRow(1, new Label("Almacén privado"), fila);
        addRow(2, new Label("Contraseña"), contrasena);
        GridPane.setHgrow(identificador, Priority.ALWAYS);
        GridPane.setHgrow(fila, Priority.ALWAYS);
        GridPane.setHgrow(contrasena, Priority.ALWAYS);
    }

    IdentidadFirmaLocal obtenerIdentidad() {
        return new IdentidadFirmaLocal(archivo, identificador.getText());
    }

    boolean estaCompleta() {
        return obtenerIdentidad().esValida() && contrasena.getLength() > 0 && contrasena.getLength() <= 1024;
    }

    CredencialLecturaUnica transferirClave() {
        return PanelCliente.tomarClave(contrasena);
    }

    void limpiarClave() {
        contrasena.clear();
    }

    @Override
    public void close() {
        limpiarClave();
        identificador.clear();
        ubicacion.clear();
        archivo = null;
    }
}
