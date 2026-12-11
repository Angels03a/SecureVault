package securevault.client.vista;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.VBox;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Disposicion comun de los paneles y transferencia de la contrasena del control JavaFX. */
abstract class PanelCliente extends VBox implements AutoCloseable {
    private final CoordinadorVistas coordinador;

    PanelCliente(CoordinadorVistas coordinador, String titulo, String descripcion) {
        this.coordinador = coordinador;
        setSpacing(12);
        setPadding(new Insets(24));
        setAlignment(Pos.TOP_LEFT);
        Label encabezado = new Label(titulo);
        encabezado.getStyleClass().add("titulo");
        Label instrucciones = new Label(descripcion);
        instrucciones.setWrapText(true);
        instrucciones.getStyleClass().add("subtitulo");
        getChildren().addAll(encabezado, instrucciones);
    }

    final CoordinadorVistas obtenerCoordinador() {
        return coordinador;
    }

    static CredencialLecturaUnica tomarClave(PasswordField campo) {
        char[] caracteres = campo.getText().toCharArray();
        campo.clear();
        return new CredencialLecturaUnica(caracteres);
    }

    String obtenerAvisoSalida() {
        return "";
    }

    @Override
    public abstract void close();
}
