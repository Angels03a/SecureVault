package securevault.client.vista;

import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;
import securevault.client.aplicacion.CodigoVirtual;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** El TOTP nunca reside en un TextField; solo se muestran marcas de longitud. */
final class TecladoVirtual extends VBox implements AutoCloseable {
    private final CodigoVirtual codigo = new CodigoVirtual();
    private final Label mascara = new Label();

    TecladoVirtual() {
        setSpacing(8);
        setAlignment(Pos.CENTER);
        mascara.getStyleClass().add("mascara");
        getChildren().addAll(mascara, crearBotones());
        actualizarMascara();
    }

    private GridPane crearBotones() {
        GridPane rejilla = new GridPane();
        rejilla.setAlignment(Pos.CENTER);
        rejilla.setHgap(8);
        rejilla.setVgap(8);
        String orden = "1234567890";
        for (int indice = 0; indice < orden.length(); indice++) {
            final char digito = orden.charAt(indice);
            Button boton = crearBoton(Character.toString(digito));
            boton.setOnAction(new EventHandler<ActionEvent>() {
                @Override
                public void handle(ActionEvent evento) {
                    codigo.agregar(digito);
                    actualizarMascara();
                }
            });
            rejilla.add(boton, indice % 3, indice / 3);
        }
        Button borrar = crearBoton("Borrar");
        borrar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                codigo.borrar();
                actualizarMascara();
            }
        });
        rejilla.add(borrar, 1, 3, 2, 1);
        return rejilla;
    }

    private Button crearBoton(String texto) {
        Button boton = new Button(texto);
        boton.getStyleClass().add("tecla");
        boton.setFocusTraversable(false);
        boton.setMaxWidth(Double.MAX_VALUE);
        return boton;
    }

    private void actualizarMascara() {
        StringBuilder texto = new StringBuilder();
        for (int indice = 0; indice < CodigoVirtual.LONGITUD; indice++) {
            if (indice < codigo.obtenerCantidad()) {
                texto.append("● ");
            } else {
                texto.append("○ ");
            }
        }
        mascara.setText(texto.toString());
    }

    ResultadoOperacion<CredencialLecturaUnica> transferir() {
        ResultadoOperacion<CredencialLecturaUnica> resultado = codigo.transferir();
        actualizarMascara();
        return resultado;
    }

    @Override
    public void close() {
        codigo.close();
        actualizarMascara();
    }
}
