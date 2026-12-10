/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/javafx/FXMain.java to edit this template
 */
package securevault.client;

import javafx.application.Application;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

/**
 *
 * @author luisi
 */
public class AplicacionCliente extends Application {

    @Override
    public void start(Stage ventanaPrincipal) {
        Button botonDemostracion = new Button();
        botonDemostracion.setText("Say 'Hello World'");
        botonDemostracion.setOnAction(new EventHandler<ActionEvent>() {

            @Override
            public void handle(ActionEvent evento) {
                System.out.println("Hello World!");
            }
        });

        StackPane contenido = new StackPane();
        contenido.getChildren().add(botonDemostracion);

        Scene escena = new Scene(contenido, 300, 250);

        ventanaPrincipal.setTitle("Hello World!");
        ventanaPrincipal.setScene(escena);
        ventanaPrincipal.show();
    }

    /**
     * @param argumentos argumentos de la linea de comandos
     */
    public static void main(String[] argumentos) {
        launch(argumentos);
    }

}
