package securevault.client.vista;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.function.Consumer;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

final class VistaAcceso extends PanelCliente {
    private final VBox formulario = new VBox(10);
    private final TextField usuario = new TextField();
    private final PasswordField clave = new PasswordField();
    private final TecladoVirtual teclado = new TecladoVirtual();
    private String nombre;
    private String reto;
    private long venceUtc;

    VistaAcceso(CoordinadorVistas coordinador) {
        super(coordinador, "Inicio de sesión", "Acceso seguro a las operaciones de SecureVault.");
        setAlignment(Pos.CENTER);
        formulario.getStyleClass().add("formulario-acceso");
        formulario.setMaxWidth(360);
        getChildren().add(formulario);
        mostrarCredenciales();
    }

    private void mostrarCredenciales() {
        reto = null;
        teclado.close();
        clave.clear();
        usuario.setPromptText("Nombre de usuario");
        clave.setPromptText("Contraseña");
        Button ingresar = new Button("Iniciar sesión");
        ingresar.setMaxWidth(Double.MAX_VALUE);
        ingresar.setDefaultButton(true);
        ingresar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                iniciar();
            }
        });
        formulario.getChildren().setAll(new Label("Usuario"), usuario, new Label("Contraseña"), clave, ingresar);
    }

    private void iniciar() {
        nombre = usuario.getText();
        if (nombre.matches("[A-Za-z0-9._-]{3,64}") && clave.getLength() > 0 && clave.getLength() <= 128) {
            final CredencialLecturaUnica contrasena = tomarClave(clave);
            final String nombreSolicitado = nombre;
            obtenerCoordinador().ejecutar(new OperacionCliente() {
                @Override
                public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                    try (CredencialLecturaUnica lectura = contrasena) {
                        return obtenerCoordinador().obtenerServicio().iniciar(nombreSolicitado, lectura);
                    }
                }
            }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
                @Override
                public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                    if (aceptarAcceso(resultado, "No se pudo autenticar. "
                            + "Verifique usuario y contraseña e intente nuevamente.")) {
                        RespuestaTransporte respuesta = resultado.obtenerValor();
                        reto = respuesta.obtenerIdentificadorVerificacion().obtenerValor();
                        venceUtc = respuesta.obtenerVenceVerificacionUtc().obtenerValor();
                        mostrarMfa();
                    }
                }
            });
        } else {
            clave.clear();
            obtenerCoordinador().advertir("Revise el usuario y la contraseña (máximo 128 caracteres).");
        }
    }

    private void mostrarMfa() {
        Button verificar = new Button("Verificar código");
        verificar.setMaxWidth(Double.MAX_VALUE);
        verificar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                verificar();
            }
        });
        Button regresar = new Button("Volver al inicio");
        regresar.getStyleClass().add("secundario");
        regresar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                mostrarCredenciales();
            }
        });
        Label texto = new Label("Ingrese los seis dígitos de su aplicación autenticadora con el teclado virtual.");
        texto.setWrapText(true);
        formulario.getChildren().setAll(new Label("Verificación de segundo factor"), texto, teclado, verificar,
                regresar);

    }

    private void verificar() {
        if (Instant.now().getEpochSecond() >= venceUtc) {
            mostrarCredenciales();
            obtenerCoordinador().advertir("El desafío MFA expiró. Inicie sesión nuevamente.");
        } else {
            ResultadoOperacion<CredencialLecturaUnica> codigo = teclado.transferir();
            if (codigo.esAceptado()) {
                enviarMfa(codigo.obtenerValor());
            } else {
                obtenerCoordinador().advertir("Ingrese los seis dígitos del código.");
            }
        }
    }

    private void enviarMfa(final CredencialLecturaUnica codigo) {
        final String desafio = reto;
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                try (CredencialLecturaUnica lectura = codigo) {
                    return obtenerCoordinador().obtenerServicio().verificar(desafio, lectura);
                }
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                if (aceptarAcceso(resultado, "Código MFA incorrecto, reutilizado o desafío vencido. "
                        + "Inicie sesión nuevamente.")) {
                    obtenerCoordinador().mostrarPerfil(nombre, resultado.obtenerValor());
                } else {
                    mostrarCredenciales();
                }
            }
        });
    }

    private boolean aceptarAcceso(ResultadoOperacion<RespuestaTransporte> resultado, String mensaje) {
        boolean aceptada = false;
        if (resultado.esAceptado() && resultado.obtenerValor().obtenerCodigo() == CodigoRespuesta.UNAUTHENTICATED) {
            obtenerCoordinador().error(mensaje);
        } else {
            aceptada = obtenerCoordinador().aceptar(resultado, false);
        }
        return aceptada;
    }

    @Override
    public void close() {
        clave.clear();
        usuario.clear();
        teclado.close();
        reto = null;
        nombre = null;
    }
}
