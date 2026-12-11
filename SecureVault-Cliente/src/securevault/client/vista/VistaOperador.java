package securevault.client.vista;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.ListCell;
import javafx.util.Callback;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import securevault.client.aplicacion.DatosOrden;
import securevault.client.aplicacion.PreparacionOrden;
import securevault.common.dominio.Monto;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.client.aplicacion.ValidacionRespaldo;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

final class VistaOperador extends PanelCliente {
    private final VBox formulario = new VBox(12);
    private final TextField monto = new TextField();
    private final TextField beneficiario = new TextField();
    private final TextField descripcion = new TextField();
    private final ListView<Path> respaldos = new ListView<Path>();
    private final PanelFirma firma;
    private final Button enviar = new Button("Firmar y enviar orden");
    private final Button reintentar = new Button("Reconciliar el mismo envío");
    private final Label referencia = new Label();
    private OrdenFirmada pendiente;
    private UUID solicitud;
    private boolean incierta;

    VistaOperador(CoordinadorVistas coordinador) {
        super(coordinador, "Nueva orden financiera",
                "Capture los datos exactos que firmará. El Core confirma el envío.");
        firma = new PanelFirma(coordinador);
        configurarFormulario();
        configurarAcciones();
        referencia.setWrapText(true);
        getChildren().addAll(formulario, new HBox(10, enviar, reintentar), referencia);
    }

    private void configurarFormulario() {
        formulario.getStyleClass().add("panel");
        GridPane campos = new GridPane();
        campos.setHgap(12);
        campos.setVgap(10);
        monto.setPromptText("0.00");
        beneficiario.setPromptText("Nombre del beneficiario");
        descripcion.setPromptText("Descripción de la orden");
        campos.addRow(0, new Label("Monto"), monto, new Label("Moneda: MXN"));
        campos.addRow(1, new Label("Beneficiario"), beneficiario);
        campos.addRow(2, new Label("Descripción"), descripcion);
        GridPane.setHgrow(monto, Priority.ALWAYS);
        GridPane.setHgrow(beneficiario, Priority.ALWAYS);
        GridPane.setHgrow(descripcion, Priority.ALWAYS);
        respaldos.setPrefHeight(105);
        respaldos.setMinHeight(105);
        respaldos.setCellFactory(new Callback<ListView<Path>, ListCell<Path>>() {
            @Override
            public ListCell<Path> call(ListView<Path> lista) {
                return new ListCell<Path>() {
                    @Override
                    protected void updateItem(Path archivo, boolean vacia) {
                        super.updateItem(archivo, vacia);
                        setText(null);
                        if (!vacia && archivo != null) {
                            setText(archivo.getFileName().toString() + " (" + archivo.toFile().length() + " bytes)");
                        }
                    }
                };
            }
        });
        Label titulo = new Label("Documentos de respaldo (1 a 3; PDF, PNG o JPEG; máximo 1 MiB cada uno)");
        titulo.setWrapText(true);
        formulario.getChildren().addAll(campos, titulo, respaldos, crearAccionesArchivos(),
                new Label("Identidad privada de firma"), firma);
    }

    private HBox crearAccionesArchivos() {
        Button agregar = new Button("Agregar documentos");
        agregar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                seleccionarArchivos();
            }
        });
        Button quitar = new Button("Quitar seleccionado");
        quitar.getStyleClass().add("secundario");
        quitar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                Path seleccionado = respaldos.getSelectionModel().getSelectedItem();
                if (seleccionado != null) {
                    respaldos.getItems().remove(seleccionado);
                }
            }
        });
        return new HBox(8, agregar, quitar);
    }

    private void seleccionarArchivos() {
        FileChooser selector = new FileChooser();
        selector.setTitle("Seleccionar respaldos de la orden");
        selector.getExtensionFilters().add(new FileChooser.ExtensionFilter("PDF e imágenes", "*.pdf", "*.png",
                "*.jpg", "*.jpeg"));
        List<File> archivos = selector.showOpenMultipleDialog(obtenerCoordinador().obtenerVentana());
        if (archivos != null && obtenerCoordinador().estaActivo(this)) {
            List<Path> seleccion = new ArrayList<Path>(respaldos.getItems());
            for (File archivo : archivos) {
                Path ruta = archivo.toPath().toAbsolutePath().normalize();
                ValidacionRespaldo.Estado estado = ValidacionRespaldo.validar(ruta);
                if (estado != ValidacionRespaldo.Estado.VALIDO) {
                    obtenerCoordinador().advertir(archivo.getName() + ": " + estado.obtenerMensaje());
                } else if (!seleccion.contains(ruta) && seleccion.size() < 3) {
                    seleccion.add(ruta);
                } else if (!seleccion.contains(ruta)) {
                    obtenerCoordinador().advertir("Puede seleccionar hasta tres documentos.");
                }
            }
            respaldos.getItems().setAll(seleccion);
        }
    }

    private void configurarAcciones() {
        enviar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                prepararEnvio();
            }
        });
        reintentar.setDisable(true);
        reintentar.getStyleClass().add("secundario");
        reintentar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                repetirEnvio();
            }
        });
    }

    private void prepararEnvio() {
        referencia.setText("");
        ResultadoOperacion<Monto> importe = Monto.crear(monto.getText());
        if (validarFormulario(importe.esAceptado())) {
            DatosOrden datos = new DatosOrden(importe.obtenerValor(), beneficiario.getText(), descripcion.getText(),
                    respaldos.getItems());
            if (confirmar(datos) && obtenerCoordinador().estaActivo(this)) {
                firmarYEnviar(datos);
            } else {
                firma.limpiarClave();
            }
        } else {
            firma.limpiarClave();
        }
    }

    private boolean validarFormulario(boolean importeValido) {
        String error = "";
        boolean esValido = false;
        if (!importeValido) {
            error = "Monto inválido. Escriba un importe positivo con dos decimales, sin coma (ej. 15000.00).";
        } else if (!OrdenCanonica.esBeneficiarioValido(beneficiario.getText())) {
            error = "Beneficiario inválido: de 1 a 120 caracteres, sin caracteres de control.";
        } else if (!OrdenCanonica.esDescripcionValida(descripcion.getText())) {
            error = "Descripción inválida: de 1 a 1024 caracteres, sin caracteres de control.";
        } else if (respaldos.getItems().isEmpty()) {
            error = "Agregue al menos un documento de respaldo.";
        } else if (!firma.estaCompleta()) {
            error = "Complete el ID de clave, el almacén privado y su contraseña de custodia.";
        } else {
            esValido = validarRespaldos();
        }
        if (!error.isEmpty()) {
            obtenerCoordinador().advertir(error);
        }
        return esValido;
    }

    private boolean validarRespaldos() {
        boolean esValido = true;
        for (Path archivo : respaldos.getItems()) {
            ValidacionRespaldo.Estado estado = ValidacionRespaldo.validar(archivo);
            if (esValido && estado != ValidacionRespaldo.Estado.VALIDO) {
                esValido = false;
                obtenerCoordinador().advertir(archivo.getFileName() + ": " + estado.obtenerMensaje());
            }
        }
        return esValido;
    }

    private boolean confirmar(DatosOrden datos) {
        Alert aviso = new Alert(Alert.AlertType.CONFIRMATION);
        aviso.initOwner(obtenerCoordinador().obtenerVentana());
        aviso.setTitle("Confirmar orden");
        aviso.setHeaderText("¿Firmar y enviar esta orden?");
        aviso.setContentText("Monto: " + datos.obtenerMonto().obtenerTextoCanonico() + " MXN\nBeneficiario: "
                + datos.obtenerBeneficiario() + "\nDescripción: " + datos.obtenerDescripcion());
        aviso.showAndWait();
        return aviso.getResult() == ButtonType.OK;
    }

    private void firmarYEnviar(DatosOrden datos) {
        final PreparacionOrden preparacion = new PreparacionOrden(datos, obtenerCoordinador().obtenerPerfil(),
                firma.obtenerIdentidad());
        final CredencialLecturaUnica clave = firma.transferirClave();
        solicitud = UUID.randomUUID();
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                ResultadoOperacion<RespuestaTransporte> resultado = ResultadoOperacion.rechazado();
                try (CredencialLecturaUnica lectura = clave) {
                    ResultadoOperacion<OrdenFirmada> firmada = preparacion.firmar(lectura);
                    if (firmada.esAceptado()) {
                        pendiente = firmada.obtenerValor();
                        resultado = obtenerCoordinador().obtenerServicio().crear(solicitud, pendiente);
                    }
                }
                return resultado;
            }
        }, recibirEnvio());
    }

    private void repetirEnvio() {
        if (pendiente != null) {
            obtenerCoordinador().ejecutar(new OperacionCliente() {
                @Override
                public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                    return obtenerCoordinador().obtenerServicio().crear(solicitud, pendiente);
                }
            }, recibirEnvio());
        }
    }

    private Consumer<ResultadoOperacion<RespuestaTransporte>> recibirEnvio() {
        return new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                procesarEnvio(resultado);
            }
        };
    }

    private void procesarEnvio(ResultadoOperacion<RespuestaTransporte> resultado) {
        if (pendiente != null) {
            String orden = pendiente.obtenerOrden().obtenerIdentificadorOrden();
            if (esConfirmacion(resultado, orden)) {
                String importe = monto.getText();
                String destinatario = beneficiario.getText();
                liberarPendiente();
                limpiarFormulario();
                referencia.setText("Orden confirmada: " + orden);
                obtenerCoordinador().informar("Orden registrada correctamente. Estado: PENDIENTE.\nID: " + orden
                        + "\nMonto: " + importe + " MXN\nBeneficiario: " + destinatario);
            } else if (!incierta && esRechazoDefinitivo(resultado)) {
                liberarPendiente();
                obtenerCoordinador().aceptar(resultado, true);
            } else {
                incierta = true;
                formulario.setDisable(true);
                enviar.setDisable(true);
                reintentar.setDisable(false);
                referencia.setText("Orden: " + orden + " | Solicitud: " + solicitud);
                obtenerCoordinador().advertir(
                        "Resultado no confirmado. Reintente la misma evidencia; no cree otra orden.");
                if (resultado.esAceptado()
                        && resultado.obtenerValor().obtenerCodigo() == CodigoRespuesta.UNAUTHENTICATED) {
                    obtenerCoordinador().mostrarAcceso("Sesión no vigente. Solicite reconciliación de la orden.");
                }
            }
        } else if (resultado.obtenerEstado() == ResultadoOperacion.Estado.RECHAZADO) {
            obtenerCoordinador().advertir("No se pudo preparar la orden firmada. Revise el contenido de los respaldos "
                    + "y los campos de firma.");
        } else {
            obtenerCoordinador().aceptar(resultado, true);
        }
    }

    private static boolean esConfirmacion(ResultadoOperacion<RespuestaTransporte> resultado, String orden) {
        boolean confirmada = false;
        if (resultado.esAceptado()) {
            RespuestaTransporte respuesta = resultado.obtenerValor();
            confirmada = respuesta.obtenerCodigo().esExitoso() && respuesta.obtenerIdentificadorOrden().esAceptado()
                    && orden.equals(respuesta.obtenerIdentificadorOrden().obtenerValor().toString());
        }
        return confirmada;
    }

    private static boolean esRechazoDefinitivo(ResultadoOperacion<RespuestaTransporte> resultado) {
        boolean rechazado = false;
        if (resultado.esAceptado()) {
            CodigoRespuesta codigo = resultado.obtenerValor().obtenerCodigo();
            rechazado = codigo == CodigoRespuesta.INVALID_REQUEST || codigo == CodigoRespuesta.FORBIDDEN
                    || codigo == CodigoRespuesta.CONFLICT;
        }
        return rechazado;
    }

    private void liberarPendiente() {
        if (pendiente != null) {
            pendiente.close();
            pendiente = null;
        }
        solicitud = null;
        incierta = false;
        formulario.setDisable(false);
        enviar.setDisable(false);
        reintentar.setDisable(true);
    }

    private void limpiarFormulario() {
        monto.clear();
        beneficiario.clear();
        descripcion.clear();
        respaldos.getItems().clear();
        firma.limpiarClave();
    }

    @Override
    String obtenerAvisoSalida() {
        String aviso = "";
        if (incierta && pendiente != null) {
            aviso = " Orden no confirmada: " + pendiente.obtenerOrden().obtenerIdentificadorOrden()
                    + ", solicitud: " + solicitud + ". Requiere reconciliación.";
        }
        return aviso;
    }

    @Override
    public void close() {
        liberarPendiente();
        limpiarFormulario();
        firma.close();
        referencia.setText("");
    }
}
