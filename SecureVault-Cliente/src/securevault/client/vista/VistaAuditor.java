package securevault.client.vista;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.value.ObservableValue;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.util.Callback;
import securevault.client.aplicacion.EstadosAuditoria;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaAuditoria;
import securevault.common.protocolo.PaginaAuditoria;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;

final class VistaAuditor extends PanelCliente {
    private final Label cadena = new Label("Sin verificar");
    private final Label financiera = new Label("Sin verificar");
    private final Label anclaje = new Label("Sin verificar");
    private final Label pagina = new Label("Sin consultar");
    private final TableView<String> tabla = new TableView<String>();
    private final TextArea detalle = new TextArea();
    private final Button anterior = new Button("Anterior");
    private final Button siguiente = new Button("Siguiente");
    private final Deque<String> cursores = new ArrayDeque<String>();
    private String cursor = "";
    private String cursorSiguiente = "";

    VistaAuditor(CoordinadorVistas coordinador) {
        super(coordinador, "Auditoría criptográfica",
                "Verifique la cadena, la evidencia financiera y el anclaje externo.");
        getChildren().addAll(crearEstado(), crearTabla(), crearPaginacion());
        detalle.setEditable(false);
        detalle.setWrapText(true);
        detalle.setPrefRowCount(3);
        getChildren().addAll(new Label("Metadatos del evento seleccionado"), detalle);
    }

    private VBox crearEstado() {
        GridPane estados = new GridPane();
        estados.setHgap(16);
        estados.setVgap(10);
        estados.addRow(0, new Label("Cadena de bitácora"), cadena);
        estados.addRow(1, new Label("Evidencia financiera"), financiera);
        estados.addRow(2, new Label("Anclaje externo"), anclaje);
        cadena.setWrapText(true);
        financiera.setWrapText(true);
        anclaje.setWrapText(true);
        Button verificar = new Button("Ejecutar auditoría criptográfica");
        verificar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                cargarPagina("", 0);
            }
        });
        VBox panel = new VBox(14, estados, verificar);
        panel.getStyleClass().add("panel");
        return panel;
    }

    private VBox crearTabla() {
        tabla.getColumns().add(columna("Secuencia", "sequence", 85));
        tabla.getColumns().add(columna("Fecha y hora UTC", "time", 168));
        tabla.getColumns().add(columna("Rol", "role", 115));
        tabla.getColumns().add(columna("Acción", "action", 155));
        tabla.getColumns().add(columna("Resultado", "result", 120));
        tabla.getColumns().add(columna("Motivo", "reason", 210));
        tabla.setPrefHeight(260);
        tabla.setPlaceholder(new Label("No hay eventos en la página consultada."));
        tabla.getSelectionModel().selectedItemProperty().addListener(new javafx.beans.value.ChangeListener<String>() {
            @Override
            public void changed(ObservableValue<? extends String> propiedad, String anterior, String seleccion) {
                mostrarEvento(seleccion);
            }
        });
        return new VBox(8, new Label("Eventos de seguridad"), tabla);
    }

    private TableColumn<String, String> columna(String titulo, final String campo, int ancho) {
        TableColumn<String, String> columna = new TableColumn<String, String>(titulo);
        columna.setPrefWidth(ancho);
        columna.setSortable(false);
        columna.setCellValueFactory(new Callback<TableColumn.CellDataFeatures<String, String>,
                ObservableValue<String>>() {
            @Override
            public ObservableValue<String> call(TableColumn.CellDataFeatures<String, String> evento) {
                return new ReadOnlyStringWrapper(EstadosAuditoria.presentarCampo(campo,
                        leerCampo(evento.getValue(), campo)));
            }
        });
        return columna;
    }

    // Los objetos provienen exclusivamente del parser cerrado PaginaAuditoria; esto solo formatea su presentacion.
    static String leerCampo(String evento, String campo) {
        Pattern patron = Pattern.compile("\"" + Pattern.quote(campo) + "\":(?:\"([^\"]*)\"|([0-9]+)|null)");
        Matcher lectura = patron.matcher(evento);
        String texto = "—";
        if (lectura.find()) {
            if (lectura.group(1) != null) {
                texto = lectura.group(1);
            } else if (lectura.group(2) != null) {
                texto = lectura.group(2);
            }
        }
        return texto;
    }

    private void mostrarEvento(String evento) {
        detalle.clear();
        if (evento != null) {
            detalle.setText("Solicitud: " + leerCampo(evento, "requestId") + "\nActor: " + leerCampo(evento, "actorId")
                    + "\nOrden: " + leerCampo(evento, "orderId") + "\nAcción: " + leerCampo(evento, "action")
                    + " | Resultado: " + leerCampo(evento, "result") + " | Motivo: " + leerCampo(evento, "reason"));
        }
    }

    private HBox crearPaginacion() {
        anterior.setDisable(true);
        siguiente.setDisable(true);
        anterior.getStyleClass().add("secundario");
        siguiente.getStyleClass().add("secundario");
        anterior.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                if (!cursores.isEmpty()) {
                    cargarPagina(cursores.peek(), -1);
                }
            }
        });
        siguiente.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                if (!cursorSiguiente.isEmpty()) {
                    cargarPagina(cursorSiguiente, 1);
                }
            }
        });
        return new HBox(10, anterior, siguiente, pagina);
    }

    private void cargarPagina(final String solicitado, final int movimiento) {
        final ConsultaAuditoria peticion = ConsultaAuditoria.interpretar(solicitado).obtenerValor();
        limpiarResultados();
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                return obtenerCoordinador().obtenerServicio().auditar(peticion);
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                if (obtenerCoordinador().aceptar(resultado, true)) {
                    mostrarPagina(resultado.obtenerValor().obtenerPaginaAuditoria().obtenerValor(), solicitado,
                            movimiento);
                } else if (resultado.esAceptado()
                        && resultado.obtenerValor().obtenerCodigo() == CodigoRespuesta.INTEGRITY_FAILURE) {
                    cadena.setText("ALERTA: integridad no acreditada; el Core detectó una inconsistencia.");
                    cadena.getStyleClass().setAll("label", "estado-error");
                    financiera.setText("No acreditada");
                    anclaje.setText("No acreditado");
                }
            }
        });
    }

    private void mostrarPagina(PaginaAuditoria recibida, String solicitado, int movimiento) {
        if (movimiento == 0) {
            cursores.clear();
        } else if (movimiento > 0) {
            cursores.push(cursor);
        } else {
            cursores.pop();
        }
        cursor = solicitado;
        cursorSiguiente = recibida.obtenerSiguienteCursor();
        tabla.getItems().setAll(recibida.obtenerEventos());
        cadena.setText("Verificada por Core hasta secuencia " + recibida.obtenerSecuenciaVerificada()
                + " (corte de página: " + recibida.obtenerSecuenciaCorte() + ")");
        financiera.setText(EstadosAuditoria.traducirFinanciera(recibida.obtenerEstadoFinanciero()));
        anclaje.setText(EstadosAuditoria.traducirAnclaje(recibida.obtenerEstadoAnclaje()));
        pagina.setText("Página " + (cursores.size() + 1));
        anterior.setDisable(cursores.isEmpty());
        siguiente.setDisable(cursorSiguiente.isEmpty());
        cadena.getStyleClass().setAll("label", "estado-verificado");
        colorear(financiera, "VERIFIED_MATHEMATICALLY".equals(recibida.obtenerEstadoFinanciero()));
        colorear(anclaje, "VALID".equals(recibida.obtenerEstadoAnclaje()));
        if ("INVALID".equals(recibida.obtenerEstadoAnclaje())) {
            anclaje.getStyleClass().setAll("label", "estado-error");
        }
        if (movimiento == 0) {
            obtenerCoordinador().informar("Auditoría respondida.\nCadena: " + cadena.getText() + "\nEvidencia: "
                    + financiera.getText() + "\nAnclaje: " + anclaje.getText()
                    + "\nRevise los estados por separado; no equivalen a un OK global.");
        }
    }

    private static void colorear(Label etiqueta, boolean esVerificada) {
        String estilo = "estado-advertencia";
        if (esVerificada) {
            estilo = "estado-verificado";
        }
        etiqueta.getStyleClass().setAll("label", estilo);
    }

    private void limpiarResultados() {
        cadena.getStyleClass().setAll("label");
        financiera.getStyleClass().setAll("label");
        anclaje.getStyleClass().setAll("label");
        cadena.setText("Sin verificar");
        financiera.setText("Sin verificar");
        anclaje.setText("Sin verificar");
        pagina.setText("Sin consultar");
        tabla.getItems().clear();
        detalle.clear();
        anterior.setDisable(true);
        siguiente.setDisable(true);
    }

    @Override
    public void close() {
        limpiarResultados();
        cursores.clear();
        cursor = "";
        cursorSiguiente = "";
    }
}
