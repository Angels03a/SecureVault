package securevault.client.vista;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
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
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ScrollPane;
import javafx.scene.Scene;
import javafx.stage.Stage;
import javafx.stage.Modality;
import javafx.stage.WindowEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import securevault.client.aplicacion.DetalleOrden;
import securevault.client.aplicacion.IdentidadDecision;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.DesafioDecision;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.common.seguridad.CredencialLecturaUnica;

final class VistaSupervisor extends PanelCliente {
    private final VBox consulta = new VBox(10);
    private final ListView<UUID> ordenes = new ListView<UUID>();
    private final ListView<String> respaldos = new ListView<String>();
    private final TextArea datos = new TextArea();
    private final Label pagina = new Label("Sin consultar");
    private final Button anterior = new Button("Anterior");
    private final Button siguiente = new Button("Siguiente");
    private final Button descargar = new Button("Guardar respaldo verificado");
    private final Button autorizar = new Button("Autorizar");
    private final Button rechazar = new Button("Rechazar");
    private final Deque<String> cursores = new ArrayDeque<String>();
    private final VBox panelDecision = new VBox(10);
    private final Stage ventanaDecision = new Stage();
    private final TextField buscar = new TextField();
    private final PanelFirma firma;
    private final TecladoVirtual teclado = new TecladoVirtual();
    private final Label contexto = new Label();
    private final Label ultimaResolucion = new Label();
    private final Button confirmar = new Button("Firmar y confirmar decisión");
    private final Button cancelar = new Button("Cancelar decisión");
    private DetalleOrden detalle;
    private String cursor = "";
    private DesafioDecision desafio;
    private DecisionCanonica.Decision decision;
    private DecisionFirmada pendiente;
    private UUID solicitud;
    private boolean incierta;

    VistaSupervisor(CoordinadorVistas coordinador) {
        super(coordinador, "Órdenes pendientes", "Consulte el detalle y la evidencia antes de resolver una orden.");
        firma = new PanelFirma(coordinador);
        configurarConsulta();
        configurarDecision();
        ultimaResolucion.setWrapText(true);
        getChildren().addAll(ultimaResolucion, consulta);
        limpiarDetalle();
    }

    private void configurarConsulta() {
        consulta.getStyleClass().add("panel");
        ordenes.setPrefHeight(185);
        ordenes.setMinHeight(185);
        datos.setEditable(false);
        datos.setWrapText(true);
        datos.setPrefRowCount(6);
        datos.setMinHeight(125);
        respaldos.setPrefHeight(95);
        respaldos.setMinHeight(75);
        Button actualizar = new Button("Actualizar pendientes");
        actualizar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                cargarPagina("", 0);
            }
        });
        Button ver = new Button("Consultar detalle");
        ver.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                consultarDetalle();
            }
        });
        configurarPaginacion();
        configurarAccionesDetalle();
        VBox listado = new VBox(8, new Label("Identificadores de órdenes"), ordenes, ver,
                new HBox(8, anterior, siguiente, pagina));
        VBox evidencia = new VBox(8, new Label("Detalle y firma original"), datos,
                new Label("Documentos de respaldo"), respaldos, descargar, new HBox(8, rechazar, autorizar));
        HBox columnas = new HBox(18, listado, evidencia);
        HBox.setHgrow(listado, Priority.ALWAYS);
        HBox.setHgrow(evidencia, Priority.ALWAYS);
        listado.setMinWidth(260);
        evidencia.setMinWidth(290);
        buscar.setPromptText("ID exacto de orden");
        Button localizar = new Button("Buscar por ID");
        localizar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                buscarOrden();
            }
        });
        HBox busqueda = new HBox(8, buscar, localizar);
        HBox.setHgrow(buscar, Priority.ALWAYS);
        consulta.getChildren().addAll(actualizar, busqueda, columnas);
    }

    private void configurarPaginacion() {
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
                if (!ordenes.getItems().isEmpty()) {
                    int ultimo = ordenes.getItems().size() - 1;
                    cargarPagina(ordenes.getItems().get(ultimo).toString(), 1);
                }
            }
        });
    }

    private void configurarAccionesDetalle() {
        descargar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                elegirDescarga();
            }
        });
        autorizar.getStyleClass().add("autorizar");
        rechazar.getStyleClass().add("rechazar");
        autorizar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                solicitarDecision(DecisionCanonica.Decision.AUTORIZADA);
            }
        });
        rechazar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                solicitarDecision(DecisionCanonica.Decision.RECHAZADA);
            }
        });
        ordenes.getSelectionModel().selectedItemProperty().addListener(
                new javafx.beans.value.ChangeListener<UUID>() {
            @Override
            public void changed(javafx.beans.value.ObservableValue<? extends UUID> propiedad,
                    UUID anterior, UUID seleccionada) {
                limpiarDetalle();
            }
        });
    }

    private void cargarPagina(final String cursorSolicitado, final int movimiento) {
        limpiarDetalle();
        final ConsultaOrden peticion = ConsultaOrden.crearListado(cursorSolicitado).obtenerValor();
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                return obtenerCoordinador().obtenerServicio().consultar(peticion);
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                if (obtenerCoordinador().aceptar(resultado, true)) {
                    List<UUID> lista = resultado.obtenerValor().obtenerConsultaOrden().obtenerValor()
                            .obtenerPagina().obtenerValor();
                    mostrarPagina(lista, cursorSolicitado, movimiento);
                } else {
                    ordenes.getItems().clear();
                    siguiente.setDisable(true);
                    anterior.setDisable(true);
                    pagina.setText("Consulta no confirmada");
                }
            }
        });
    }

    private void mostrarPagina(List<UUID> lista, String cursorSolicitado, int movimiento) {
        if (movimiento == 0) {
            cursores.clear();
        } else if (movimiento > 0) {
            cursores.push(cursor);
        } else {
            cursores.pop();
        }
        cursor = cursorSolicitado;
        ordenes.getItems().setAll(lista);
        anterior.setDisable(cursores.isEmpty());
        siguiente.setDisable(lista.size() < ConsultaOrden.MAX_ORDENES_PAGINA);
        pagina.setText("Página " + (cursores.size() + 1) + " | " + lista.size() + " órdenes");
    }

    private void consultarDetalle() {
        UUID seleccion = ordenes.getSelectionModel().getSelectedItem();
        if (seleccion != null) {
            consultarOrden(seleccion);
        } else {
            obtenerCoordinador().advertir("Seleccione una orden de la lista.");
        }
    }

    private void buscarOrden() {
        String texto = buscar.getText().trim();
        if (texto.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")) {
            ordenes.getSelectionModel().clearSelection();
            consultarOrden(UUID.fromString(texto));
        } else {
            obtenerCoordinador().advertir("Introduzca un identificador de orden UUID completo.");
        }
    }

    private void consultarOrden(UUID seleccion) {
        limpiarDetalle();
        ultimaResolucion.setText("");
        if (seleccion != null) {
            final ConsultaOrden peticion = ConsultaOrden.crearDetalle(seleccion).obtenerValor();
            obtenerCoordinador().ejecutar(new OperacionCliente() {
                @Override
                public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                    return obtenerCoordinador().obtenerServicio().consultar(peticion);
                }
            }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
                @Override
                public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                    if (resultado.esAceptado()
                            && resultado.obtenerValor().obtenerCodigo() == CodigoRespuesta.FORBIDDEN) {
                        obtenerCoordinador().advertir(
                                "La orden no está pendiente o no está disponible para su perfil.");
                    } else if (obtenerCoordinador().aceptar(resultado, true)) {
                        mostrarDetalle(resultado.obtenerValor());
                    }
                }
            });
        } else {
            obtenerCoordinador().informar("Seleccione una orden de la lista.");
        }
    }

    private void mostrarDetalle(RespuestaTransporte respuesta) {
        ResultadoOperacion<DetalleOrden> evidencia = DetalleOrden.copiar(
                respuesta.obtenerConsultaOrden().obtenerValor());
        if (evidencia.esAceptado()) {
            detalle = evidencia.obtenerValor();
            OrdenCanonica orden = detalle.obtenerOrden();
            datos.setText("Orden: " + orden.obtenerIdentificadorOrden() + "\nMonto: " + orden.obtenerMontoCanonico()
                    + " " + orden.obtenerMoneda() + "\nBeneficiario: " + orden.obtenerBeneficiario()
                    + "\nDescripción: " + orden.obtenerDescripcion()
                    + "\nOperador: " + orden.obtenerIdentificadorOperador()
                    + "\nFirma original: " + detalle.obtenerEstado().name().replace('_', ' '));
            for (RespaldoCanonico respaldo : orden.obtenerRespaldos()) {
                respaldos.getItems().add(respaldo.obtenerNombreArchivo() + " (" + respaldo.obtenerLongitudContenido()
                        + " bytes)");
            }
            descargar.setDisable(respaldos.getItems().isEmpty());
            autorizar.setDisable(!detalle.admiteDecision());
            rechazar.setDisable(!detalle.admiteDecision());

        } else {
            obtenerCoordinador().informar("No se recibió evidencia suficiente para revisar la orden.");
        }
    }

    private void elegirDescarga() {
        int indice = respaldos.getSelectionModel().getSelectedIndex();
        if (detalle != null && indice >= 0) {
            RespaldoCanonico respaldo = detalle.obtenerOrden().obtenerRespaldos().get(indice);
            FileChooser selector = new FileChooser();
            selector.setTitle("Guardar respaldo verificado (archivo nuevo)");
            selector.setInitialFileName(respaldo.obtenerNombreArchivo());
            File archivo = selector.showSaveDialog(obtenerCoordinador().obtenerVentana());
            if (archivo != null && obtenerCoordinador().estaActivo(this)) {
                guardarDescarga(respaldo, archivo.toPath().toAbsolutePath().normalize());
            }
        } else {
            obtenerCoordinador().informar("Seleccione el respaldo que desea guardar.");
        }
    }

    private void guardarDescarga(RespaldoCanonico respaldo, final Path destino) {
        final DetalleOrden evidencia = detalle;
        final ConsultaOrden peticion = ConsultaOrden.crearDescarga(
                UUID.fromString(evidencia.obtenerOrden().obtenerIdentificadorOrden()),
                UUID.fromString(respaldo.obtenerIdentificador())).obtenerValor();
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                return recuperarArchivo(peticion, evidencia, destino);
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                if (obtenerCoordinador().aceptar(resultado, true)) {
                    obtenerCoordinador().informar("Respaldo cotejado con el hash firmado y guardado. "
                            + "No se abrió automáticamente.");
                }
            }
        });
    }

    private ResultadoOperacion<RespuestaTransporte> recuperarArchivo(ConsultaOrden peticion, DetalleOrden evidencia,
            Path destino) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RespuestaTransporte> resultado = obtenerCoordinador().obtenerServicio().consultar(peticion);
        if (resultado.esAceptado() && resultado.obtenerValor().obtenerCodigo().esExitoso()) {
            RespuestaTransporte respuesta = resultado.obtenerValor();
            boolean guardado = false;
            try {
                guardado = evidencia.guardarRespaldo(respuesta.obtenerConsultaOrden().obtenerValor(), destino);
            } finally {
                if (!guardado) {
                    respuesta.close();
                }
            }
            if (!guardado) {
                resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
            }
        }
        return resultado;
    }

    private void limpiarDetalle() {
        if (detalle != null) {
            detalle.close();
            detalle = null;
        }
        datos.clear();
        respaldos.getItems().clear();
        descargar.setDisable(true);
        autorizar.setDisable(true);
        rechazar.setDisable(true);
    }

    private void configurarDecision() {
        panelDecision.getStyleClass().add("panel");
        contexto.setWrapText(true);
        confirmar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                enviarDecision();
            }
        });
        cancelar.getStyleClass().add("secundario");
        cancelar.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                salirDecision();
            }
        });
        panelDecision.getChildren().addAll(new Label("Confirmación mediante firma digital y MFA"), contexto, firma,
                new Label("Código TOTP (utilice un intervalo no consumido)"), teclado,
                new HBox(8, cancelar, confirmar));
        ScrollPane desplazamiento = new ScrollPane(panelDecision);
        desplazamiento.setFitToWidth(true);
        Scene escena = new Scene(desplazamiento, 690, 570);
        escena.getStylesheets().add(VistaSupervisor.class.getResource("estilo.css").toExternalForm());
        ventanaDecision.setScene(escena);
        ventanaDecision.initOwner(obtenerCoordinador().obtenerVentana());
        ventanaDecision.initModality(Modality.WINDOW_MODAL);
        ventanaDecision.setTitle("Confirmación de decisión financiera");
        ventanaDecision.setOnCloseRequest(new EventHandler<WindowEvent>() {
            @Override
            public void handle(WindowEvent evento) {
                evento.consume();
                salirDecision();
            }
        });
    }

    private void salirDecision() {
        if (obtenerCoordinador().estaActivo(this)) {
            if (incierta) {
                Alert aviso = new Alert(Alert.AlertType.CONFIRMATION);
                aviso.initOwner(ventanaDecision);
                aviso.setTitle("Resultado no confirmado");
                aviso.setHeaderText("¿Cerrar sesión sin reconciliar la decisión?");
                aviso.setContentText("Conserve la referencia de la orden y solicitud para revisión posterior.");
                aviso.showAndWait();
                if (aviso.getResult() == ButtonType.OK && obtenerCoordinador().estaActivo(this)) {
                    ventanaDecision.hide();
                    obtenerCoordinador().usarVentanaDialogos(null);
                    obtenerCoordinador().cerrarSesion();
                }
            } else {
                limpiarDecision();
                obtenerCoordinador().informar("Decisión cancelada. No se confirmó una resolución.");
            }
        }
    }

    private void solicitarDecision(final DecisionCanonica.Decision seleccion) {
        if (detalle != null && detalle.admiteDecision() && confirmarIntencion(seleccion)
                && obtenerCoordinador().estaActivo(this)) {
            final DetalleOrden evidencia = detalle;
            decision = seleccion;
            obtenerCoordinador().ejecutar(new OperacionCliente() {
                @Override
                public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                    ResultadoOperacion<RespuestaTransporte> resultado = ResultadoOperacion.rechazado();
                    ResultadoOperacion<SolicitudDecision> peticion = evidencia.prepararDesafio(seleccion);
                    if (peticion.esAceptado()) {
                        resultado = obtenerCoordinador().obtenerServicio().desafiar(peticion.obtenerValor());
                    }
                    return resultado;
                }
            }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
                @Override
                public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                    if (obtenerCoordinador().aceptar(resultado, true)) {
                        mostrarDesafio(resultado.obtenerValor().obtenerDesafioDecision().obtenerValor());
                    }
                }
            });
        }
    }

    private boolean confirmarIntencion(DecisionCanonica.Decision seleccion) {
        OrdenCanonica orden = detalle.obtenerOrden();
        Alert aviso = new Alert(Alert.AlertType.CONFIRMATION);
        aviso.initOwner(obtenerCoordinador().obtenerVentana());
        aviso.setTitle("Confirmar decisión");
        aviso.setHeaderText("¿Confirmar la decisión " + seleccion.name() + "?");
        aviso.setContentText("Orden: " + orden.obtenerIdentificadorOrden() + "\nMonto: " + orden.obtenerMontoCanonico()
                + " MXN\nBeneficiario: " + orden.obtenerBeneficiario());
        aviso.showAndWait();
        return aviso.getResult() == ButtonType.OK;
    }

    private void mostrarDesafio(DesafioDecision recibido) {
        desafio = recibido;
        solicitud = UUID.randomUUID();
        contexto.setText("Decisión: " + decision.name() + " | Orden: "
                + detalle.obtenerOrden().obtenerIdentificadorOrden()
                + "\nDesafío válido hasta: " + Instant.ofEpochSecond(desafio.obtenerVenceUtc()) + " (UTC)");
        consulta.setDisable(true);
        obtenerCoordinador().usarVentanaDialogos(ventanaDecision);
        ventanaDecision.show();
    }

    private void enviarDecision() {
        if (!obtenerCoordinador().estaActivo(this)) {
            obtenerCoordinador().advertir("La sesión o la operación no está disponible.");
        } else if (!incierta && pendiente == null && Instant.now().getEpochSecond() >= desafio.obtenerVenceUtc()) {
            limpiarDecision();
            obtenerCoordinador().informar("El desafío expiró. Solicite otro desafío para la orden.");
        } else if (pendiente == null && !firma.estaCompleta()) {
            firma.limpiarClave();
            obtenerCoordinador().informar("Complete los datos de la identidad de firma.");
        } else {
            ResultadoOperacion<CredencialLecturaUnica> codigo = teclado.transferir();
            if (codigo.esAceptado()) {
                firmarYResolver(codigo.obtenerValor());
            } else {
                obtenerCoordinador().informar("Ingrese seis dígitos con el teclado virtual.");
            }
        }
    }

    private void firmarYResolver(final CredencialLecturaUnica codigo) {
        final IdentidadDecision identidad = new IdentidadDecision(obtenerCoordinador().obtenerPerfil(),
                firma.obtenerIdentidad());
        final CredencialLecturaUnica clave = firma.transferirClave();
        panelDecision.setDisable(true);
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                try (CredencialLecturaUnica lectura = codigo; CredencialLecturaUnica contrasena = clave) {
                    return resolver(identidad, contrasena, lectura);
                }
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                panelDecision.setDisable(false);
                procesarDecision(resultado);
            }
        });
    }

    private ResultadoOperacion<RespuestaTransporte> resolver(IdentidadDecision identidad,
            CredencialLecturaUnica clave, CredencialLecturaUnica codigo) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RespuestaTransporte> resultado = ResultadoOperacion.rechazado();
        if (pendiente == null) {
            ResultadoOperacion<DecisionCanonica> canon = detalle.construirDecision(desafio, decision, identidad);
            if (canon.esAceptado()) {
                ResultadoOperacion<DecisionFirmada> firmada = identidad.firmar(canon.obtenerValor(), clave);
                if (firmada.esAceptado()) {
                    pendiente = firmada.obtenerValor();
                }
            }
        }
        if (pendiente != null) {
            resultado = obtenerCoordinador().obtenerServicio().resolver(solicitud, pendiente, codigo);
        }
        return resultado;
    }

    private void procesarDecision(ResultadoOperacion<RespuestaTransporte> resultado) {
        if (pendiente == null) {
            if (resultado.obtenerEstado() == ResultadoOperacion.Estado.RECHAZADO) {
                obtenerCoordinador().advertir("No se pudo preparar la firma de decisión. Revise la identidad.");
            } else {
                obtenerCoordinador().aceptar(resultado, false);
            }
        } else if (resultado.esAceptado() && resultado.obtenerValor().obtenerCodigo().esExitoso()) {
            String confirmada = decision.name();
            String orden = pendiente.obtenerDecision().obtenerIdentificadorOrden();
            ultimaResolucion.setText("Decisión confirmada por el servidor: " + confirmada + " | Orden: " + orden);
            String resumen = "Decisión confirmada: " + confirmada + "\nOrden: " + orden
                    + "\nMonto: " + detalle.obtenerOrden().obtenerMontoCanonico() + " MXN\nBeneficiario: "
                    + detalle.obtenerOrden().obtenerBeneficiario();
            limpiarDecision();
            limpiarDetalle();
            obtenerCoordinador().informar(resumen);
            cargarPagina("", 0);
        } else {
            tratarRechazoDecision(resultado);
        }
    }

    private void tratarRechazoDecision(ResultadoOperacion<RespuestaTransporte> resultado) {
        CodigoRespuesta codigo = CodigoRespuesta.UNAVAILABLE;
        if (resultado.esAceptado()) {
            codigo = resultado.obtenerValor().obtenerCodigo();
        }
        if (codigo == CodigoRespuesta.UNAUTHENTICATED) {
            incierta = true;
            cancelar.setText("Cerrar sesión");
            panelDecision.setDisable(true);
            comprobarSesionTrasMfa();
        } else if (!incierta && (codigo == CodigoRespuesta.FORBIDDEN || codigo == CodigoRespuesta.CONFLICT
                || codigo == CodigoRespuesta.INVALID_REQUEST)) {
            limpiarDecision();
            obtenerCoordinador().aceptar(resultado, true);
        } else {
            incierta = true;
            firma.setDisable(true);
            cancelar.setText("Cerrar sesión");
            confirmar.setText("Reconciliar la misma decisión");
            obtenerCoordinador().advertir("Resultado no confirmado. Reintente con un TOTP fresco "
                    + "sin cambiar la firma ni el ID. Orden: " + pendiente.obtenerDecision().obtenerIdentificadorOrden()
                    + " | Solicitud: " + solicitud);
        }
    }

    private void comprobarSesionTrasMfa() {
        final ConsultaOrden peticion = ConsultaOrden.crearListado("").obtenerValor();
        obtenerCoordinador().ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                return obtenerCoordinador().obtenerServicio().consultar(peticion);
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                panelDecision.setDisable(false);
                if (obtenerCoordinador().aceptar(resultado, true)) {
                    obtenerCoordinador().advertir(
                            "MFA rechazado. Use un TOTP fresco; la firma y la solicitud se conservan.");
                    firma.setDisable(true);
                    confirmar.setText("Reconciliar la misma decisión");
                }
            }
        });
    }

    private void limpiarDecision() {
        pendiente = null;
        desafio = null;
        decision = null;
        solicitud = null;
        incierta = false;
        firma.close();
        firma.setDisable(false);
        teclado.close();
        cancelar.setDisable(false);
        cancelar.setText("Cancelar decisión");
        confirmar.setText("Firmar y confirmar decisión");
        consulta.setDisable(false);
        panelDecision.setDisable(false);
        ventanaDecision.hide();
        obtenerCoordinador().usarVentanaDialogos(null);
        contexto.setText("");
    }

    @Override
    String obtenerAvisoSalida() {
        String aviso = "";
        if (incierta && pendiente != null) {
            aviso = " Decisión no confirmada. Orden: " + pendiente.obtenerDecision().obtenerIdentificadorOrden()
                    + ", solicitud: " + solicitud + ". Requiere reconciliación.";
        }
        return aviso;
    }

    @Override
    public void close() {
        limpiarDecision();
        limpiarDetalle();
        ordenes.getItems().clear();
        cursores.clear();
        ultimaResolucion.setText("");
    }
}
