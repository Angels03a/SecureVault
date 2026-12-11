package securevault.client.vista;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.concurrent.Task;
import javafx.concurrent.WorkerStateEvent;
import javafx.event.ActionEvent;
import javafx.event.EventHandler;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import javafx.util.Duration;
import securevault.client.aplicacion.ServicioCliente;
import securevault.client.aplicacion.ExcepcionCustodiaFirma;
import securevault.client.aplicacion.SesionCliente;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.transporte.DiagnosticoFallo;

/** Navegacion, serializacion de tareas y ciclo de vida de la unica sesion de la interfaz. */
public final class CoordinadorVistas {
    private static final Logger REGISTRO = Logger.getLogger(CoordinadorVistas.class.getName());
    private final Stage ventana;
    private final SesionCliente sesion = new SesionCliente(Clock.systemUTC());
    private final ServicioCliente servicio = new ServicioCliente(sesion);
    private final BorderPane raiz = new BorderPane();
    private final ScrollPane desplazamiento = new ScrollPane();
    private final Label usuario = new Label();
    private final HBox actividad = new HBox(10, new ProgressIndicator(), new Label("Procesando solicitud…"));
    private final Button salir = new Button("Cerrar sesión");
    private final Timeline reloj;
    private PanelCliente panel;
    private Stage ventanaDialogos;
    private boolean ocupada;
    private boolean cerrando;
    private boolean mostrandoAviso;

    public CoordinadorVistas(Stage ventana) {
        this.ventana = ventana;
        reloj = new Timeline(new KeyFrame(Duration.seconds(1), new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                comprobarVigencia();
            }
        }));
        reloj.setCycleCount(Timeline.INDEFINITE);
    }

    public void iniciar() {
        configurarMarco();
        mostrarAcceso("Ingrese sus credenciales para continuar.");
        ventana.show();
        reloj.play();
    }

    private void configurarMarco() {
        desplazamiento.setFitToWidth(true);
        desplazamiento.setFitToHeight(false);
        raiz.setTop(crearBarra());
        raiz.setCenter(desplazamiento);
        ((ProgressIndicator) actividad.getChildren().get(0)).setMaxSize(24, 24);
        actividad.setAlignment(Pos.CENTER);
        actividad.getStyleClass().add("estado");
        actividad.setVisible(false);
        actividad.setManaged(false);
        raiz.setBottom(actividad);
        Scene escena = new Scene(raiz, 960, 710);
        escena.getStylesheets().add(CoordinadorVistas.class.getResource("estilo.css").toExternalForm());
        ventana.setTitle("SecureVault | Gestión de órdenes financieras");
        ventana.setMinWidth(760);
        ventana.setMinHeight(570);
        ventana.setScene(escena);
        ventana.setOnCloseRequest(new EventHandler<WindowEvent>() {
            @Override
            public void handle(WindowEvent evento) {
                solicitarCierreVentana(evento);
            }
        });
    }

    private HBox crearBarra() {
        Label marca = new Label("SecureVault");
        marca.getStyleClass().add("marca");
        Region espacio = new Region();
        HBox.setHgrow(espacio, Priority.ALWAYS);
        usuario.getStyleClass().add("usuario");
        salir.getStyleClass().add("secundario");
        salir.setOnAction(new EventHandler<ActionEvent>() {
            @Override
            public void handle(ActionEvent evento) {
                cerrarSesion();
            }
        });
        HBox barra = new HBox(16, marca, espacio, usuario, salir);
        barra.getStyleClass().add("barra");
        barra.setAlignment(Pos.CENTER_LEFT);
        return barra;
    }

    Stage obtenerVentana() {
        Stage propietaria = ventana;
        if (ventanaDialogos != null && ventanaDialogos.isShowing()) {
            propietaria = ventanaDialogos;
        }
        return propietaria;
    }

    void usarVentanaDialogos(Stage propietaria) {
        ventanaDialogos = propietaria;
    }

    ServicioCliente obtenerServicio() {
        return servicio;
    }

    PerfilSesion obtenerPerfil() {
        return sesion.obtenerPerfil().obtenerValor();
    }

    boolean estaActivo(PanelCliente origen) {
        return !ocupada && panel == origen && sesion.estaVigente();
    }

    void informar(String texto) {
        mostrarAviso(Alert.AlertType.INFORMATION, "SecureVault", texto);
    }

    void advertir(String texto) {
        mostrarAviso(Alert.AlertType.WARNING, "Revise la operación", texto);
    }

    void error(String texto) {
        mostrarAviso(Alert.AlertType.ERROR, "Operación no confirmada", texto);
    }

    private void mostrarAviso(Alert.AlertType tipo, String titulo, String texto) {
        Alert aviso = new Alert(tipo);
        Stage propietaria = ventana;
        if (ventanaDialogos != null && ventanaDialogos.isShowing()) {
            propietaria = ventanaDialogos;
        }
        aviso.initOwner(propietaria);
        aviso.setTitle(titulo);
        aviso.setHeaderText(titulo);
        aviso.setContentText(texto);
        aviso.getDialogPane().setMinHeight(Region.USE_PREF_SIZE);
        mostrandoAviso = true;
        try {
            aviso.showAndWait();
        } finally {
            mostrandoAviso = false;
        }
    }

    void mostrarAcceso(String texto) {
        String aviso = "";
        if (panel != null) {
            aviso = panel.obtenerAvisoSalida();
        }
        sesion.close();
        usuario.setText("");
        salir.setVisible(false);
        salir.setManaged(false);
        cambiarPanel(new VistaAcceso(this));
        if (ventana.isShowing() && !texto.isEmpty()) {
            informar(texto + aviso);
        }
    }

    void mostrarPerfil(String nombre, RespuestaTransporte respuesta) {
        if (sesion.iniciar(respuesta)) {
            PerfilSesion.Rol rol = obtenerPerfil().obtenerRol();
            usuario.setText(nombre + " | " + rol.name());
            salir.setVisible(true);
            salir.setManaged(true);
            abrirRol(rol);

        } else {
            mostrarAcceso("No se recibió un perfil de sesión vigente. Verifique la versión del servidor.");
        }
    }

    private void abrirRol(PerfilSesion.Rol rol) {
        switch (rol) {
            case OPERADOR:
                cambiarPanel(new VistaOperador(this));
                break;
            case SUPERVISOR:
                cambiarPanel(new VistaSupervisor(this));
                break;
            case AUDITOR:
                cambiarPanel(new VistaAuditor(this));
                break;
            default:
                mostrarAcceso("Perfil no admitido.");
                break;
        }
    }

    private void cambiarPanel(PanelCliente nuevo) {
        if (panel != null) {
            panel.close();
        }
        panel = nuevo;
        desplazamiento.setFitToHeight(nuevo instanceof VistaAcceso);
        desplazamiento.setContent(nuevo);
        desplazamiento.setVvalue(0);
    }

    void ejecutar(final OperacionCliente operacion,
            final Consumer<ResultadoOperacion<RespuestaTransporte>> alTerminar) {
        if (!ocupada && !cerrando) {
            ocupar(true);

            final Task<ResultadoOperacion<RespuestaTransporte>> tarea =
                    new Task<ResultadoOperacion<RespuestaTransporte>>() {
                @Override
                protected ResultadoOperacion<RespuestaTransporte> call() {
                    return ejecutarProtegida(operacion);
                }
            };
            tarea.setOnSucceeded(new EventHandler<WorkerStateEvent>() {
                @Override
                public void handle(WorkerStateEvent evento) {
                    completar(tarea.getValue(), alTerminar);
                }
            });
            tarea.setOnFailed(new EventHandler<WorkerStateEvent>() {
                @Override
                public void handle(WorkerStateEvent evento) {
                    registrar(Level.SEVERE, tarea.getException());
                    completar(ResultadoOperacion.<RespuestaTransporte>fallido(
                            ResultadoOperacion.Estado.FALLO_TECNICO), alTerminar);
                }
            });
            Thread trabajador = new Thread(tarea, "securevault-cliente");
            trabajador.setDaemon(true);
            trabajador.start();
        }
    }

    private ResultadoOperacion<RespuestaTransporte> ejecutarProtegida(OperacionCliente operacion) {
        ResultadoOperacion<RespuestaTransporte> resultado;
        try {
            resultado = operacion.ejecutar();
        } catch (ExcepcionCustodiaFirma excepcion) {
            registrar(Level.WARNING, excepcion);
            resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_CUSTODIA);
        } catch (FileAlreadyExistsException excepcion) {
            registrar(Level.WARNING, excepcion);
            resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.ARCHIVO_EXISTENTE);
        } catch (GeneralSecurityException excepcion) {
            registrar(Level.WARNING, excepcion);
            resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_SEGURIDAD);
        } catch (IOException excepcion) {
            registrar(Level.WARNING, excepcion);
            resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_TRANSPORTE);
        } catch (RuntimeException excepcion) {
            registrar(Level.SEVERE, excepcion);
            resultado = ResultadoOperacion.fallido(ResultadoOperacion.Estado.FALLO_TECNICO);
        }
        return resultado;
    }

    private void completar(ResultadoOperacion<RespuestaTransporte> resultado,
            Consumer<ResultadoOperacion<RespuestaTransporte>> alTerminar) {
        ocupar(false);
        try {
            alTerminar.accept(resultado);
        } catch (RuntimeException excepcion) {
            registrar(Level.SEVERE, excepcion);
            mostrarAcceso("No se pudo completar la operación de forma segura. Inicie sesión nuevamente.");
        } finally {
            if (resultado.esAceptado()) {
                resultado.obtenerValor().close();
            }
        }
        comprobarVigencia();
    }

    private void ocupar(boolean estado) {
        ocupada = estado;
        desplazamiento.setDisable(estado);
        salir.setDisable(estado);
        actividad.setVisible(estado);
        actividad.setManaged(estado);
    }

    boolean aceptar(ResultadoOperacion<RespuestaTransporte> resultado, boolean cerrarPorAutenticacion) {
        boolean aceptada = resultado.esAceptado() && resultado.obtenerValor().obtenerCodigo().esExitoso();
        if (!aceptada) {
            if (resultado.esAceptado()) {
                CodigoRespuesta codigo = resultado.obtenerValor().obtenerCodigo();
                if (cerrarPorAutenticacion && codigo == CodigoRespuesta.UNAUTHENTICATED) {
                    mostrarAcceso("Sesión no vigente o revocada. Inicie sesión nuevamente.");
                } else {
                    error(traducirCodigo(codigo));
                }
            } else {
                error(traducirFallo(resultado.obtenerEstado()));
            }
        }
        return aceptada;
    }

    static String traducirCodigo(CodigoRespuesta codigo) {
        String texto;
        switch (codigo) {
            case UNAUTHENTICATED:
                texto = "Autenticación rechazada o sesión no vigente.";
                break;
            case FORBIDDEN:
                texto = "El servidor denegó el acceso a esta operación o recurso.";
                break;
            case CONFLICT:
                texto = "La operación entra en conflicto con el estado actual. Actualice la información.";
                break;
            case RATE_LIMITED:
                texto = "Demasiados intentos. Espere antes de volver a intentar.";
                break;
            case INVALID_REQUEST:
                texto = "El servidor rechazó los datos de la solicitud.";
                break;
            case INTEGRITY_FAILURE:
                texto = "ALERTA: el Core detectó una inconsistencia de cadena o evidencia. Integridad no acreditada.";
                break;
            default:
                texto = "El servidor no pudo completar la operación. No se acredita un resultado exitoso.";
                break;
        }
        return texto;
    }

    private static String traducirFallo(ResultadoOperacion.Estado estado) {
        String texto;
        switch (estado) {
            case RECHAZADO:
                texto = "Datos o respuesta no válidos. Revise los campos y la configuración.";
                break;
            case FALLO_CUSTODIA:
                texto = "No se pudo abrir o utilizar la identidad de firma. "
                        + "Revise el PKCS12 y su contraseña de custodia.";
                break;
            case ARCHIVO_EXISTENTE:
                texto = "Ya existe un archivo con ese nombre. Elija otro destino; no se sobrescribió.";
                break;
            case FALLO_SEGURIDAD:
                texto = "Falló una comprobación criptográfica o de confianza. No se confirmó la operación.";
                break;
            case TIEMPO_AGOTADO:
                texto = "Se agotó el tiempo de espera. No se confirmó el resultado.";
                break;
            case FALLO_TRANSPORTE:
                texto = "No se completó la comunicación o el acceso al archivo. No se confirmó el resultado.";
                break;
            default:
                texto = "Ocurrió un fallo técnico. No se confirmó el resultado.";
                break;
        }
        return texto;
    }

    private void comprobarVigencia() {
        if (!ocupada && !mostrandoAviso && !(panel instanceof VistaAcceso) && !sesion.estaVigente()) {
            mostrarAcceso("La sesión expiró localmente. Inicie sesión nuevamente.");
        }
    }

    void cerrarSesion() {
        ejecutar(new OperacionCliente() {
            @Override
            public ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException {
                return servicio.cerrar();
            }
        }, new Consumer<ResultadoOperacion<RespuestaTransporte>>() {
            @Override
            public void accept(ResultadoOperacion<RespuestaTransporte> resultado) {
                boolean confirmada = resultado.esAceptado() && resultado.obtenerValor().obtenerCodigo().esExitoso();
                String texto = "Sesión local cerrada. No se confirmó la revocación remota; el token expirará.";
                if (confirmada) {
                    texto = "Cierre de sesión confirmado por el servidor.";
                }
                mostrarAcceso(texto);
            }
        });
    }

    private void solicitarCierreVentana(WindowEvent evento) {
        if (ocupada) {
            evento.consume();
            advertir("Hay una operación en curso. Espere su resultado antes de cerrar.");
        } else if (sesion.estaVigente()) {
            evento.consume();
            cerrarSesion();

        } else {
            cerrar();
        }
    }

    public void cerrar() {
        cerrando = true;
        reloj.stop();
        sesion.close();
        if (panel != null && !ocupada) {
            panel.close();
        }
    }

    private static void registrar(Level nivel, Throwable causa) {
        DiagnosticoFallo.registrar(REGISTRO, nivel, "Fallo de operacion del cliente", causa);
    }
}
