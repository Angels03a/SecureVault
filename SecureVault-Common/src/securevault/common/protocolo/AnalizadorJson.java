package securevault.common.protocolo;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.OrdenCanonica;
import java.util.Arrays;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Valida sintaxis JSON y metadatos sin convertir valores sensibles de la carga JSON a String. */
final class AnalizadorJson {
    private static final int MAX_PROFUNDIDAD = 12;
    private static final int MAX_CAMPOS = 128;
    private static final int MAX_NOMBRE = 128;
    private static final char[] CADENA_OMITIDA = new char[0];
    private static final Pattern FORMATO_UUID = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private final char[] entrada;
    private int posicion;
    private boolean esValido = true;
    private int longitudCadena;
    private UUID identificador;
    private AccionProtocolo accion;
    private boolean tieneToken;
    private boolean tieneVersion;
    private boolean tieneCarga;
    private boolean esLecturaAcceso;
    private boolean esLecturaSesion;
    private boolean tieneCamposCarga;
    private char[] tokenSesion;
    private String nombreUsuario;
    private String identificadorVerificacion;
    private char[] contrasena;
    private char[] codigoTotp;
    private CargaOrdenJson cargaOrden;
    private int inicioCarga;
    private boolean esLecturaConsulta;
    private boolean esLecturaAuditoria;
    private String cursorAuditoria = "";
    private boolean esLecturaDecision;
    private UUID ordenDecision;
    private byte[] hashDecision;
    private DecisionCanonica.Decision decision;
    private byte[] canonicaDecision;
    private byte[] firmaDecision;
    private String cursorConsulta;
    private UUID ordenConsulta;
    private UUID respaldoConsulta;
    private ConsultaOrden consultaRespuesta;
    private boolean esCodigoOk;
    private List<UUID> paginaRespuesta;
    private UUID ordenRespuesta;
    private UUID respaldoRespuesta;
    private EstadoFirmaConsultada estadoFirmaRespuesta;
    private byte[] canonicaRespuesta;
    private byte[] firmaRespuesta;
    private byte[] contenidoRespuesta;
    private byte[] hashRespuesta;

    AnalizadorJson(char[] entrada) {
        this.entrada = entrada;
    }

    ResultadoOperacion<SolicitudTransporte> interpretarSolicitud() {
        leerObjeto(1);
        omitirEspacios();
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        if (esSolicitudCompleta()) {
            if (accion.esConsultaOrden()) {
                solicitud = interpretarConsulta();
            } else if (accion.esDecisionOrden()) {
                solicitud = interpretarDecision();
            } else if (accion == AccionProtocolo.AUDIT) {
                solicitud = interpretarAuditoria();
            } else {
                solicitud = ResultadoOperacion.aceptado(new SolicitudTransporte(identificador, accion));
            }
        }
        return solicitud;
    }

    private boolean esSolicitudCompleta() {
        return esValido && posicion == entrada.length && tieneVersion && identificador != null
                && accion != null && tieneCarga && tieneToken == accion.requiereToken();
    }

    private ResultadoOperacion<SolicitudTransporte> interpretarAuditoria() {
        posicion = inicioCarga;
        esLecturaAuditoria = true;
        leerObjeto(2);
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        ResultadoOperacion<ConsultaAuditoria> consulta = ConsultaAuditoria.interpretar(cursorAuditoria);
        if (esValido && consulta.esAceptado()) {
            solicitud = ResultadoOperacion.aceptado(new SolicitudTransporte(identificador, consulta.obtenerValor()));
        }
        return solicitud;
    }

    private void leerCampoAuditoria(String nombre) {
        if ("cursor".equals(nombre)) {
            cursorAuditoria = leerCadena(ConsultaAuditoria.CARACTERES_CURSOR);
        } else {
            esValido = false;
        }
    }

    private ResultadoOperacion<SolicitudTransporte> interpretarDecision() {
        posicion = inicioCarga;
        esLecturaDecision = true;
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        try {
            leerObjeto(2);
            ResultadoOperacion<SolicitudDecision> contexto = ResultadoOperacion.rechazado();
            if (esValido && accion == AccionProtocolo.DECISION_CHALLENGE) {
                contexto = SolicitudDecision.crearDesafio(ordenDecision, hashDecision, decision);
            } else if (esValido && esCodigoDecisionValido()) {
                contexto = construirResolucion();
            }
            if (contexto.esAceptado()) {
                solicitud = ResultadoOperacion.aceptado(new SolicitudTransporte(identificador, accion,
                        null, contexto.obtenerValor()));
            }
        } finally {
            limpiarEvidenciaDecision();
            if (!esLecturaSesion || !solicitud.esAceptado()) {
                limpiarCredenciales();
            }
        }
        return solicitud;
    }

    private ResultadoOperacion<SolicitudDecision> construirResolucion() {
        ResultadoOperacion<SolicitudDecision> solicitud = ResultadoOperacion.rechazado();
        ResultadoOperacion<DecisionCanonica> canonica = DecisionCanonica.interpretar(canonicaDecision);
        if (canonica.esAceptado()) {
            ResultadoOperacion<DecisionFirmada> evidencia = DecisionFirmada.crear(canonica.obtenerValor(),
                    firmaDecision);
            if (evidencia.esAceptado()) {
                solicitud = SolicitudDecision.crearResolucion(evidencia.obtenerValor());
            }
        }
        return solicitud;
    }

    private boolean esCodigoDecisionValido() {
        boolean valido = codigoTotp != null && codigoTotp.length == 6;
        if (valido) {
            for (char digito : codigoTotp) {
                valido = valido && digito >= '0' && digito <= '9';
            }
        }
        return valido;
    }

    private void limpiarEvidenciaDecision() {
        if (hashDecision != null) {
            Arrays.fill(hashDecision, (byte) 0);
        }
        if (canonicaDecision != null) {
            Arrays.fill(canonicaDecision, (byte) 0);
        }
        if (firmaDecision != null) {
            Arrays.fill(firmaDecision, (byte) 0);
        }
    }

    private void leerCampoDecision(String nombre) {
        if (accion == AccionProtocolo.DECISION_CHALLENGE) {
            leerCampoDesafio(nombre);
        } else {
            switch (nombre) {
                case "decisionCanonical":
                    canonicaDecision = leerBase64(DecisionCanonica.MAX_BYTES_CANONICOS);
                    break;
                case "signature":
                    firmaDecision = leerBase64(CargaOrdenJson.MAX_BYTES_FIRMA);
                    break;
                case "totp":
                    codigoTotp = leerCadenaEnArreglo(6);
                    break;
                default:
                    esValido = false;
                    break;
            }
        }
    }

    private void leerCampoDesafio(String nombre) {
        switch (nombre) {
            case "orderId":
                ordenDecision = leerUuid();
                break;
            case "orderHash":
                hashDecision = leerBase64(32);
                break;
            case "decision":
                String texto = leerCadena(10);
                for (DecisionCanonica.Decision candidata : DecisionCanonica.Decision.values()) {
                    if (candidata.name().equals(texto)) {
                        decision = candidata;
                    }
                }
                esValido = esValido && decision != null;
                break;
            default:
                esValido = false;
                break;
        }
    }

    private ResultadoOperacion<SolicitudTransporte> interpretarConsulta() {
        // Releer solo la carga JSON ya validada: el orden de campos de la raiz no altera el esquema.
        posicion = inicioCarga;
        esLecturaConsulta = true;
        leerObjeto(2);
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        if (esValido) {
            ResultadoOperacion<ConsultaOrden> consulta = construirConsulta();
            if (consulta.esAceptado()) {
                solicitud = ResultadoOperacion.aceptado(new SolicitudTransporte(identificador, accion,
                        consulta.obtenerValor()));
            }
        }
        return solicitud;
    }

    private ResultadoOperacion<ConsultaOrden> construirConsulta() {
        ResultadoOperacion<ConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (accion == AccionProtocolo.LIST_PENDING && ordenConsulta == null && respaldoConsulta == null) {
            String cursor = "";
            if (cursorConsulta != null) {
                cursor = cursorConsulta;
            }
            consulta = ConsultaOrden.crearListado(cursor);
        } else if (accion == AccionProtocolo.GET_ORDER && cursorConsulta == null && ordenConsulta != null) {
            if (respaldoConsulta == null) {
                consulta = ConsultaOrden.crearDetalle(ordenConsulta);
            } else {
                consulta = ConsultaOrden.crearDescarga(ordenConsulta, respaldoConsulta);
            }
        }
        return consulta;
    }

    private void leerCampoConsulta(String nombre) {
        switch (nombre) {
            case "cursor":
                cursorConsulta = leerCadena(36);
                break;
            case "orderId":
                ordenConsulta = leerUuid();
                break;
            case "attachmentId":
                respaldoConsulta = leerUuid();
                break;
            default:
                esValido = false;
                break;
        }
    }

    private UUID leerUuid() {
        String texto = leerCadena(36);
        UUID valor = null;
        if (esValido && FORMATO_UUID.matcher(texto).matches()) {
            valor = UUID.fromString(texto);
        } else {
            esValido = false;
        }
        return valor;
    }

    ResultadoOperacion<SolicitudAutenticacion> interpretarAutenticacion() {
        esLecturaAcceso = true;
        ResultadoOperacion<SolicitudAutenticacion> solicitud = ResultadoOperacion.rechazado();
        try {
            if (interpretarSolicitud().esAceptado()) {
                solicitud = construirSolicitudAcceso();
            }
        } finally {
            limpiarCredenciales();
        }
        return solicitud;
    }

    ResultadoOperacion<SolicitudSesion> interpretarSesion() {
        esLecturaSesion = true;
        ResultadoOperacion<SolicitudSesion> solicitud = ResultadoOperacion.rechazado();
        try {
            ResultadoOperacion<SolicitudTransporte> transporte = interpretarSolicitud();
            if (transporte.esAceptado() && accion.requiereToken()
                    && (accion != AccionProtocolo.LOGOUT || !tieneCamposCarga)) {
                solicitud = ResultadoOperacion.aceptado(new SolicitudSesion(transporte.obtenerValor(),
                        tokenSesion, null, codigoTotp));
                tokenSesion = null;
                codigoTotp = null;
            }
        } finally {
            if (tokenSesion != null) {
                Arrays.fill(tokenSesion, '\0');
            }
            limpiarCredenciales();
        }
        return solicitud;
    }

    ResultadoOperacion<SolicitudSesion> interpretarCreacionOrden() throws NoSuchAlgorithmException {
        esLecturaSesion = true;
        ResultadoOperacion<SolicitudSesion> solicitud = ResultadoOperacion.rechazado();
        try (CargaOrdenJson carga = new CargaOrdenJson()) {
            cargaOrden = carga;
            ResultadoOperacion<SolicitudTransporte> transporte = interpretarSolicitud();
            if (transporte.esAceptado() && accion == AccionProtocolo.CREATE_ORDER) {
                ResultadoOperacion<OrdenFirmada> orden = carga.construir();
                if (orden.esAceptado()) {
                    solicitud = ResultadoOperacion.aceptado(new SolicitudSesion(transporte.obtenerValor(),
                            tokenSesion, orden.obtenerValor()));
                    tokenSesion = null;
                }
            }
        } finally {
            if (tokenSesion != null) {
                Arrays.fill(tokenSesion, '\0');
            }
            cargaOrden = null;
        }
        return solicitud;
    }

    ResultadoOperacion<RespuestaConsultaOrden> interpretarRespuestaConsulta(SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (solicitud.obtenerConsultaOrden().esAceptado()) {
            consultaRespuesta = solicitud.obtenerConsultaOrden().obtenerValor();
            try {
                leerObjeto(1);
                omitirEspacios();
                if (esValido && posicion == entrada.length && tieneVersion && tieneCarga && esCodigoOk
                        && solicitud.obtenerIdentificadorSolicitud().equals(identificador)) {
                    respuesta = construirRespuestaConsulta();
                }
            } finally {
                RespuestaConsultaOrden.limpiar(canonicaRespuesta);
                RespuestaConsultaOrden.limpiar(firmaRespuesta);
                RespuestaConsultaOrden.limpiar(contenidoRespuesta);
                RespuestaConsultaOrden.limpiar(hashRespuesta);
            }
        }
        return respuesta;
    }

    private ResultadoOperacion<RespuestaConsultaOrden> construirRespuestaConsulta() {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (consultaRespuesta.obtenerAccion() == AccionProtocolo.LIST_PENDING) {
            respuesta = RespuestaConsultaOrden.crearPagina(consultaRespuesta, paginaRespuesta);
        } else if (consultaRespuesta.obtenerOrden().obtenerValor().equals(ordenRespuesta)) {
            if (consultaRespuesta.esDescarga()) {
                respuesta = construirRespuestaDescarga();
            } else {
                respuesta = construirRespuestaDetalle();
            }
        }
        return respuesta;
    }

    private ResultadoOperacion<RespuestaConsultaOrden> construirRespuestaDetalle() {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        ResultadoOperacion<OrdenCanonica> detalle = OrdenCanonica.interpretar(canonicaRespuesta);
        if (detalle.esAceptado() && ordenRespuesta.toString().equals(
                detalle.obtenerValor().obtenerIdentificadorOrden())) {
            respuesta = RespuestaConsultaOrden.crearDetalle(detalle.obtenerValor(), firmaRespuesta,
                    estadoFirmaRespuesta);
        }
        return respuesta;
    }

    private ResultadoOperacion<RespuestaConsultaOrden> construirRespuestaDescarga() {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (consultaRespuesta.obtenerRespaldo().obtenerValor().equals(respaldoRespuesta)
                && contenidoRespuesta != null && hashRespuesta != null && hashRespuesta.length == 32) {
            try {
                byte[] hashCalculado = MessageDigest.getInstance("SHA-256").digest(contenidoRespuesta);
                if (MessageDigest.isEqual(hashRespuesta, hashCalculado)) {
                    respuesta = RespuestaConsultaOrden.crearDescarga(consultaRespuesta, contenidoRespuesta,
                            estadoFirmaRespuesta);
                }
            } catch (NoSuchAlgorithmException excepcion) {
                // SHA-256 es obligatorio en Java SE; conservar la causa para la frontera de diagnostico.
                throw new IllegalStateException("Proveedor SHA-256 no disponible", excepcion);
            }
        }
        return respuesta;
    }

    private void leerRaizRespuestaConsulta(String nombre) {
        switch (nombre) {
            case "version":
                exigir('1');
                tieneVersion = esValido;
                break;
            case "requestId":
                identificador = leerUuid();
                break;
            case "code":
                esCodigoOk = "OK".equals(leerCadena(16));
                esValido = esValido && esCodigoOk;
                break;
            case "payload":
                leerObjeto(2);
                tieneCarga = esValido;
                break;
            default:
                esValido = false;
                break;
        }
    }

    private void leerCampoRespuestaConsulta(String nombre) {
        if (consultaRespuesta.obtenerAccion() == AccionProtocolo.LIST_PENDING) {
            if ("orderIds".equals(nombre)) {
                leerPaginaRespuesta();
            } else {
                esValido = false;
            }
        } else if ("orderId".equals(nombre)) {
            ordenRespuesta = leerUuid();
        } else if ("signatureStatus".equals(nombre)) {
            leerEstadoFirma();
        } else if (consultaRespuesta.esDescarga()) {
            leerCampoDescarga(nombre);
        } else {
            leerCampoDetalle(nombre);
        }
    }

    private void leerPaginaRespuesta() {
        paginaRespuesta = new ArrayList<UUID>();
        exigir('[');
        boolean tieneElementos = esValido && !consumir(']');
        while (esValido && tieneElementos) {
            esValido = paginaRespuesta.size() < ConsultaOrden.MAX_ORDENES_PAGINA;
            if (esValido) {
                paginaRespuesta.add(leerUuid());
                tieneElementos = esValido && consumir(',');
                if (!tieneElementos) {
                    exigir(']');
                }
            }
        }
    }

    private void leerEstadoFirma() {
        String texto = leerCadena(32);
        for (EstadoFirmaConsultada estado : EstadoFirmaConsultada.values()) {
            if (estado.permiteConsulta() && estado.name().equals(texto)) {
                estadoFirmaRespuesta = estado;
            }
        }
        esValido = esValido && estadoFirmaRespuesta != null;
    }

    private void leerCampoDetalle(String nombre) {
        if ("orderCanonical".equals(nombre)) {
            canonicaRespuesta = leerBase64(OrdenCanonica.MAX_BYTES_CANONICOS);
        } else if ("signature".equals(nombre)) {
            firmaRespuesta = leerBase64(CargaOrdenJson.MAX_BYTES_FIRMA);
        } else {
            esValido = false;
        }
    }

    private void leerCampoDescarga(String nombre) {
        if ("attachmentId".equals(nombre)) {
            respaldoRespuesta = leerUuid();
        } else if ("content".equals(nombre)) {
            contenidoRespuesta = leerBase64(RespaldoCanonico.MAX_BYTES);
        } else if ("sha256".equals(nombre)) {
            hashRespuesta = leerBase64(32);
        } else {
            esValido = false;
        }
    }

    private ResultadoOperacion<SolicitudAutenticacion> construirSolicitudAcceso() {
        ResultadoOperacion<SolicitudAutenticacion> solicitud = ResultadoOperacion.rechazado();
        if (accion == AccionProtocolo.LOGIN && esCargaLoginValida()) {
            solicitud = ResultadoOperacion.aceptado(
                    new SolicitudAutenticacion(identificador, accion, nombreUsuario, contrasena));
            contrasena = null;
        } else if (accion == AccionProtocolo.MFA_VERIFY && esCargaMfaValida()) {
            solicitud = ResultadoOperacion.aceptado(
                    new SolicitudAutenticacion(identificador, accion, identificadorVerificacion, codigoTotp));
            codigoTotp = null;
        }
        return solicitud;
    }

    private boolean esCargaLoginValida() {
        return nombreUsuario != null && nombreUsuario.matches("[A-Za-z0-9._-]{3,64}")
                && contrasena != null && contrasena.length > 0
                && identificadorVerificacion == null && codigoTotp == null;
    }

    private boolean esCargaMfaValida() {
        boolean valido = identificadorVerificacion != null && identificadorVerificacion.matches("[0-9a-f]{32}")
                && codigoTotp != null && codigoTotp.length == 6 && nombreUsuario == null && contrasena == null;
        if (valido) {
            for (char digito : codigoTotp) {
                valido = valido && digito >= '0' && digito <= '9';
            }
        }
        return valido;
    }

    private void limpiarCredenciales() {
        if (contrasena != null) {
            Arrays.fill(contrasena, '\0');
        }
        if (codigoTotp != null) {
            Arrays.fill(codigoTotp, '\0');
        }
    }

    private void leerObjeto(int profundidad) {
        exigir('{');
        Set<String> nombres = new HashSet<>();
        boolean tieneCampos = esValido && !consumir('}');
        while (esValido && tieneCampos) {
            leerCampoObjeto(profundidad, nombres);
            tieneCampos = esValido && consumir(',');
            if (!tieneCampos) {
                exigir('}');
            }
        }
    }

    private void leerCampoObjeto(int profundidad, Set<String> nombres) {
        String nombre = leerCadena(MAX_NOMBRE);
        esValido = esValido && nombres.size() < MAX_CAMPOS && nombres.add(nombre);
        exigir(':');
        if (esValido) {
            interpretarCampo(nombre, profundidad);
        }
    }

    private void interpretarCampo(String nombre, int profundidad) {
        if (consultaRespuesta != null) {
            if (profundidad == 1) {
                leerRaizRespuestaConsulta(nombre);
            } else {
                leerCampoRespuestaConsulta(nombre);
            }
        } else if (profundidad == 1) {
            leerCampoRaiz(nombre);
        } else {
            interpretarCampoCarga(nombre, profundidad);
        }
    }

    private void interpretarCampoCarga(String nombre, int profundidad) {
        if (esLecturaDecision) {
            leerCampoDecision(nombre);
        } else if (esLecturaConsulta) {
            leerCampoConsulta(nombre);
        } else if (esLecturaAuditoria) {
            leerCampoAuditoria(nombre);
        } else if (esLecturaAcceso && profundidad == 2) {
            leerCampoAcceso(nombre);
        } else if (cargaOrden != null) {
            leerCampoFinanciero(nombre, profundidad);
        } else {
            if (profundidad == 2) {
                tieneCamposCarga = true;
            }
            leerValor(profundidad);
        }
    }

    private void leerCampoFinanciero(String nombre, int profundidad) {
        if (profundidad == 2 && "attachments".equals(nombre)) {
            leerRespaldos();
        } else if (profundidad == 2 && "signature".equals(nombre)) {
            cargaOrden.recibirFirma(leerBase64(CargaOrdenJson.MAX_BYTES_FIRMA));
        } else if (profundidad == 3 && "content".equals(nombre)) {
            cargaOrden.recibirContenido(leerBase64(RespaldoCanonico.MAX_BYTES));
        } else {
            int maximo = CargaOrdenJson.obtenerLimiteCampo(nombre, profundidad);
            if (maximo > 0) {
                cargaOrden.recibirCampo(nombre, leerCadena(maximo), profundidad);
            } else {
                esValido = false;
            }
        }
    }

    private void leerRespaldos() {
        exigir('[');
        boolean tieneElementos = esValido && !consumir(']');
        while (esValido && tieneElementos) {
            esValido = cargaOrden.iniciarRespaldo();
            if (esValido) {
                leerObjeto(3);
                tieneElementos = esValido && consumir(',');
                if (!tieneElementos) {
                    exigir(']');
                }
            }
        }
    }

    private byte[] leerBase64(int maximoBytes) {
        int maximoCaracteres = ((maximoBytes + 2) / 3) * 4;
        char[] caracteres = leerCadenaEnArreglo(maximoCaracteres);
        byte[] contenido = new byte[0];
        try {
            ResultadoOperacion<byte[]> lectura = CargaOrdenJson.decodificarBase64(caracteres, maximoBytes);
            if (esValido && lectura.esAceptado()) {
                contenido = lectura.obtenerValor();
            } else {
                esValido = false;
                if (lectura.esAceptado()) {
                    Arrays.fill(lectura.obtenerValor(), (byte) 0);
                }
            }
        } finally {
            Arrays.fill(caracteres, '\0');
        }
        return contenido;
    }

    private void leerCampoRaiz(String nombre) {
        switch (nombre) {
            case "version":
                exigir('1');
                tieneVersion = esValido;
                break;
            case "requestId":
                identificador = leerUuid();
                break;
            case "action":
                ResultadoOperacion<AccionProtocolo> encontrada = AccionProtocolo.interpretarAccion(leerCadena(64));
                if (encontrada.esAceptado()) {
                    accion = encontrada.obtenerValor();
                } else {
                    esValido = false;
                }
                break;
            case "token":
                leerToken();
                tieneToken = true;
                esValido = esValido && longitudCadena > 0;
                break;
            case "payload":
                inicioCarga = posicion;
                leerObjeto(2);
                tieneCarga = esValido;
                break;
            default:
                esValido = false;
                break;
        }
    }

    private void leerToken() {
        if (esLecturaSesion) {
            tokenSesion = leerCadenaEnArreglo(LimitesProtocolo.MAX_CARACTERES_TOKEN_SESION);
        } else {
            leerCadena(0);
        }
    }

    private void leerCampoAcceso(String nombre) {
        switch (nombre) {
            case "usuario":
                nombreUsuario = leerCadena(64);
                break;
            case "contrasena":
                contrasena = leerCadenaEnArreglo(128);
                break;
            case "challengeId":
                identificadorVerificacion = leerCadena(32);
                break;
            case "totp":
                codigoTotp = leerCadenaEnArreglo(6);
                break;
            default:
                esValido = false;
                break;
        }
    }

    private void leerValor(int profundidad) {
        char actual = consultar();
        if (actual == '{' || actual == '[') {
            leerContenedor(profundidad + 1, actual);
        } else if (actual == '"') {
            leerCadena(0);
        } else if (actual == 't') {
            leerLiteral("true");
        } else if (actual == 'f') {
            leerLiteral("false");
        } else if (actual == 'n') {
            // Ningun campo del contrato vigente admite null.
            esValido = false;
        } else {
            leerNumero();
        }
    }

    private void leerContenedor(int profundidad, char actual) {
        if (profundidad > MAX_PROFUNDIDAD) {
            esValido = false;
        } else if (actual == '{') {
            leerObjeto(profundidad);
        } else {
            leerArreglo(profundidad);
        }
    }

    private void leerArreglo(int profundidad) {
        exigir('[');
        boolean tieneElementos = esValido && !consumir(']');
        while (esValido && tieneElementos) {
            leerValor(profundidad);
            tieneElementos = esValido && consumir(',');
            if (!tieneElementos) {
                exigir(']');
            }
        }
    }

    private String leerCadena(int maximo) {
        String valor = "";
        if (maximo == 0) {
            exigir('"');
            leerCaracteresCadena(CADENA_OMITIDA);
        } else {
            char[] caracteres = leerCadenaEnArreglo(maximo);
            try {
                valor = new String(caracteres);
            } finally {
                Arrays.fill(caracteres, '\0');
            }
        }
        return valor;
    }

    private char[] leerCadenaEnArreglo(int maximo) {
        exigir('"');
        char[] buffer = new char[maximo];
        char[] caracteres = new char[0];
        try {
            leerCaracteresCadena(buffer);
            if (esValido && maximo > 0) {
                caracteres = Arrays.copyOf(buffer, longitudCadena);
            }
        } finally {
            Arrays.fill(buffer, '\0');
        }
        return caracteres;
    }

    private void leerCaracteresCadena(char[] buffer) {
        longitudCadena = 0;
        boolean esperaBajo = false;
        while (esValido && posicion < entrada.length && entrada[posicion] != '"') {
            char caracter = leerCaracterCadena();
            esValido = esValido && validarParUnicode(caracter, esperaBajo);
            esperaBajo = Character.isHighSurrogate(caracter);
            if (buffer.length > 0) {
                guardarCaracter(buffer, caracter);
            }
            longitudCadena++;
        }
        esValido = esValido && !esperaBajo;
        esValido = esValido && consumirDirecto('"');
    }

    private void guardarCaracter(char[] buffer, char caracter) {
        esValido = esValido && longitudCadena < buffer.length;
        if (esValido) {
            buffer[longitudCadena] = caracter;
        }
    }

    private boolean validarParUnicode(char caracter, boolean esperaBajo) {
        return esperaBajo == Character.isLowSurrogate(caracter);
    }

    private char leerCaracterCadena() {
        char caracter = entrada[posicion++];
        if (caracter == '\\') {
            caracter = leerEscape();
        } else if (caracter < 0x20) {
            esValido = false;
        }
        return caracter;
    }

    private char leerEscape() {
        char caracter = 0;
        if (posicion >= entrada.length) {
            esValido = false;
        } else {
            char escape = entrada[posicion++];
            if (escape == 'u') {
                caracter = leerUnicode();
            } else {
                String permitidos = "\"\\/bfnrt";
                int indice = permitidos.indexOf(escape);
                if (indice >= 0) {
                    caracter = "\"\\/\b\f\n\r\t".charAt(indice);
                } else {
                    esValido = false;
                }
            }
        }
        return caracter;
    }

    private char leerUnicode() {
        int codigo = 0;
        for (int indice = 0; esValido && indice < 4; indice++) {
            if (posicion >= entrada.length) {
                esValido = false;
            } else {
                char hexadecimal = entrada[posicion++];
                int digito = Character.digit(hexadecimal, 16);
                esValido = hexadecimal <= 0x7F && digito >= 0;
                codigo = codigo * 16 + digito;
            }
        }
        return (char) codigo;
    }

    private void leerNumero() {
        omitirEspacios();
        consumirDirecto('-');
        if (!consumirDirecto('0')) {
            leerDigitos();
        }
        if (esValido && consumirDirecto('.')) {
            leerDigitos();
        }
        if (esValido && (consumirDirecto('e') || consumirDirecto('E'))) {
            if (!consumirDirecto('+')) {
                consumirDirecto('-');
            }
            leerDigitos();
        }
    }

    private void leerDigitos() {
        int inicio = posicion;
        while (posicion < entrada.length && entrada[posicion] >= '0' && entrada[posicion] <= '9') {
            posicion++;
        }
        esValido = esValido && posicion > inicio;
    }

    private void leerLiteral(String literal) {
        for (int indice = 0; esValido && indice < literal.length(); indice++) {
            esValido = consumirDirecto(literal.charAt(indice));
        }
    }

    private void exigir(char esperado) {
        esValido = esValido && consumir(esperado);
    }

    private boolean consumir(char esperado) {
        omitirEspacios();
        return consumirDirecto(esperado);
    }

    private boolean consumirDirecto(char esperado) {
        boolean coincide = posicion < entrada.length && entrada[posicion] == esperado;
        if (coincide) {
            posicion++;
        }
        return coincide;
    }

    private char consultar() {
        omitirEspacios();
        char actual = 0;
        if (posicion < entrada.length) {
            actual = entrada[posicion];
        }
        return actual;
    }

    private void omitirEspacios() {
        while (posicion < entrada.length && esEspacio(entrada[posicion])) {
            posicion++;
        }
    }

    private boolean esEspacio(char caracter) {
        return caracter == ' ' || caracter == '\r' || caracter == '\n' || caracter == '\t';
    }
}
