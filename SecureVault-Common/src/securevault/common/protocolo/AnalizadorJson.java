package securevault.common.protocolo;

import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Valida sintaxis JSON y metadatos sin convertir valores sensibles del payload a String. */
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
    private boolean tienePayload;
    private boolean esLecturaAcceso;
    private boolean esLecturaSesion;
    private boolean tieneCamposPayload;
    private char[] tokenSesion;
    private String nombreUsuario;
    private String identificadorVerificacion;
    private char[] contrasena;
    private char[] codigoTotp;
    private CargaOrdenJson cargaOrden;

    AnalizadorJson(char[] entrada) {
        this.entrada = entrada;
    }

    ResultadoOperacion<SolicitudTransporte> interpretarSolicitud() {
        leerObjeto(1);
        omitirEspacios();
        ResultadoOperacion<SolicitudTransporte> solicitud = ResultadoOperacion.rechazado();
        if (esValido && posicion == entrada.length && tieneVersion && identificador != null
                && accion != null && tienePayload && tieneToken == accion.requiereToken()) {
            solicitud = ResultadoOperacion.aceptado(new SolicitudTransporte(identificador, accion));
        }
        return solicitud;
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
                    && (accion != AccionProtocolo.LOGOUT || !tieneCamposPayload)) {
                solicitud = ResultadoOperacion.aceptado(new SolicitudSesion(transporte.obtenerValor(), tokenSesion));
                tokenSesion = null;
            }
        } finally {
            if (tokenSesion != null) {
                Arrays.fill(tokenSesion, '\0');
            }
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

    private ResultadoOperacion<SolicitudAutenticacion> construirSolicitudAcceso() {
        ResultadoOperacion<SolicitudAutenticacion> solicitud = ResultadoOperacion.rechazado();
        if (accion == AccionProtocolo.LOGIN && esPayloadLoginValido()) {
            solicitud = ResultadoOperacion.aceptado(
                    new SolicitudAutenticacion(identificador, accion, nombreUsuario, contrasena));
            contrasena = null;
        } else if (accion == AccionProtocolo.MFA_VERIFY && esPayloadMfaValido()) {
            solicitud = ResultadoOperacion.aceptado(
                    new SolicitudAutenticacion(identificador, accion, identificadorVerificacion, codigoTotp));
            codigoTotp = null;
        }
        return solicitud;
    }

    private boolean esPayloadLoginValido() {
        return nombreUsuario != null && nombreUsuario.matches("[A-Za-z0-9._-]{3,64}")
                && contrasena != null && contrasena.length > 0
                && identificadorVerificacion == null && codigoTotp == null;
    }

    private boolean esPayloadMfaValido() {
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
        if (profundidad == 1) {
            leerCampoRaiz(nombre);
        } else if (esLecturaAcceso && profundidad == 2) {
            leerCampoAcceso(nombre);
        } else if (cargaOrden != null) {
            leerCampoFinanciero(nombre, profundidad);
        } else {
            if (profundidad == 2) {
                tieneCamposPayload = true;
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
                String valor = leerCadena(36);
                if (esValido && FORMATO_UUID.matcher(valor).matches()) {
                    identificador = UUID.fromString(valor);
                } else {
                    esValido = false;
                }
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
                leerObjeto(2);
                tienePayload = esValido;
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
