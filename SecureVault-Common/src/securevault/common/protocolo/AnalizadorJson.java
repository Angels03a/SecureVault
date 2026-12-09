package securevault.common.protocolo;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Valida sintaxis JSON y metadatos sin convertir valores sensibles del payload a String. */
final class AnalizadorJson {
    private static final int MAX_PROFUNDIDAD = 12;
    private static final int MAX_CAMPOS = 128;
    private static final int MAX_NOMBRE = 128;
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

    private void leerObjeto(int profundidad) {
        exigir('{');
        Set<String> nombres = new HashSet<>();
        boolean tieneCampos = esValido && !consumir('}');
        while (esValido && tieneCampos) {
            String nombre = leerCadena(MAX_NOMBRE);
            esValido = esValido && nombres.size() < MAX_CAMPOS && nombres.add(nombre);
            exigir(':');
            if (esValido && profundidad == 1) {
                leerCampoRaiz(nombre);
            } else if (esValido) {
                leerValor(profundidad);
            }
            tieneCampos = esValido && consumir(',');
            if (!tieneCampos) {
                exigir('}');
            }
        }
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
                leerCadena(0);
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
        exigir('"');
        StringBuilder cadena = null;
        if (maximo > 0) {
            cadena = new StringBuilder();
        }
        longitudCadena = 0;
        boolean esperaBajo = false;
        while (esValido && posicion < entrada.length && entrada[posicion] != '"') {
            char caracter = leerCaracterCadena();
            esValido = esValido && validarParUnicode(caracter, esperaBajo);
            esperaBajo = Character.isHighSurrogate(caracter);
            longitudCadena++;
            if (cadena != null) {
                esValido = esValido && longitudCadena <= maximo;
                if (esValido) {
                    cadena.append(caracter);
                }
            }
        }
        esValido = esValido && !esperaBajo;
        // No omitir espacios: dentro de una cadena son parte de su contenido.
        esValido = esValido && posicion < entrada.length && entrada[posicion] == '"';
        if (esValido) {
            posicion++;
        }
        String valor = "";
        if (cadena != null) {
            valor = cadena.toString();
        }
        return valor;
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
