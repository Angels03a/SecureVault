package securevault.common.configuracion;

import java.util.Properties;
import java.util.regex.Pattern;
import securevault.common.protocolo.ResultadoOperacion;

public final class ConfiguracionEntorno {

    private static final int PUERTO_MAXIMO = 65535;
    private static final Pattern FORMATO_PUERTO = Pattern.compile("[0-9]{1,5}");
    private static final Pattern FORMATO_VARIABLE = Pattern.compile("SV_[A-Z0-9_]{1,64}");

    private static volatile Properties configuracionLocal;

    private ConfiguracionEntorno() {
    }

    /**
     * Lee configuración obligatoria no secreta sin modificar el valor recibido.
     */
    public static String obtenerValorObligatorio(String nombreVariable) {
        String valor = obtenerValor(nombreVariable);
        if (valor == null || valor.trim().isEmpty()) {
            throw new ExcepcionConfiguracionInvalida("Falta configuración requerida: " + nombreVariable);
        }
        return valor;
    }

    static void instalar(Properties propiedades) {
        Properties copia = new Properties();
        copia.putAll(propiedades);
        configuracionLocal = copia;
        propiedades.clear();
    }

    private static String obtenerValor(String nombreVariable) {
        if (nombreVariable == null || !FORMATO_VARIABLE.matcher(nombreVariable).matches()) {
            throw new IllegalArgumentException("Nombre de configuración inválido");
        }
        String valor;
        if (configuracionLocal == null) {
            valor = System.getenv(nombreVariable);
        } else {
            valor = configuracionLocal.getProperty(nombreVariable);
        }
        return valor;
    }

    /** Lee un secreto sin conservar una copia adicional inmutable en el consumidor. */
    public static char[] obtenerSecretoObligatorio(String nombreVariable) {
        return obtenerValorObligatorio(nombreVariable).toCharArray();
    }

    public static int obtenerPuertoObligatorio(String nombreVariable) {
        ResultadoOperacion<Integer> puerto = interpretarPuerto(obtenerValorObligatorio(nombreVariable));
        if (!puerto.esAceptado()) {
            throw new ExcepcionConfiguracionInvalida("Puerto inválido: " + nombreVariable);
        }
        return puerto.obtenerValor();
    }

    public static ResultadoOperacion<Integer> interpretarPuerto(String valor) {
        ResultadoOperacion<Integer> puerto = ResultadoOperacion.rechazado();
        if (valor != null && FORMATO_PUERTO.matcher(valor).matches()) {
            int numeroPuerto = Integer.parseInt(valor);
            if (numeroPuerto > 0 && numeroPuerto <= PUERTO_MAXIMO) {
                puerto = ResultadoOperacion.aceptado(numeroPuerto);
            }
        }
        return puerto;
    }
}
