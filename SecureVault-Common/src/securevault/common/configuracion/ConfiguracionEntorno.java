package securevault.common.configuracion;

import java.util.OptionalInt;
import java.util.regex.Pattern;

public final class ConfiguracionEntorno {

    private static final int PUERTO_MAXIMO = 65535;
    private static final Pattern FORMATO_PUERTO = Pattern.compile("[0-9]{1,5}");
    private static final Pattern FORMATO_VARIABLE = Pattern.compile("SV_[A-Z0-9_]{1,64}");

    private ConfiguracionEntorno() {
    }

    /**
     * Lee configuración obligatoria no secreta sin modificar el valor recibido.
     */
    public static String obtenerValorObligatorio(String nombreVariable) {
        if (nombreVariable == null || !FORMATO_VARIABLE.matcher(nombreVariable).matches()) {
            throw new IllegalArgumentException("Nombre de configuración inválido");
        }
        String valor = System.getenv(nombreVariable);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Falta configuración requerida: " + nombreVariable);
        }
        return valor;
    }

    /** Lee un secreto sin conservar una copia adicional inmutable en el consumidor. */
    public static char[] obtenerSecretoObligatorio(String nombreVariable) {
        return obtenerValorObligatorio(nombreVariable).toCharArray();
    }

    public static int obtenerPuertoObligatorio(String nombreVariable) {
        OptionalInt puerto = interpretarPuerto(obtenerValorObligatorio(nombreVariable));
        if (!puerto.isPresent()) {
            throw new IllegalStateException("Puerto inválido: " + nombreVariable);
        }
        return puerto.getAsInt();
    }

    public static OptionalInt interpretarPuerto(String valor) {
        OptionalInt puerto = OptionalInt.empty();
        if (valor != null && FORMATO_PUERTO.matcher(valor).matches()) {
            int numeroPuerto = Integer.parseInt(valor);
            if (numeroPuerto > 0 && numeroPuerto <= PUERTO_MAXIMO) {
                puerto = OptionalInt.of(numeroPuerto);
            }
        }
        return puerto;
    }
}
