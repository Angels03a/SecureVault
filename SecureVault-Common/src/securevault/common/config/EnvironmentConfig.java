package securevault.common.config;

import java.util.OptionalInt;
import java.util.regex.Pattern;

public final class EnvironmentConfig {

    private static final int MAX_PORT = 65535;
    private static final Pattern PORT_FORMAT = Pattern.compile("[0-9]{1,5}");
    private static final Pattern VARIABLE_FORMAT = Pattern.compile("SV_[A-Z0-9_]{1,64}");

    private EnvironmentConfig() {
    }

    /**
     * Reads required non-secret configuration without silently normalizing the value.
     */
    public static String requireValue(String variableName) {
        if (variableName == null || !VARIABLE_FORMAT.matcher(variableName).matches()) {
            throw new IllegalArgumentException("Nombre de configuración inválido");
        }
        String value = System.getenv(variableName);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalStateException("Falta configuración requerida: " + variableName);
        }
        return value;
    }

    public static int requirePort(String variableName) {
        OptionalInt port = parsePort(requireValue(variableName));
        if (!port.isPresent()) {
            throw new IllegalStateException("Puerto inválido: " + variableName);
        }
        return port.getAsInt();
    }

    public static OptionalInt parsePort(String value) {
        OptionalInt port = OptionalInt.empty();
        if (value != null && PORT_FORMAT.matcher(value).matches()) {
            int number = Integer.parseInt(value);
            if (number > 0 && number <= MAX_PORT) {
                port = OptionalInt.of(number);
            }
        }
        return port;
    }
}
