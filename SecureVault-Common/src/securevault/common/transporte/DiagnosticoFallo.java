package securevault.common.transporte;

import java.sql.SQLException;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Diagnostico estructural: nunca copia mensajes, rutas ni objetos de la excepcion. */
public final class DiagnosticoFallo {
    private static final int MAX_CAUSAS = 8;
    private static final int MAX_MARCOS = 32;
    private static final int MAX_SUPRIMIDAS = 4;
    private static final int MAX_EXCEPCIONES = 16;

    private DiagnosticoFallo() {
    }

    // Logger, nivel, contexto fijo y causa son los cuatro datos necesarios para emitir el registro.
    public static void registrar(Logger registro, Level nivel, String contexto, Throwable causa) {
        if (registro.isLoggable(nivel)) {
            registro.log(nivel, contexto + "\n" + describir(causa));
        }
    }

    public static String describir(Throwable causa) {
        StringBuilder detalle = new StringBuilder();
        Set<Throwable> visitadas = Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>());
        agregarCausa(detalle, causa, visitadas, 0);
        return detalle.toString();
    }

    // El contexto de recorrido mantiene el limite y evita ciclos en causas y suprimidas.
    private static void agregarCausa(StringBuilder detalle, Throwable causa, Set<Throwable> visitadas, int nivel) {
        if (nivel >= MAX_CAUSAS || visitadas.size() >= MAX_EXCEPCIONES || !visitadas.add(causa)) {
            detalle.append("[cadena limitada o repetida]\n");
        } else {
            detalle.append(causa.getClass().getName()).append('\n');
            agregarTraza(detalle, causa.getStackTrace());
            if (causa.getCause() != null) {
                detalle.append("Causa: ");
                agregarCausa(detalle, causa.getCause(), visitadas, nivel + 1);
            }
            if (causa instanceof SQLException) {
                SQLException siguiente = ((SQLException) causa).getNextException();
                if (siguiente != null && siguiente != causa.getCause()) {
                    detalle.append("Encadenada JDBC: ");
                    agregarCausa(detalle, siguiente, visitadas, nivel + 1);
                }
            }
            Throwable[] suprimidas = causa.getSuppressed();
            for (int indice = 0; indice < Math.min(suprimidas.length, MAX_SUPRIMIDAS); indice++) {
                detalle.append("Suprimida: ");
                agregarCausa(detalle, suprimidas[indice], visitadas, nivel + 1);
            }
            if (suprimidas.length > MAX_SUPRIMIDAS) {
                detalle.append("[suprimidas adicionales omitidas]\n");
            }
        }
    }

    private static void agregarTraza(StringBuilder detalle, StackTraceElement[] traza) {
        for (int indice = 0; indice < Math.min(traza.length, MAX_MARCOS); indice++) {
            StackTraceElement marco = traza[indice];
            detalle.append("  en ").append(nombreSeguro(marco.getClassName())).append('.')
                    .append(nombreSeguro(marco.getMethodName())).append(':').append(marco.getLineNumber()).append('\n');
        }
        if (traza.length > MAX_MARCOS) {
            detalle.append("[marcos adicionales omitidos]\n");
        }
    }

    private static String nombreSeguro(String nombre) {
        String acotado = nombre.substring(0, Math.min(nombre.length(), 200));
        return acotado.replaceAll("[^a-zA-Z0-9_.$<>]", "?");
    }
}
