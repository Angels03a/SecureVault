package securevault.client.aplicacion;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/** Mensajes de estados independientes; no convierte falta de evidencia en exito global. */
public final class EstadosAuditoria {
    private static final DateTimeFormatter FECHA_UTC = DateTimeFormatter.ofPattern("dd/MM/uuuu HH:mm:ss",
            Locale.ROOT).withZone(ZoneOffset.UTC);

    private EstadosAuditoria() {
    }

    public static String traducirFinanciera(String estado) {
        String texto = "No verificada";
        if ("VERIFIED_MATHEMATICALLY".equals(estado)) {
            texto = "Verificada matemáticamente (sin sello de tiempo externo)";
        } else if ("INDETERMINATE".equals(estado)) {
            texto = "INDETERMINADA — evidencia histórica insuficiente; no se acredita autenticidad";
        }
        return texto;
    }

    public static String traducirAnclaje(String estado) {
        String texto;
        switch (estado) {
            case "VALID":
                texto = "Anclaje externo válido";
                break;
            case "TAIL_UNANCHORED":
                texto = "Prefijo anclado; cola posterior sin anclar";
                break;
            case "NOT_CONFIGURED":
                texto = "No configurado; no acredita protección frente a recomputación o truncamiento completo";
                break;
            case "MISSING":
                texto = "Anclaje ausente; integridad externa indeterminada";
                break;
            case "INVALID":
                texto = "ALERTA: anclaje inválido o manipulado";
                break;
            case "WRITE_FAILED":
                texto = "Fallo de escritura del anclaje; integridad externa indeterminada";
                break;
            case "READ_FAILED":
                texto = "Fallo de lectura del anclaje; integridad externa indeterminada";
                break;
            default:
                texto = "Anclaje no verificado";
                break;
        }
        return texto;
    }

    public static String presentarCampo(String campo, String valor) {
        String texto = valor;
        if ("time".equals(campo)) {
            texto = presentarFecha(valor);
        } else if ("action".equals(campo)) {
            texto = traducirAccion(valor);
        } else if ("result".equals(campo)) {
            texto = traducirResultado(valor);
        } else if ("reason".equals(campo)) {
            texto = valor.replace('_', ' ');
        }
        return texto;
    }

    private static String presentarFecha(String valor) {
        String fecha = "Fecha no disponible";
        try {
            fecha = FECHA_UTC.format(Instant.ofEpochSecond(Long.parseLong(valor)));
        } catch (NumberFormatException | DateTimeException excepcion) {
            // Metadato fuera del rango representable; no cambia el resultado criptografico.
            fecha = "Fecha fuera de rango";
        }
        return fecha;
    }

    private static String traducirAccion(String accion) {
        String texto = accion;
        switch (accion) {
            case "LOGIN":
                texto = "Inicio de sesión";
                break;
            case "MFA_VERIFY":
                texto = "Verificación MFA";
                break;
            case "CREATE_ORDER":
                texto = "Registrar orden";
                break;
            case "LIST_PENDING":
                texto = "Consultar pendientes";
                break;
            case "GET_ORDER":
                texto = "Consultar orden o respaldo";
                break;
            case "DECISION_CHALLENGE":
                texto = "Desafío de decisión";
                break;
            case "RESOLVE_ORDER":
                texto = "Resolver orden";
                break;
            case "AUDIT":
                texto = "Auditoría";
                break;
            case "LOGOUT":
                texto = "Cerrar sesión";
                break;
            default:
                break;
        }
        return texto;
    }

    private static String traducirResultado(String resultado) {
        String texto = resultado;
        switch (resultado) {
            case "OK":
                texto = "Correcto";
                break;
            case "INVALID_REQUEST":
                texto = "Datos inválidos";
                break;
            case "UNAUTHENTICATED":
                texto = "Autenticación rechazada";
                break;
            case "FORBIDDEN":
                texto = "Acceso denegado";
                break;
            case "CONFLICT":
                texto = "Conflicto";
                break;
            case "RATE_LIMITED":
                texto = "Límite de intentos";
                break;
            case "UNAVAILABLE":
                texto = "No disponible";
                break;
            case "INTEGRITY_FAILURE":
                texto = "Integridad no acreditada";
                break;
            default:
                break;
        }
        return texto;
    }

}
