package securevault.core.seguridad;

/** Contextos permitidos; nunca se usan como SQL dinamico. */
public enum CampoCifrado {
    SEMILLA_TOTP("usuarios", "semilla_totp_cifrada"),
    MONTO("ordenes", "monto_cifrado"),
    BENEFICIARIO("ordenes", "beneficiario_cifrado"),
    DESCRIPCION("ordenes", "descripcion_cifrada"),
    ORDEN_CANONICA("ordenes", "orden_canonica_cifrada"),
    DECISION_CANONICA("resoluciones_orden", "decision_canonica_cifrada"),
    NOMBRE_RESPALDO("respaldos", "nombre_cifrado"),
    CONTENIDO_RESPALDO("respaldos", "contenido_cifrado"),
    VINCULO_IDEMPOTENCIA("idempotencia_financiera", "vinculo_cifrado");

    private final String tabla;
    private final String columna;

    CampoCifrado(String tabla, String columna) {
        this.tabla = tabla;
        this.columna = columna;
    }

    String tabla() {
        return tabla;
    }

    String columna() {
        return columna;
    }
}
