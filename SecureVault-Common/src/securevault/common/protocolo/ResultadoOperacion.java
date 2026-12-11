package securevault.common.protocolo;

/** Resultado explícito de una operación que puede rechazar una entrada sin lanzar una excepción. */
public final class ResultadoOperacion<T> {
    public enum Estado {
        ACEPTADO, RECHAZADO, TIEMPO_AGOTADO, FALLO_TRANSPORTE, FALLO_SEGURIDAD, FALLO_TECNICO,
        FALLO_CUSTODIA, ARCHIVO_EXISTENTE
    }

    private final Estado estado;
    private final T valor;

    private ResultadoOperacion(Estado estado, T valor) {
        this.estado = estado;
        this.valor = valor;
    }

    public static <T> ResultadoOperacion<T> aceptado(T valor) {
        if (valor == null) {
            throw new IllegalArgumentException("Un resultado aceptado requiere un valor");
        }
        return new ResultadoOperacion<T>(Estado.ACEPTADO, valor);
    }

    public static <T> ResultadoOperacion<T> rechazado() {
        return new ResultadoOperacion<T>(Estado.RECHAZADO, null);
    }

    public static <T> ResultadoOperacion<T> fallido(Estado estado) {
        if (estado == null || estado == Estado.ACEPTADO || estado == Estado.RECHAZADO) {
            throw new IllegalArgumentException("Estado de fallo invalido");
        }
        return new ResultadoOperacion<T>(estado, null);
    }

    public Estado obtenerEstado() {
        return estado;
    }

    /** Solo para transferir un arreglo cuya propiedad ya fue retirada del resultado original. */
    public static <T> ResultadoOperacion<T> desdeTransferencia(T valor) {
        ResultadoOperacion<T> resultado = rechazado();
        if (valor != null) {
            resultado = aceptado(valor);
        }
        return resultado;
    }

    public boolean esAceptado() {
        return estado == Estado.ACEPTADO;
    }

    /** El consumidor debe comprobar el estado antes de solicitar el valor. */
    public T obtenerValor() {
        if (!esAceptado()) {
            throw new IllegalStateException("No existe valor en un resultado rechazado");
        }
        return valor;
    }
}
