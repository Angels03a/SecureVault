package securevault.common.dominio;

import java.math.BigDecimal;
import securevault.common.protocolo.ResultadoOperacion;

/** Monto exacto, positivo y con la escala de dos decimales del contrato. */
public final class Monto {
    private static final BigDecimal MINIMO = new BigDecimal("0.01");
    private static final BigDecimal MAXIMO = new BigDecimal("999999999.99");
    private final BigDecimal valor;

    private Monto(BigDecimal valor) {
        this.valor = valor;
    }

    public static ResultadoOperacion<Monto> crear(String texto) {
        ResultadoOperacion<Monto> monto = ResultadoOperacion.rechazado();
        if (texto != null && texto.length() <= 12 && texto.matches("(0|[1-9][0-9]{0,8})\\.[0-9]{2}")) {
            BigDecimal valor = new BigDecimal(texto);
            if (valor.compareTo(MINIMO) >= 0 && valor.compareTo(MAXIMO) <= 0) {
                monto = ResultadoOperacion.aceptado(new Monto(valor));
            }
        }
        return monto;
    }

    public String obtenerTextoCanonico() {
        return valor.toPlainString();
    }
}
