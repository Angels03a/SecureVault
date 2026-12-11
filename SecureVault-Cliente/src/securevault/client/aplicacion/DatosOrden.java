package securevault.client.aplicacion;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import securevault.common.dominio.Monto;

/** Captura inmutable de los campos visibles; el trabajador nunca lee controles JavaFX. */
public final class DatosOrden {
    private final UUID identificador = UUID.randomUUID();
    private final Monto monto;
    private final String beneficiario;
    private final String descripcion;
    private final List<Path> respaldos;

    public DatosOrden(Monto monto, String beneficiario, String descripcion, List<Path> respaldos) {
        this.monto = monto;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.respaldos = Collections.unmodifiableList(new ArrayList<Path>(respaldos));
    }

    public UUID obtenerIdentificador() {
        return identificador;
    }

    public Monto obtenerMonto() {
        return monto;
    }

    public String obtenerBeneficiario() {
        return beneficiario;
    }

    public String obtenerDescripcion() {
        return descripcion;
    }

    public List<Path> obtenerRespaldos() {
        return respaldos;
    }
}
