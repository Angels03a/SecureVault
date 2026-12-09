package securevault.core.persistencia;

import java.util.EnumSet;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import securevault.common.protocolo.AccionProtocolo;

public final class PruebasPoliticaRbac {
    @Test
    public void tienePermiso_operador_soloCreacionYCierre() {
        comprobarMatriz("OPERADOR", EnumSet.of(AccionProtocolo.CREATE_ORDER, AccionProtocolo.LOGOUT));
    }

    @Test
    public void tienePermiso_supervisor_soloRevisionDecisionYCierre() {
        comprobarMatriz("SUPERVISOR", EnumSet.of(AccionProtocolo.LIST_PENDING, AccionProtocolo.GET_ORDER,
                AccionProtocolo.DECISION_CHALLENGE, AccionProtocolo.RESOLVE_ORDER, AccionProtocolo.LOGOUT));
    }

    @Test
    public void tienePermiso_auditor_soloAuditoriaYCierre() {
        comprobarMatriz("AUDITOR", EnumSet.of(AccionProtocolo.AUDIT, AccionProtocolo.LOGOUT));
    }

    @Test
    public void tienePermiso_rolDesconocido_deniegaTodo() {
        comprobarMatriz("ADMIN", EnumSet.noneOf(AccionProtocolo.class));
    }

    @Test
    public void tienePermiso_rolNulo_deniegaTodo() {
        comprobarMatriz(null, EnumSet.noneOf(AccionProtocolo.class));
    }

    @Test
    public void tienePermiso_accionNula_deniega() {
        assertFalse(ServicioAutorizacion.tienePermiso(null, "OPERADOR"));
    }

    private static void comprobarMatriz(String rol, EnumSet<AccionProtocolo> permitidas) {
        for (AccionProtocolo accion : AccionProtocolo.values()) {
            assertEquals(accion.name(), permitidas.contains(accion), ServicioAutorizacion.tienePermiso(accion, rol));
        }
    }
}
