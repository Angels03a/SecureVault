package securevault.client.aplicacion;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Identidad autenticada y custodia local que se usan juntas para firmar una decision. */
public final class IdentidadDecision {
    private final PerfilSesion perfil;
    private final IdentidadFirmaLocal firma;

    public IdentidadDecision(PerfilSesion perfil, IdentidadFirmaLocal firma) {
        this.perfil = perfil;
        this.firma = firma;
    }

    public boolean esValida() {
        return perfil != null && perfil.obtenerRol() == PerfilSesion.Rol.SUPERVISOR
                && firma != null && firma.esValida();
    }

    PerfilSesion obtenerPerfil() {
        return perfil;
    }

    IdentidadFirmaLocal obtenerFirma() {
        return firma;
    }

    public ResultadoOperacion<DecisionFirmada> firmar(DecisionCanonica decision, CredencialLecturaUnica contrasena)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<DecisionFirmada> resultado = ResultadoOperacion.rechazado();
        try (CredencialLecturaUnica lectura = contrasena) {
            if (decision != null && esValida()) {
                byte[] canon = decision.obtenerBytesCanonicos();
                try {
                    ResultadoOperacion<byte[]> firmada = firma.firmar(canon, lectura);
                    if (firmada.esAceptado()) {
                        byte[] bytes = firmada.obtenerValor();
                        try {
                            resultado = DecisionFirmada.crear(decision, bytes);
                        } finally {
                            Arrays.fill(bytes, (byte) 0);
                        }
                    }
                } finally {
                    Arrays.fill(canon, (byte) 0);
                }
            }
        }
        return resultado;
    }
}
