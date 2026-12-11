package securevault.client.aplicacion;

import java.time.Clock;
import java.util.Arrays;
import securevault.common.protocolo.CodigoRespuesta;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Una sesion en memoria. El rol sirve para navegar, no para conceder permisos. */
public final class SesionCliente implements AutoCloseable {
    private final Clock reloj;
    private char[] token;
    private PerfilSesion perfil;

    public SesionCliente(Clock reloj) {
        this.reloj = reloj;
    }

    public synchronized boolean iniciar(RespuestaTransporte respuesta) {
        close();
        boolean iniciada = false;
        if (respuesta != null && respuesta.obtenerCodigo() == CodigoRespuesta.OK) {
            ResultadoOperacion<PerfilSesion> lectura = respuesta.obtenerPerfilSesion();
            if (lectura.esAceptado() && lectura.obtenerValor().obtenerVenceUtc() > reloj.instant().getEpochSecond()) {
                ResultadoOperacion<char[]> credencial = respuesta.consumirTokenSesion();
                if (credencial.esAceptado()) {
                    token = credencial.obtenerValor();
                    perfil = lectura.obtenerValor();
                    iniciada = true;
                }
            }
        }
        return iniciada;
    }

    public synchronized boolean estaVigente() {
        return token != null && perfil != null && reloj.instant().getEpochSecond() < perfil.obtenerVenceUtc();
    }

    public synchronized ResultadoOperacion<PerfilSesion> obtenerPerfil() {
        ResultadoOperacion<PerfilSesion> resultado = ResultadoOperacion.rechazado();
        if (estaVigente()) {
            resultado = ResultadoOperacion.aceptado(perfil);
        }
        return resultado;
    }

    public synchronized CredencialLecturaUnica copiarToken() {
        CredencialLecturaUnica copia = null;
        if (estaVigente()) {
            copia = new CredencialLecturaUnica(token.clone());
        }
        return copia;
    }

    @Override
    public synchronized void close() {
        if (token != null) {
            Arrays.fill(token, '\0');
            token = null;
        }
        perfil = null;
    }
}
