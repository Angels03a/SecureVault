package securevault.client.aplicacion;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import securevault.client.comunicacion.ConexionProxy;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.ConsultaAuditoria;
import securevault.common.protocolo.ConsultaOrden;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.SolicitudAutenticacion;
import securevault.common.protocolo.SolicitudDecision;
import securevault.common.protocolo.SolicitudSesion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Se usa en un unico trabajador; cada peticion tiene una conexion TLS y una respuesta correlacionada. */
public final class ServicioCliente {
    private final SesionCliente sesion;
    private ConexionProxy conexion;

    public ServicioCliente(SesionCliente sesion) {
        this.sesion = sesion;
    }

    public ResultadoOperacion<RespuestaTransporte> iniciar(String usuario, CredencialLecturaUnica clave)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudAutenticacion.crearLogin(UUID.randomUUID(), usuario, clave));
    }

    public ResultadoOperacion<RespuestaTransporte> verificar(String reto, CredencialLecturaUnica codigo)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudAutenticacion.crearMfa(UUID.randomUUID(), reto, codigo));
    }

    public ResultadoOperacion<RespuestaTransporte> cerrar() throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearLogout(UUID.randomUUID(), sesion.copiarToken()));
    }

    public ResultadoOperacion<RespuestaTransporte> crear(UUID solicitud, OrdenFirmada orden)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearOrden(solicitud, orden, sesion.copiarToken()));
    }

    public ResultadoOperacion<RespuestaTransporte> consultar(ConsultaOrden consulta)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearConsulta(UUID.randomUUID(), consulta, sesion.copiarToken()));
    }

    public ResultadoOperacion<RespuestaTransporte> auditar(ConsultaAuditoria consulta)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearAuditoria(UUID.randomUUID(), consulta, sesion.copiarToken()));
    }

    public ResultadoOperacion<RespuestaTransporte> desafiar(SolicitudDecision decision)
            throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearDesafio(UUID.randomUUID(), decision, sesion.copiarToken()));
    }

    public ResultadoOperacion<RespuestaTransporte> resolver(UUID solicitud, DecisionFirmada decision,
            CredencialLecturaUnica codigo) throws IOException, GeneralSecurityException {
        return enviar(SolicitudSesion.crearResolucion(solicitud, decision, sesion.copiarToken(), codigo));
    }

    private ResultadoOperacion<RespuestaTransporte> enviar(ResultadoOperacion<byte[]> trama)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<RespuestaTransporte> respuesta = ResultadoOperacion.rechazado();
        if (trama.esAceptado()) {
            byte[] bytes = trama.obtenerValor();
            try {
                if (conexion == null) {
                    conexion = ConexionProxy.cargar();
                }
                respuesta = conexion.enviarConRespuesta(bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        }
        return respuesta;
    }
}
