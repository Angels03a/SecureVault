package securevault.client.vista;

import java.io.IOException;
import java.security.GeneralSecurityException;
import securevault.common.protocolo.RespuestaTransporte;
import securevault.common.protocolo.ResultadoOperacion;

/** Contrato de una operacion bloqueante; el coordinador la ejecuta fuera de JavaFX. */
interface OperacionCliente {
    ResultadoOperacion<RespuestaTransporte> ejecutar() throws IOException, GeneralSecurityException;
}
