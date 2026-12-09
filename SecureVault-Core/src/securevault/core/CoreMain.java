/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.core;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transport.ConfiguracionTls;
import securevault.common.transport.ServidorAcotado;
import securevault.common.transport.TlsTransport;
import securevault.core.seguridad.RegistroNoncesMemoria;

public final class CoreMain {
    private static final Logger REGISTRO = Logger.getLogger(CoreMain.class.getName());
    private static final int CAPACIDAD_NONCES = 16384;

    private CoreMain() {
    }

    public static void main(String[] args) {
        try {
            iniciar();
        } catch (IOException | GeneralSecurityException | IllegalArgumentException | IllegalStateException excepcion) {
            REGISTRO.severe("No se pudo iniciar o mantener el Core de forma segura");
            System.exit(1);
        }
    }

    private static void iniciar() throws IOException, GeneralSecurityException {
        TlsTransport transporte = TlsTransport.mutualServer(ConfiguracionTls.identidad(
                "SV_CORE_TLS_KEYSTORE", "SV_CORE_TLS_PASSWORD"), ConfiguracionTls.ruta("SV_PROXY_MTLS_CERT"));
        RegistroNoncesMemoria nonces = new RegistroNoncesMemoria(Clock.systemUTC(), CAPACIDAD_NONCES);
        ReceptorSolicitudes receptor = new ReceptorSolicitudes(AutenticadorM2m.cargar(), nonces);
        ServidorAcotado servidor = new ServidorAcotado(transporte, direccion -> direccion.isLoopbackAddress(),
                (conexion, plazo, temporizador) -> receptor.procesar(conexion));
        REGISTRO.warning("Registro de nonces provisional en memoria; operaciones de negocio deshabilitadas");
        servidor.escuchar(new InetSocketAddress("127.0.0.1",
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_CORE_PORT")));
    }
}
