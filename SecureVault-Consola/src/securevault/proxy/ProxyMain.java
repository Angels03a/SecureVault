/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.proxy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.util.logging.Logger;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transport.ConfiguracionTls;
import securevault.common.transport.ServidorAcotado;
import securevault.common.transport.TlsTransport;
import securevault.proxy.seguridad.LimitadorIp;

public final class ProxyMain {
    private static final Logger REGISTRO = Logger.getLogger(ProxyMain.class.getName());

    private ProxyMain() {
    }

    public static void main(String[] args) {
        try {
            iniciar();
        } catch (IOException | GeneralSecurityException | IllegalArgumentException | IllegalStateException excepcion) {
            REGISTRO.severe("No se pudo iniciar o mantener el Proxy de forma segura");
            System.exit(1);
        }
    }

    private static void iniciar() throws IOException, GeneralSecurityException {
        TlsTransport entrada = TlsTransport.server(ConfiguracionTls.identidad(
                "SV_PROXY_TLS_KEYSTORE", "SV_PROXY_TLS_PASSWORD"));
        TlsTransport salida = TlsTransport.mutualClient(ConfiguracionTls.ruta("SV_CORE_TLS_CERT"),
                ConfiguracionTls.identidad("SV_PROXY_MTLS_KEYSTORE", "SV_PROXY_MTLS_PASSWORD"));
        InetSocketAddress destino = new InetSocketAddress("127.0.0.1",
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_CORE_PORT"));
        ReenviadorSolicitudes reenviador = new ReenviadorSolicitudes(salida, destino, AutenticadorM2m.cargar());
        LimitadorIp limitador = new LimitadorIp(System::nanoTime);
        ServidorAcotado servidor = new ServidorAcotado(entrada, limitador::admitir, reenviador::procesar);
        servidor.escuchar(new InetSocketAddress(ConfiguracionEntorno.obtenerValorObligatorio("SV_PROXY_BIND"),
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_PROXY_PORT")));
    }
}
