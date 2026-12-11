/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.proxy;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ConfiguracionLocal;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transporte.ConfiguracionTls;
import securevault.common.transporte.DiagnosticoArranque;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.common.transporte.PlazoConexion;
import securevault.common.transporte.ServidorAcotado;
import securevault.common.transporte.TransporteTls;
import securevault.proxy.seguridad.LimitadorIp;

public final class ProxyPerimetral {
    private static final Logger REGISTRO = Logger.getLogger(ProxyPerimetral.class.getName());

    private ProxyPerimetral() {
    }

    public static void main(String[] argumentos) {
        try {
            if (!ConfiguracionLocal.ejecutarServidor(ConfiguracionLocal.Componente.PROXY, ProxyPerimetral.class)) {
                ConfiguracionLocal.vigilarLanzador();
                iniciar();
            }
        } catch (BindException excepcion) {
            registrarFallo("Puerto de escucha ocupado o direccion local no disponible", excepcion);
        } catch (SSLHandshakeException excepcion) {
            registrarFallo("Negociacion TLS rechazada", excepcion);
        } catch (SSLException excepcion) {
            registrarFallo("Fallo de configuracion o transporte TLS", excepcion);
        } catch (IOException excepcion) {
            registrarFallo(DiagnosticoArranque.describirEntradaSalida(excepcion), excepcion);
        } catch (GeneralSecurityException excepcion) {
            registrarFallo(DiagnosticoArranque.describirCriptografia(excepcion), excepcion);
        } catch (ExcepcionConfiguracionInvalida excepcion) {
            // Solo esta excepcion propia contiene mensajes de configuracion controlados.
            registrarFallo(excepcion.getMessage(), excepcion);
        } catch (IllegalArgumentException excepcion) {
            registrarFallo("Parametro de configuracion invalido", excepcion);
        } catch (RuntimeException excepcion) {
            registrarFallo("Fallo inesperado de ejecucion", excepcion);
        }
    }

    private static void registrarFallo(String motivo, Exception excepcion) {
        DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Proxy: " + motivo, excepcion);
        System.exit(1);
    }

    private static void iniciar() throws IOException, GeneralSecurityException {
        TransporteTls entrada = TransporteTls.crearServidor(ConfiguracionTls.identidad(
                "SV_PROXY_TLS_KEYSTORE", "SV_PROXY_TLS_PASSWORD"));
        TransporteTls salida = TransporteTls.crearClienteMutuo(ConfiguracionTls.ruta("SV_CORE_TLS_CERT"),
                ConfiguracionTls.identidad("SV_PROXY_MTLS_KEYSTORE", "SV_PROXY_MTLS_PASSWORD"));
        InetSocketAddress destino = new InetSocketAddress("127.0.0.1",
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_CORE_PORT"));
        ReenviadorSolicitudes reenviador = new ReenviadorSolicitudes(salida, destino, AutenticadorM2m.cargar());
        LongSupplier reloj = new LongSupplier() {
            @Override
            public long getAsLong() {
                return System.nanoTime();
            }
        };
        LimitadorIp limitador = new LimitadorIp(reloj);
        Predicate<InetAddress> admision = new Predicate<InetAddress>() {
            @Override
            public boolean test(InetAddress direccion) {
                return limitador.admitir(direccion);
            }
        };
        ServidorAcotado.Procesador procesador = new ServidorAcotado.Procesador() {
            @Override
            public boolean procesar(SSLSocket conexion, PlazoConexion plazo,
                    ScheduledThreadPoolExecutor temporizador) throws IOException, GeneralSecurityException {
                return reenviador.procesar(conexion, plazo, temporizador);
            }
        };
        ServidorAcotado servidor = new ServidorAcotado(entrada, admision, procesador);
        servidor.escuchar(new InetSocketAddress(ConfiguracionEntorno.obtenerValorObligatorio("SV_PROXY_BIND"),
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_PROXY_PORT")));
    }
}
