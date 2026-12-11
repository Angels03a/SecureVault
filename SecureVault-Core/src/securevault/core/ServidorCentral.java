/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Main.java to edit this template
 */
package securevault.core;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLSocket;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ConfiguracionLocal;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.AutenticadorM2m;
import securevault.common.transporte.ConfiguracionTls;
import securevault.common.transporte.DiagnosticoArranque;
import securevault.common.transporte.DiagnosticoFallo;
import securevault.common.transporte.PlazoConexion;
import securevault.common.transporte.ServidorAcotado;
import securevault.common.transporte.TransporteTls;
import securevault.core.persistencia.ConexionesMysql;
import securevault.core.persistencia.RegistroIvJdbc;
import securevault.core.persistencia.RegistroNoncesJdbc;
import securevault.core.persistencia.ServicioAccesoRed;
import securevault.core.seguridad.CifradoReposo;

public final class ServidorCentral {
    private static final Logger REGISTRO = Logger.getLogger(ServidorCentral.class.getName());

    private ServidorCentral() {
    }

    public static void main(String[] argumentos) {
        try {
            if (!ConfiguracionLocal.ejecutarServidor(ConfiguracionLocal.Componente.CORE, ServidorCentral.class)) {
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
        } catch (SQLException excepcion) {
            registrarFallo(ConexionesMysql.describirFallo(excepcion) + " (codigo "
                    + excepcion.getErrorCode() + ")", excepcion);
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
        DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Core: " + motivo, excepcion);
        System.exit(1);
    }

    private static void iniciar() throws IOException, GeneralSecurityException, SQLException {
        TransporteTls transporte = TransporteTls.crearServidorMutuo(ConfiguracionTls.identidad(
                "SV_CORE_TLS_KEYSTORE", "SV_CORE_TLS_PASSWORD"), ConfiguracionTls.ruta("SV_PROXY_MTLS_CERT"));
        ConexionesMysql conexiones = ConexionesMysql.cargar();
        conexiones.verificar();
        CifradoReposo cifrado = CifradoReposo.cargar(new RegistroIvJdbc(conexiones));
        ResultadoOperacion<ServicioAccesoRed> acceso = ServicioAccesoRed.cargar(conexiones, cifrado);
        RegistroNoncesJdbc nonces = new RegistroNoncesJdbc(conexiones, Clock.systemUTC());
        ReceptorSolicitudes receptor = new ReceptorSolicitudes(AutenticadorM2m.cargar(), nonces, acceso);
        Predicate<InetAddress> admision = new Predicate<InetAddress>() {
            @Override
            public boolean test(InetAddress direccion) {
                return direccion.isLoopbackAddress();
            }
        };
        ServidorAcotado.Procesador procesador = new ServidorAcotado.Procesador() {
            @Override
            public boolean procesar(SSLSocket conexion, PlazoConexion plazo,
                    ScheduledThreadPoolExecutor temporizador) throws IOException, GeneralSecurityException {
                return receptor.procesar(conexion);
            }
        };
        ServidorAcotado servidor = new ServidorAcotado(transporte, admision, procesador);
        REGISTRO.info("Registro de nonces persistente");
        if (acceso.esAceptado() && acceso.obtenerValor().estanHabilitadasFinanzas()) {
            REGISTRO.info("Operaciones financieras habilitadas: creacion, consultas y decisiones");
        } else {
            REGISTRO.info("Operaciones de negocio deshabilitadas");
        }
        if (acceso.esAceptado()) {
            REGISTRO.info("Autenticacion humana habilitada");
        } else {
            REGISTRO.warning("Autenticacion humana deshabilitada por configuracion");
        }
        servidor.escuchar(new InetSocketAddress("127.0.0.1",
                ConfiguracionEntorno.obtenerPuertoObligatorio("SV_CORE_PORT")));
    }
}
