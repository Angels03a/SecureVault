package securevault.client.aplicacion;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.transporte.DiagnosticoFallo;

/** Validacion anticipada; la preparacion de la firma y el Core vuelven a validar los bytes. */
public final class ValidacionRespaldo {
    private static final Logger REGISTRO = Logger.getLogger(ValidacionRespaldo.class.getName());

    public enum Estado {
        VALIDO(""),
        ARCHIVO_INVALIDO("Seleccione un archivo regular y accesible."),
        TAMANO_INVALIDO("El respaldo debe contener entre 1 byte y 1 MiB (1048576 bytes)."),
        FORMATO_INVALIDO("El nombre o contenido no corresponde a un PDF, PNG o JPEG admitido."),
        FALLO_LECTURA("No se pudo leer el respaldo. Verifique el acceso al archivo."),
        FALLO_TECNICO("No se pudo comprobar el formato del respaldo.");

        private final String mensaje;

        Estado(String mensaje) {
            this.mensaje = mensaje;
        }

        public String obtenerMensaje() {
            return mensaje;
        }
    }

    private ValidacionRespaldo() {
    }

    public static Estado validar(Path archivo) {
        Estado estado = Estado.ARCHIVO_INVALIDO;
        try {
            if (archivo != null && Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
                long longitud = Files.size(archivo);
                if (longitud < 1 || longitud > RespaldoCanonico.MAX_BYTES) {
                    estado = Estado.TAMANO_INVALIDO;
                } else {
                    estado = validarContenido(archivo);
                }
            }
        } catch (IOException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Lectura de respaldo no disponible", excepcion);
            estado = Estado.FALLO_LECTURA;
        } catch (NoSuchAlgorithmException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "SHA-256 no disponible", excepcion);
            estado = Estado.FALLO_TECNICO;
        } catch (SecurityException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Acceso a respaldo denegado", excepcion);
            estado = Estado.FALLO_LECTURA;
        }
        return estado;
    }

    private static Estado validarContenido(Path archivo) throws IOException, NoSuchAlgorithmException {
        ResultadoOperacion<byte[]> lectura = PreparacionOrden.leerArchivo(archivo);
        Estado estado = Estado.TAMANO_INVALIDO;
        if (lectura.esAceptado()) {
            byte[] contenido = lectura.obtenerValor();
            try {
                estado = Estado.FORMATO_INVALIDO;
                if (RespaldoCanonico.crear(UUID.randomUUID().toString(), PreparacionOrden.identificarMime(archivo),
                        archivo.getFileName().toString(), contenido).esAceptado()) {
                    estado = Estado.VALIDO;
                }
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        return estado;
    }
}
