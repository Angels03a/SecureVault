package securevault.client.aplicacion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;
import securevault.common.protocolo.PerfilSesion;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;

/** Lee respaldos acotados, construye el canon existente y firma exactamente los datos enviados. */
public final class PreparacionOrden {
    private final DatosOrden datos;
    private final PerfilSesion perfil;
    private final IdentidadFirmaLocal identidad;

    public PreparacionOrden(DatosOrden datos, PerfilSesion perfil, IdentidadFirmaLocal identidad) {
        this.datos = datos;
        this.perfil = perfil;
        this.identidad = identidad;
    }

    public ResultadoOperacion<OrdenFirmada> firmar(CredencialLecturaUnica contrasena)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<OrdenFirmada> resultado = ResultadoOperacion.rechazado();
        List<byte[]> contenidos = new ArrayList<byte[]>();
        try (CredencialLecturaUnica lectura = contrasena) {
            if (esPreparacionValida()) {
                List<RespaldoCanonico> descriptores = cargarRespaldos(contenidos);
                if (descriptores.size() == datos.obtenerRespaldos().size()) {
                    resultado = firmarOrden(contenidos, descriptores, lectura);
                }
            }
        } finally {
            for (byte[] contenido : contenidos) {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        return resultado;
    }

    private boolean esPreparacionValida() {
        return datos != null && perfil != null && perfil.obtenerRol() == PerfilSesion.Rol.OPERADOR
                && identidad != null && identidad.esValida() && datos.obtenerRespaldos().size() >= 1
                && datos.obtenerRespaldos().size() <= 3;
    }

    private List<RespaldoCanonico> cargarRespaldos(List<byte[]> contenidos)
            throws IOException, GeneralSecurityException {
        List<RespaldoCanonico> descriptores = new ArrayList<RespaldoCanonico>();
        for (Path archivo : datos.obtenerRespaldos()) {
            ResultadoOperacion<byte[]> lectura = leerArchivo(archivo);
            if (lectura.esAceptado()) {
                byte[] contenido = lectura.obtenerValor();
                contenidos.add(contenido);
                ResultadoOperacion<RespaldoCanonico> descriptor = RespaldoCanonico.crear(UUID.randomUUID().toString(),
                        identificarMime(archivo), archivo.getFileName().toString(), contenido);
                if (descriptor.esAceptado()) {
                    descriptores.add(descriptor.obtenerValor());
                }
            }
        }
        return descriptores;
    }

    private ResultadoOperacion<OrdenFirmada> firmarOrden(List<byte[]> contenidos, List<RespaldoCanonico> descriptores,
            CredencialLecturaUnica contrasena) throws IOException, GeneralSecurityException {
        ResultadoOperacion<OrdenFirmada> resultado = ResultadoOperacion.rechazado();
        ResultadoOperacion<OrdenCanonica> lectura = OrdenCanonica.crear(datos.obtenerIdentificador().toString(),
                perfil.obtenerUsuario().toString(), identidad.obtenerIdentificador(), datos.obtenerMonto(), "MXN",
                datos.obtenerBeneficiario(), datos.obtenerDescripcion(), descriptores);
        if (lectura.esAceptado()) {
            OrdenCanonica orden = lectura.obtenerValor();
            byte[] canon = orden.obtenerBytesCanonicos();
            try {
                ResultadoOperacion<byte[]> firma = identidad.firmar(canon, contrasena);
                if (firma.esAceptado()) {
                    byte[] bytes = firma.obtenerValor();
                    try {
                        resultado = OrdenFirmada.crear(orden, contenidos, bytes);
                    } finally {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
            } finally {
                Arrays.fill(canon, (byte) 0);
            }
        }
        return resultado;
    }

    static ResultadoOperacion<byte[]> leerArchivo(Path archivo) throws IOException {
        ResultadoOperacion<byte[]> lectura = ResultadoOperacion.rechazado();
        if (archivo != null && Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)
                && Files.size(archivo) <= RespaldoCanonico.MAX_BYTES) {
            byte[] buffer = new byte[RespaldoCanonico.MAX_BYTES + 1];
            try (InputStream entrada = Files.newInputStream(archivo, LinkOption.NOFOLLOW_LINKS)) {
                int cantidad = leerHastaLimite(entrada, buffer);
                if (cantidad > 0 && cantidad <= RespaldoCanonico.MAX_BYTES) {
                    lectura = ResultadoOperacion.aceptado(Arrays.copyOf(buffer, cantidad));
                }
            } finally {
                Arrays.fill(buffer, (byte) 0);
            }
        }
        return lectura;
    }

    private static int leerHastaLimite(InputStream entrada, byte[] buffer) throws IOException {
        int total = 0;
        int cantidad = entrada.read(buffer, total, buffer.length - total);
        while (cantidad > 0) {
            total += cantidad;
            if (total < buffer.length) {
                cantidad = entrada.read(buffer, total, buffer.length - total);
            } else {
                cantidad = -1;
            }
        }
        return total;
    }

    static String identificarMime(Path archivo) {
        String nombre = archivo.getFileName().toString().toLowerCase(Locale.ROOT);
        String mime = "";
        if (nombre.endsWith(".pdf")) {
            mime = "application/pdf";
        } else if (nombre.endsWith(".png")) {
            mime = "image/png";
        } else if (nombre.endsWith(".jpg") || nombre.endsWith(".jpeg")) {
            mime = "image/jpeg";
        }
        return mime;
    }
}
