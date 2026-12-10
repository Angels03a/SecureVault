package securevault.core.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import securevault.common.seguridad.ManifiestoClavesFirma;

/** Lectura acotada de material publico de firma desde rutas locales confiables. */
final class ArchivosClavesFirma {
    static final int MAX_SOBRE = ManifiestoClavesFirma.MAX_BYTES_MANIFIESTO + 1032;

    private ArchivosClavesFirma() {
    }

    static byte[] leer(String nombre, int maximo) throws IOException {
        Path archivo = Paths.get(nombre);
        if (!archivo.isAbsolute()) {
            throw new IOException("Se requiere una ruta local absoluta");
        }
        if (!Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Archivo administrativo ausente o no regular");
        }
        ByteArrayOutputStream contenido = new ByteArrayOutputStream();
        try (InputStream entrada = Files.newInputStream(archivo, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[4096];
            int leidos = entrada.read(buffer);
            while (leidos != -1) {
                if (leidos > maximo - contenido.size()) {
                    throw new IOException("Archivo administrativo excede su limite");
                }
                contenido.write(buffer, 0, leidos);
                leidos = entrada.read(buffer);
            }
        }
        return contenido.toByteArray();
    }

}
