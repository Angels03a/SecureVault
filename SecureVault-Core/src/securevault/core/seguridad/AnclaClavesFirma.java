package securevault.core.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;
import securevault.common.protocolo.ResultadoOperacion;

/** Ancla fuera de MySQL. Directorio local protegido: solo el administrador puede escribir. */
public final class AnclaClavesFirma {
    private static final byte[] ETIQUETA = "SV-ANCHOR-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int BYTES_ANCLA = ETIQUETA.length + 3 * Long.BYTES + 2 * 32;
    private final Path archivo;
    private final UUID instalacion;

    public AnclaClavesFirma(Path archivo, UUID instalacion) {
        if (archivo == null || instalacion == null || archivo.getFileName() == null || !archivo.isAbsolute()) {
            throw new IllegalArgumentException("Configuracion de ancla incompleta");
        }
        this.archivo = archivo.normalize();
        this.instalacion = instalacion;
    }

    /** Solo aprovisionamiento inicial explicito, con el Core detenido. Nunca recrear un ancla perdida. */
    public synchronized boolean inicializar(RSAPublicKey raizFijada, byte[] sobre)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<RegistroClavesFirma> candidato = RegistroClavesFirma.autenticar(raizFijada, sobre);
        boolean inicializada = false;
        if (candidato.esAceptado() && instalacion.equals(candidato.obtenerValor().obtenerInstalacion())
                && candidato.obtenerValor().obtenerVersion() == 1) {
            try (FileChannel canal = abrirBloqueo(); FileLock bloqueo = canal.lock()) {
                if (Files.notExists(archivo, LinkOption.NOFOLLOW_LINKS)) {
                    try (FileChannel destino = FileChannel.open(archivo, StandardOpenOption.CREATE_NEW,
                            StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                        escribir(destino, codificar(candidato.obtenerValor()));
                    }
                    inicializada = true;
                }
            }
        }
        return inicializada;
    }

    /** Operacion administrativa offline: Core detenido; conservar el sobre previo hasta confirmar el nuevo. */
    public synchronized boolean actualizar(RSAPublicKey raizFijada, byte[] sobreVigente, byte[] sobreNuevo)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<RegistroClavesFirma> anterior = RegistroClavesFirma.autenticar(raizFijada, sobreVigente);
        ResultadoOperacion<RegistroClavesFirma> candidato = RegistroClavesFirma.autenticar(raizFijada, sobreNuevo);
        boolean actualizado = false;
        if (anterior.esAceptado() && candidato.esAceptado()) {
            RegistroClavesFirma vigente = anterior.obtenerValor();
            RegistroClavesFirma siguiente = candidato.obtenerValor();
            try (FileChannel canal = abrirBloqueo(); FileLock bloqueo = canal.lock()) {
                if (coincide(vigente) && siguiente.esSucesorDe(vigente)) {
                    reemplazar(codificar(siguiente));
                    actualizado = true;
                }
            }
        }
        return actualizado;
    }

    boolean coincide(RegistroClavesFirma registro) throws IOException {
        boolean coincide = false;
        if (instalacion.equals(registro.obtenerInstalacion())) {
            if (!Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Ancla de claves ausente o no regular");
            }
            byte[] contenido = new byte[BYTES_ANCLA];
            try (InputStream entrada = Files.newInputStream(archivo, LinkOption.NOFOLLOW_LINKS)) {
                int leidos = 0;
                int cantidad = entrada.read(contenido, leidos, contenido.length - leidos);
                while (cantidad > 0) {
                    leidos += cantidad;
                    cantidad = entrada.read(contenido, leidos, contenido.length - leidos);
                }
                coincide = leidos == contenido.length && entrada.read() == -1
                        && MessageDigest.isEqual(contenido, codificar(registro));
            }
        }
        return coincide;
    }

    private byte[] codificar(RegistroClavesFirma registro) {
        return ByteBuffer.allocate(BYTES_ANCLA).put(ETIQUETA)
                .putLong(instalacion.getMostSignificantBits()).putLong(instalacion.getLeastSignificantBits())
                .putLong(registro.obtenerVersion()).put(registro.obtenerHuellaRaiz())
                .put(registro.obtenerHuellaManifiesto()).array();
    }

    private FileChannel abrirBloqueo() throws IOException {
        Path bloqueo = archivo.resolveSibling(archivo.getFileName().toString() + ".lock");
        return FileChannel.open(bloqueo, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS);
    }

    private void reemplazar(byte[] contenido) throws IOException {
        Path archivoTemporal = Files.createTempFile(archivo.getParent(), "ancla-", ".tmp");
        try {
            try (FileChannel destino = FileChannel.open(archivoTemporal, StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS)) {
                escribir(destino, contenido);
            }
            // No degradar a una sustitucion no atomica si el sistema de archivos no la ofrece.
            Files.move(archivoTemporal, archivo, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException excepcion) {
            try {
                Files.deleteIfExists(archivoTemporal);
            } catch (IOException | RuntimeException falloLimpieza) {
                excepcion.addSuppressed(falloLimpieza);
            }
            throw excepcion;
        }
    }

    private static void escribir(FileChannel destino, byte[] contenido) throws IOException {
        ByteBuffer pendiente = ByteBuffer.wrap(contenido);
        while (pendiente.hasRemaining()) {
            destino.write(pendiente);
        }
        destino.force(true);
    }
}
