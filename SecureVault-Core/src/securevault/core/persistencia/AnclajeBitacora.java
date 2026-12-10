package securevault.core.persistencia;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.configuracion.ExcepcionConfiguracionInvalida;
import securevault.common.protocolo.ResultadoOperacion;

/** Checkpoint local protegido, separado de MySQL. No recrea un historial perdido. */
final class AnclajeBitacora {
    private static final int MAX_HISTORIAL = 4096;
    private static final String PREFIJO = "checkpoint-";
    private final Path directorio;
    private final Path archivo;
    private final UUID instalacion;
    private final String identificadorClave;
    private final SecretKey clave;
    private final Clock reloj;
    private final BitacoraSeguridadJdbc bitacora;

    AnclajeBitacora(Path directorio, UUID instalacion, String identificadorClave, byte[] clave, Clock reloj)
            throws IOException {
        if (!CheckpointBitacora.esIdentificadorValido(identificadorClave) || clave.length != 32) {
            throw new ExcepcionConfiguracionInvalida("Clave de checkpoint invalida");
        }
        exigirRutaReal(directorio);
        if (!Files.isDirectory(directorio, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Directorio de checkpoint ausente");
        }
        this.directorio = directorio;
        archivo = directorio.resolve("checkpoint.bin");
        this.instalacion = instalacion;
        this.identificadorClave = identificadorClave;
        this.clave = new SecretKeySpec(clave, "HmacSHA256");
        this.reloj = reloj;
        bitacora = new BitacoraSeguridadJdbc(instalacion);
    }

    static AnclajeBitacora cargar(UUID instalacion, Clock reloj) throws IOException {
        Path directorio = Paths.get(ConfiguracionEntorno.obtenerValorObligatorio("SV_CHECKPOINT_DIR"));
        Path archivoClave = Paths.get(ConfiguracionEntorno.obtenerValorObligatorio("SV_CHECKPOINT_KEY_FILE"));
        exigirRutaReal(archivoClave);
        exigirRutaReal(directorio);
        if (archivoClave.startsWith(directorio)) {
            throw new ExcepcionConfiguracionInvalida("La clave debe estar fuera del directorio de checkpoint");
        }
        byte[] clave = leerAcotado(archivoClave, 32);
        AnclajeBitacora anclaje;
        try {
            anclaje = new AnclajeBitacora(directorio, instalacion,
                    ConfiguracionEntorno.obtenerValorObligatorio("SV_CHECKPOINT_KID"), clave, reloj);
        } finally {
            Arrays.fill(clave, (byte) 0);
        }
        return anclaje;
    }

    private static void exigirRutaReal(Path ruta) throws IOException {
        if (!ruta.isAbsolute() || !ruta.equals(ruta.normalize()) || !ruta.equals(ruta.toRealPath())) {
            throw new IOException("Ruta de checkpoint no autorizada o con enlaces");
        }
    }

    /** La cabeza esta bloqueada y corresponde exclusivamente a datos ya confirmados en MySQL. */
    synchronized Informe verificarYExportar(Connection conexion, BitacoraSeguridadJdbc.CabezaBitacora cabeza,
            boolean esExportable) throws SQLException, GeneralSecurityException {
        Informe informe;
        try (FileChannel canal = abrirBloqueo(); FileLock bloqueo = canal.tryLock()) {
            if (bloqueo == null) {
                throw new IOException("Checkpoint ocupado");
            }
            ResultadoOperacion<CheckpointBitacora> anterior = leerVigente();
            if (!anterior.esAceptado()) {
                informe = new Informe("INVALID", 0, 0);
                if (Files.notExists(archivo, LinkOption.NOFOLLOW_LINKS) && obtenerUltimoHistorial() == -1) {
                    informe = new Informe("MISSING", 0, 0);
                }
            } else {
                informe = verificarPrefijo(conexion, cabeza, anterior.obtenerValor());
                if (esExportable && "TAIL_UNANCHORED".equals(informe.obtenerEstado())) {
                    informe = exportarCola(cabeza, informe.obtenerAnterior());
                }
            }
        } catch (IOException | OverlappingFileLockException excepcion) {
            securevault.common.transporte.DiagnosticoFallo.registrar(
                    java.util.logging.Logger.getLogger(AnclajeBitacora.class.getName()),
                    java.util.logging.Level.SEVERE, "No se pudo leer el checkpoint", excepcion);
            informe = new Informe("READ_FAILED", 0, 0);
        }
        return informe;
    }

    /** No exporta estados tentativos; una ancla ausente o no autenticada impide extender la cadena. */
    void exigirPrefijo(Connection conexion, BitacoraSeguridadJdbc.CabezaBitacora cabeza)
            throws SQLException, GeneralSecurityException {
        Informe informe = verificarYExportar(conexion, cabeza, false);
        if (!informe.permiteEscritura()) {
            throw new GeneralSecurityException("Prefijo externo de bitacora no verificable");
        }
    }

    private Informe verificarPrefijo(Connection conexion, BitacoraSeguridadJdbc.CabezaBitacora cabeza,
            CheckpointBitacora anterior) throws SQLException, GeneralSecurityException {
        long secuencia = anterior.obtenerSecuencia();
        Informe informe = new Informe("INVALID", 0, 0);
        if (secuencia <= cabeza.obtenerSecuencia()
                && MessageDigest.isEqual(anterior.copiarHash(), bitacora.obtenerHashPrefijo(conexion, secuencia))) {
            String estado = "VALID";
            if (secuencia < cabeza.obtenerSecuencia()) {
                estado = "TAIL_UNANCHORED";
            }
            informe = new Informe(estado, secuencia, secuencia);
        }
        return informe;
    }

    private Informe exportarCola(BitacoraSeguridadJdbc.CabezaBitacora cabeza, long secuencia)
            throws GeneralSecurityException {
        Informe informe;
        try {
            guardar(cabeza);
            informe = new Informe("TAIL_UNANCHORED", secuencia, cabeza.obtenerSecuencia());
        } catch (IOException excepcion) {
            securevault.common.transporte.DiagnosticoFallo.registrar(
                    java.util.logging.Logger.getLogger(AnclajeBitacora.class.getName()),
                    java.util.logging.Level.SEVERE, "No se pudo exportar el checkpoint", excepcion);
            informe = new Informe("WRITE_FAILED", secuencia, secuencia);
        }
        return informe;
    }

    /** Solo desde la herramienta administrativa inicial. Una carpeta con historial no se reinicializa. */
    synchronized boolean inicializar(BitacoraSeguridadJdbc.CabezaBitacora cabeza)
            throws IOException, GeneralSecurityException {
        exigirRutaReal(directorio);
        boolean creada = false;
        try (FileChannel canal = abrirBloqueo(); FileLock bloqueo = canal.tryLock()) {
            if (bloqueo == null) {
                throw new IOException("Checkpoint ocupado");
            }
            if (Files.notExists(archivo, LinkOption.NOFOLLOW_LINKS) && obtenerUltimoHistorial() == -1) {
                guardar(cabeza);
                creada = true;
            }
        }
        return creada;
    }

    private ResultadoOperacion<CheckpointBitacora> leerVigente() throws IOException, GeneralSecurityException {
        long ultima = obtenerUltimoHistorial();
        ResultadoOperacion<CheckpointBitacora> vigente = ResultadoOperacion.rechazado();
        if (ultima >= 0 && Files.isRegularFile(archivo, LinkOption.NOFOLLOW_LINKS)) {
            byte[] contenido = leerAcotado(archivo, CheckpointBitacora.MAX_BYTES);
            byte[] historial = leerAcotado(rutaHistorial(ultima), CheckpointBitacora.MAX_BYTES);
            ResultadoOperacion<CheckpointBitacora> lectura = CheckpointBitacora.interpretar(contenido, clave);
            if (lectura.esAceptado() && MessageDigest.isEqual(contenido, historial)) {
                CheckpointBitacora checkpoint = lectura.obtenerValor();
                if (checkpoint.corresponde(instalacion, identificadorClave)
                        && checkpoint.obtenerSecuencia() == ultima) {
                    vigente = lectura;
                }
            }
        }
        return vigente;
    }

    private long obtenerUltimoHistorial() throws IOException {
        long ultima = -1;
        int cantidad = 0;
        try (DirectoryStream<Path> archivos = Files.newDirectoryStream(directorio, "checkpoint-*.bin")) {
            for (Path historial : archivos) {
                String nombre = historial.getFileName().toString();
                if (++cantidad > MAX_HISTORIAL || !nombre.matches("checkpoint-[0-9]{19}\\.bin")
                        || !Files.isRegularFile(historial, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Historial de checkpoint invalido o fuera de limite");
                }
                String secuencia = nombre.substring(PREFIJO.length(), PREFIJO.length() + 19);
                if (secuencia.compareTo(Long.toString(Long.MAX_VALUE)) > 0) {
                    throw new IOException("Secuencia de checkpoint fuera de rango");
                }
                ultima = Math.max(ultima, Long.parseLong(secuencia));
            }
        }
        return ultima;
    }

    private Path rutaHistorial(long secuencia) {
        return directorio.resolve(PREFIJO + String.format(Locale.ROOT, "%019d", secuencia) + ".bin");
    }

    private FileChannel abrirBloqueo() throws IOException {
        exigirRutaReal(directorio);
        return FileChannel.open(directorio.resolve("checkpoint.lock"), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    }

    private void guardar(BitacoraSeguridadJdbc.CabezaBitacora cabeza) throws IOException, GeneralSecurityException {
        exigirCapacidadHistorial();
        CheckpointBitacora checkpoint = new CheckpointBitacora(instalacion, cabeza.obtenerSecuencia(),
                cabeza.copiarHash(), reloj.instant().getEpochSecond(), identificadorClave);
        Path historial = rutaHistorial(cabeza.obtenerSecuencia());
        if (!Files.notExists(historial, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Checkpoint historico ya existe");
        }
        byte[] contenido = checkpoint.codificar(clave);
        // El historial primero; un corte entre los dos reemplazos requiere revision, no reparacion automatica.
        reemplazar(historial, contenido);
        reemplazar(archivo, contenido);
    }

    private void exigirCapacidadHistorial() throws IOException {
        int cantidad = 0;
        try (DirectoryStream<Path> archivos = Files.newDirectoryStream(directorio, "checkpoint-*.bin")) {
            for (Path historial : archivos) {
                if (++cantidad >= MAX_HISTORIAL) {
                    throw new IOException("Historial de checkpoint completo");
                }
            }
        }
    }

    private void reemplazar(Path destino, byte[] contenido) throws IOException {
        Path archivoTemporal = Files.createTempFile(directorio, "ancla-", ".tmp");
        try {
            try (FileChannel canal = FileChannel.open(archivoTemporal, StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer pendiente = ByteBuffer.wrap(contenido);
                while (pendiente.hasRemaining()) {
                    canal.write(pendiente);
                }
                canal.force(true);
            }
            Files.move(archivoTemporal, destino, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException excepcion) {
            try {
                Files.deleteIfExists(archivoTemporal);
            } catch (IOException | RuntimeException fallo) {
                excepcion.addSuppressed(fallo);
            }
            throw excepcion;
        }
    }

    private static byte[] leerAcotado(Path ruta, int maximo) throws IOException {
        if (!Files.isRegularFile(ruta, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Archivo de checkpoint ausente o no regular");
        }
        byte[] contenido = new byte[maximo + 1];
        byte[] lectura;
        try (InputStream entrada = Files.newInputStream(ruta, LinkOption.NOFOLLOW_LINKS)) {
            int leidos = 0;
            int cantidad = entrada.read(contenido, leidos, contenido.length - leidos);
            while (cantidad > 0 && leidos + cantidad <= maximo) {
                leidos += cantidad;
                cantidad = entrada.read(contenido, leidos, contenido.length - leidos);
            }
            if (cantidad >= 0) {
                throw new IOException("Archivo de checkpoint excede limite");
            }
            lectura = Arrays.copyOf(contenido, leidos);
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
        return lectura;
    }

    static final class Informe {
        private final String estado;
        private final long anterior;
        private final long exportada;

        Informe(String estado, long anterior, long exportada) {
            this.estado = estado;
            this.anterior = anterior;
            this.exportada = exportada;
        }

        String obtenerEstado() {
            return estado;
        }

        boolean permiteEscritura() {
            return "VALID".equals(estado) || "TAIL_UNANCHORED".equals(estado);
        }

        long obtenerAnterior() {
            return anterior;
        }

        long obtenerExportada() {
            return exportada;
        }
    }
}
