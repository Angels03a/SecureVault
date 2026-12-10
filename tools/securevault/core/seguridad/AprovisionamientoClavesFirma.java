package securevault.core.seguridad;

import java.io.Console;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.client.seguridad.CustodiaClaveFirma;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.ManifiestoClavesFirma;
import securevault.common.seguridad.PruebaPosesionClave;
import securevault.common.transporte.DiagnosticoFallo;

/** Herramienta fuera del runtime. La identidad personal debe comprobarse antes de ejecutar alta. */
public final class AprovisionamientoClavesFirma {
    private static final Logger REGISTRO = Logger.getLogger(AprovisionamientoClavesFirma.class.getName());
    private static final int MAX_SPKI = 2048;
    private static final int MAX_FIRMA = 1024;
    private static final int MAX_RETO = 512;

    private AprovisionamientoClavesFirma() {
    }

    public static void main(String[] argumentos) {
        boolean completada = false;
        try {
            completada = ejecutar(argumentos);
        } catch (IllegalArgumentException | DateTimeException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.WARNING, "Argumentos administrativos invalidos", excepcion);
        } catch (IOException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo de archivos o custodia PKCS12", excepcion);
        } catch (GeneralSecurityException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo criptografico de aprovisionamiento", excepcion);
        } catch (RuntimeException excepcion) {
            DiagnosticoFallo.registrar(REGISTRO, Level.SEVERE, "Fallo inesperado de aprovisionamiento", excepcion);
        }
        if (completada) {
            REGISTRO.info("Operacion administrativa completada");
        } else {
            REGISTRO.warning("Operacion administrativa no confirmada");
            System.exit(1);
        }
    }

    private static boolean ejecutar(String[] argumentos) throws IOException, GeneralSecurityException {
        boolean completada = false;
        if (argumentos.length > 0) {
            String operacion = argumentos[0];
            if ("exportar".equals(operacion) && argumentos.length == 3) {
                completada = exportar(argumentos);
            } else if ("responder".equals(operacion) && argumentos.length == 7) {
                completada = responder(argumentos);
            } else if ("alta".equals(operacion) && argumentos.length == 12) {
                completada = alta(argumentos);
            } else if ("revocar".equals(operacion) && argumentos.length == 8) {
                completada = revocar(argumentos);
            } else {
                completada = operarAncla(argumentos);
            }
        }
        return completada;
    }

    private static boolean operarAncla(String[] argumentos) throws IOException, GeneralSecurityException {
        boolean completada = false;
        if ("instalar".equals(argumentos[0]) && argumentos.length == 6) {
            completada = instalar(argumentos);
        } else if ("comprobar".equals(argumentos[0]) && argumentos.length == 5) {
            completada = comprobar(argumentos);
        }
        return completada;
    }

    private static Console obtenerConsola() {
        Console consola = System.console();
        if (consola == null) {
            throw new IllegalStateException("Se requiere una consola interactiva real");
        }
        return consola;
    }

    private static boolean exportar(String[] argumentos) throws IOException, GeneralSecurityException {
        char[] contrasena = obtenerConsola().readPassword("Contrasena de custodia: ");
        boolean exportada = false;
        if (contrasena != null) {
            try {
                byte[] publica = CustodiaClaveFirma.exportarPublica(Paths.get(argumentos[1]), contrasena);
                escribirNuevo(argumentos[2], publica);
                exportada = true;
            } finally {
                Arrays.fill(contrasena, '\0');
            }
        }
        return exportada;
    }

    // El usuario confirma instalacion, identidad y keyId antes de firmar un reto del administrador.
    private static boolean responder(String[] argumentos) throws IOException, GeneralSecurityException {
        Console consola = obtenerConsola();
        byte[] reto = ArchivosClavesFirma.leer(argumentos[5], MAX_RETO);
        char[] contrasena = consola.readPassword("Contrasena de custodia de usuario: ");
        boolean respondida = false;
        if (contrasena != null) {
            try {
                byte[] publica = CustodiaClaveFirma.exportarPublica(Paths.get(argumentos[1]), contrasena.clone());
                if (PruebaPosesionClave.corresponde(reto, UUID.fromString(argumentos[2]),
                        UUID.fromString(argumentos[3]), argumentos[4], publica)) {
                    ResultadoOperacion<byte[]> firma = CustodiaClaveFirma.firmar(Paths.get(argumentos[1]),
                            contrasena, reto);
                    if (firma.esAceptado()) {
                        escribirNuevo(argumentos[6], firma.obtenerValor());
                        respondida = true;
                    }
                }
            } finally {
                Arrays.fill(contrasena, '\0');
            }
        }
        return respondida;
    }

    private static boolean alta(String[] argumentos) throws IOException, GeneralSecurityException {
        UUID instalacion = UUID.fromString(argumentos[1]);
        ResultadoOperacion<ClavePublicaFirma> clave = ClavePublicaFirma.crear(UUID.fromString(argumentos[2]),
                argumentos[3], ArchivosClavesFirma.leer(argumentos[4], MAX_SPKI),
                Instant.parse(argumentos[5]).getEpochSecond(), Instant.parse(argumentos[6]).getEpochSecond(), 0);
        boolean completada = false;
        if (clave.esAceptado()) {
            Console consola = obtenerConsola();
            if ("SI".equals(consola.readLine("Identidad personal y rol verificados por administrador (SI): "))
                    && comprobarPosesion(argumentos, instalacion, clave.obtenerValor())) {
                completada = firmarAlta(argumentos, instalacion, clave.obtenerValor());
            }
        }
        return completada;
    }

    private static boolean comprobarPosesion(String[] argumentos, UUID instalacion, ClavePublicaFirma clave)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<PruebaPosesionClave> reto = PruebaPosesionClave.emitir(instalacion, clave,
                Clock.systemUTC());
        boolean comprobada = false;
        if (reto.esAceptado()) {
            PruebaPosesionClave prueba = reto.obtenerValor();
            escribirNuevo(argumentos[9], prueba.obtenerReto());
            String confirmacion = obtenerConsola().readLine("Transfiera el reto; espere la firma del usuario. ENTER: ");
            if (confirmacion != null) {
                comprobada = prueba.verificar(ArchivosClavesFirma.leer(argumentos[10], MAX_FIRMA));
            }
        }
        return comprobada;
    }

    private static boolean firmarAlta(String[] argumentos, UUID instalacion, ClavePublicaFirma clave)
            throws IOException, GeneralSecurityException {
        char[] contrasena = obtenerConsola().readPassword("Contrasena de raiz offline: ");
        boolean firmada = false;
        if (contrasena != null) {
            try {
                ResultadoOperacion<ManifiestoClavesFirma> candidato = prepararAlta(argumentos, instalacion, clave,
                        contrasena);
                if (candidato.esAceptado()) {
                    firmada = firmarManifiesto(argumentos[7], argumentos[11], contrasena, candidato.obtenerValor());
                }
            } finally {
                Arrays.fill(contrasena, '\0');
            }
        }
        return firmada;
    }

    // Cuatro parametros: argumentos de consola, instalacion, alta verificada y secreto de la raiz offline.
    private static ResultadoOperacion<ManifiestoClavesFirma> prepararAlta(String[] argumentos, UUID instalacion,
            ClavePublicaFirma clave, char[] contrasena) throws IOException, GeneralSecurityException {
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if ("-".equals(argumentos[8])) {
            resultado = ManifiestoClavesFirma.crear(instalacion, 1, Collections.singletonList(clave));
        } else {
            ResultadoOperacion<ManifiestoClavesFirma> anterior = cargarAnterior(argumentos[7], argumentos[8],
                    contrasena);
            if (anterior.esAceptado()) {
                resultado = agregar(instalacion, anterior.obtenerValor(), clave);
            }
        }
        return resultado;
    }

    private static ResultadoOperacion<ManifiestoClavesFirma> cargarAnterior(String almacenRaiz, String sobre,
            char[] contrasena) throws IOException, GeneralSecurityException {
        byte[] publica = CustodiaClaveFirma.exportarPublica(Paths.get(almacenRaiz), contrasena.clone());
        ResultadoOperacion<RSAPublicKey> raiz = ClavePublicaFirma.interpretarClave(publica);
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (raiz.esAceptado()) {
            ResultadoOperacion<RegistroClavesFirma> anterior = RegistroClavesFirma.autenticar(raiz.obtenerValor(),
                    ArchivosClavesFirma.leer(sobre, ArchivosClavesFirma.MAX_SOBRE));
            if (anterior.esAceptado()) {
                resultado = ResultadoOperacion.aceptado(anterior.obtenerValor().obtenerManifiesto());
            }
        }
        return resultado;
    }

    private static ResultadoOperacion<ManifiestoClavesFirma> agregar(UUID instalacion, ManifiestoClavesFirma vigente,
            ClavePublicaFirma clave) {
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (instalacion.equals(vigente.obtenerInstalacion()) && vigente.obtenerVersion() < Long.MAX_VALUE) {
            List<ClavePublicaFirma> claves = new ArrayList<ClavePublicaFirma>(vigente.obtenerClaves());
            claves.add(clave);
            resultado = ManifiestoClavesFirma.crear(instalacion, vigente.obtenerVersion() + 1, claves);
        }
        return resultado;
    }

    private static boolean revocar(String[] argumentos) throws IOException, GeneralSecurityException {
        char[] contrasena = obtenerConsola().readPassword("Contrasena de raiz offline: ");
        boolean firmada = false;
        if (contrasena != null) {
            try {
                ResultadoOperacion<ManifiestoClavesFirma> anterior = cargarAnterior(argumentos[5], argumentos[6],
                        contrasena);
                if (anterior.esAceptado()) {
                    ResultadoOperacion<ManifiestoClavesFirma> candidato = prepararRevocacion(argumentos,
                            anterior.obtenerValor());
                    if (candidato.esAceptado()) {
                        firmada = firmarManifiesto(argumentos[5], argumentos[7], contrasena, candidato.obtenerValor());
                    }
                }
            } finally {
                Arrays.fill(contrasena, '\0');
            }
        }
        return firmada;
    }

    private static ResultadoOperacion<ManifiestoClavesFirma> prepararRevocacion(String[] argumentos,
            ManifiestoClavesFirma vigente) throws GeneralSecurityException {
        UUID instalacion = UUID.fromString(argumentos[1]);
        long revocadaDesde = Instant.parse(argumentos[4]).getEpochSecond();
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (instalacion.equals(vigente.obtenerInstalacion()) && vigente.obtenerVersion() < Long.MAX_VALUE
                && revocadaDesde > 0 && revocadaDesde <= Instant.now().getEpochSecond()) {
            ResultadoOperacion<ClavePublicaFirma> anterior = vigente.buscar(UUID.fromString(argumentos[2]),
                    argumentos[3]);
            if (anterior.esAceptado() && anterior.obtenerValor().obtenerRevocadaDesde() == 0) {
                resultado = sustituirPorRevocada(vigente, anterior.obtenerValor(), revocadaDesde);
            }
        }
        return resultado;
    }

    private static ResultadoOperacion<ManifiestoClavesFirma> sustituirPorRevocada(ManifiestoClavesFirma vigente,
            ClavePublicaFirma anterior, long revocadaDesde) throws GeneralSecurityException {
        ResultadoOperacion<ClavePublicaFirma> revocada = ClavePublicaFirma.crear(anterior.obtenerUsuario(),
                anterior.obtenerIdentificadorClave(), anterior.obtenerClave().getEncoded(),
                anterior.obtenerVigenteDesde(), anterior.obtenerVigenteHasta(), revocadaDesde);
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (revocada.esAceptado()) {
            List<ClavePublicaFirma> claves = new ArrayList<ClavePublicaFirma>(vigente.obtenerClaves());
            claves.set(claves.indexOf(anterior), revocada.obtenerValor());
            resultado = ManifiestoClavesFirma.crear(vigente.obtenerInstalacion(), vigente.obtenerVersion() + 1, claves);
        }
        return resultado;
    }

    // Cuatro parametros: custodia offline, destino exclusivo, secreto de un uso y manifiesto ya validado.
    private static boolean firmarManifiesto(String almacenRaiz, String destino, char[] contrasena,
            ManifiestoClavesFirma manifiesto) throws IOException, GeneralSecurityException {
        byte[] publica = CustodiaClaveFirma.exportarPublica(Paths.get(almacenRaiz), contrasena.clone());
        ResultadoOperacion<RSAPublicKey> raiz = ClavePublicaFirma.interpretarClave(publica);
        boolean firmada = false;
        if (raiz.esAceptado()) {
            ResultadoOperacion<byte[]> firma = CustodiaClaveFirma.firmar(Paths.get(almacenRaiz), contrasena,
                    manifiesto.obtenerBytesCanonicos());
            if (firma.esAceptado()) {
                ResultadoOperacion<byte[]> sobre = manifiesto.crearSobre(firma.obtenerValor());
                if (sobre.esAceptado()
                        && RegistroClavesFirma.autenticar(raiz.obtenerValor(), sobre.obtenerValor()).esAceptado()) {
                    escribirNuevo(destino, sobre.obtenerValor());
                    firmada = true;
                }
            }
        }
        return firmada;
    }

    private static boolean instalar(String[] argumentos) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RSAPublicKey> raiz = leerRaiz(argumentos[2]);
        boolean instalada = false;
        if (raiz.esAceptado()) {
            AnclaClavesFirma ancla = new AnclaClavesFirma(Paths.get(argumentos[3]), UUID.fromString(argumentos[1]));
            byte[] nuevo = ArchivosClavesFirma.leer(argumentos[5], ArchivosClavesFirma.MAX_SOBRE);
            if ("-".equals(argumentos[4])) {
                instalada = ancla.inicializar(raiz.obtenerValor(), nuevo);
            } else {
                byte[] anterior = ArchivosClavesFirma.leer(argumentos[4], ArchivosClavesFirma.MAX_SOBRE);
                instalada = ancla.actualizar(raiz.obtenerValor(), anterior, nuevo);
            }
        }
        return instalada;
    }

    private static boolean comprobar(String[] argumentos) throws IOException, GeneralSecurityException {
        AnclaClavesFirma ancla = new AnclaClavesFirma(Paths.get(argumentos[3]), UUID.fromString(argumentos[1]));
        return RegistroClavesFirma.cargarDesdeArchivos(ancla, argumentos[2], argumentos[4]).esAceptado();
    }

    private static ResultadoOperacion<RSAPublicKey> leerRaiz(String nombre)
            throws IOException, GeneralSecurityException {
        return ClavePublicaFirma.interpretarClave(ArchivosClavesFirma.leer(nombre, MAX_SPKI));
    }

    private static void escribirNuevo(String nombre, byte[] contenido) throws IOException {
        Path archivo = Paths.get(nombre);
        if (!archivo.isAbsolute()) {
            throw new IOException("Se requiere una ruta local absoluta");
        }
        try (FileChannel destino = FileChannel.open(archivo, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer pendiente = ByteBuffer.wrap(contenido);
            while (pendiente.hasRemaining()) {
                destino.write(pendiente);
            }
            destino.force(true);
        }
    }

}
