package securevault.common.seguridad;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import securevault.common.protocolo.ResultadoOperacion;

/** Formato SV-KEYS-v1. Los enteros son big endian; la firma cubre los bytes completos. */
public final class ManifiestoClavesFirma {
    private static final byte[] ETIQUETA = "SV-KEYS-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_ENTRADAS = 1024;
    public static final int MAX_BYTES_MANIFIESTO = 3 * 1024 * 1024;
    private static final int BYTES_HUELLA = 32;
    private final UUID instalacion;
    private final long version;
    private final List<ClavePublicaFirma> claves;

    private ManifiestoClavesFirma(UUID instalacion, long version, List<ClavePublicaFirma> claves) {
        this.instalacion = instalacion;
        this.version = version;
        this.claves = Collections.unmodifiableList(new ArrayList<ClavePublicaFirma>(claves));
    }

    public static ResultadoOperacion<ManifiestoClavesFirma> crear(UUID instalacion, long version,
            List<ClavePublicaFirma> claves) {
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (instalacion != null && version > 0 && claves != null && claves.size() <= MAX_ENTRADAS) {
            List<ClavePublicaFirma> copia = new ArrayList<ClavePublicaFirma>(claves);
            if (copia.size() <= MAX_ENTRADAS && sonClavesUnicas(copia)) {
                Collections.sort(copia, new Comparator<ClavePublicaFirma>() {
                    @Override
                    public int compare(ClavePublicaFirma primera, ClavePublicaFirma segunda) {
                        int orden = primera.obtenerUsuario().toString().compareTo(segunda.obtenerUsuario().toString());
                        if (orden == 0) {
                            orden = primera.obtenerIdentificadorClave().compareTo(segunda.obtenerIdentificadorClave());
                        }
                        return orden;
                    }
                });
                resultado = ResultadoOperacion.aceptado(new ManifiestoClavesFirma(instalacion, version, copia));
            }
        }
        return resultado;
    }

    private static boolean sonClavesUnicas(List<ClavePublicaFirma> claves) {
        Set<String> identidades = new HashSet<String>();
        Set<BigInteger> modulos = new HashSet<BigInteger>();
        boolean sonUnicas = true;
        for (ClavePublicaFirma clave : claves) {
            if (clave == null) {
                sonUnicas = false;
            } else {
                String identidad = clave.obtenerUsuario().toString() + ":" + clave.obtenerIdentificadorClave();
                if (!identidades.add(identidad) || !modulos.add(clave.obtenerClave().getModulus())) {
                    sonUnicas = false;
                }
            }
        }
        return sonUnicas;
    }

    public byte[] obtenerBytesCanonicos() throws IOException {
        ByteArrayOutputStream contenido = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(contenido)) {
            salida.write(ETIQUETA);
            escribirUuid(salida, instalacion);
            salida.writeLong(version);
            salida.writeInt(claves.size());
            for (ClavePublicaFirma clave : claves) {
                escribirClave(salida, clave);
            }
        }
        return contenido.toByteArray();
    }

    private static void escribirClave(DataOutputStream salida, ClavePublicaFirma clave) throws IOException {
        escribirUuid(salida, clave.obtenerUsuario());
        escribirBloque(salida, clave.obtenerIdentificadorClave().getBytes(StandardCharsets.US_ASCII));
        escribirBloque(salida, clave.obtenerClave().getEncoded());
        salida.write(clave.obtenerHuella());
        salida.writeLong(clave.obtenerVigenteDesde());
        salida.writeLong(clave.obtenerVigenteHasta());
        salida.writeLong(clave.obtenerRevocadaDesde());
    }

    static void escribirUuid(DataOutputStream salida, UUID identificador) throws IOException {
        salida.writeLong(identificador.getMostSignificantBits());
        salida.writeLong(identificador.getLeastSignificantBits());
    }

    static void escribirBloque(DataOutputStream salida, byte[] bloque) throws IOException {
        salida.writeInt(bloque.length);
        salida.write(bloque);
    }

    public static ResultadoOperacion<ManifiestoClavesFirma> interpretar(byte[] contenido)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (contenido != null && contenido.length <= MAX_BYTES_MANIFIESTO) {
            byte[] copia = contenido.clone();
            try (DataInputStream entrada = new DataInputStream(new ByteArrayInputStream(copia))) {
                byte[] etiqueta = new byte[ETIQUETA.length];
                entrada.readFully(etiqueta);
                if (Arrays.equals(etiqueta, ETIQUETA)) {
                    resultado = leerManifiesto(entrada, copia);
                }
            } catch (EOFException excepcion) {
                // Entrada truncada o longitud fuera del formato.
                resultado = ResultadoOperacion.rechazado();
            }
        }
        return resultado;
    }

    private static ResultadoOperacion<ManifiestoClavesFirma> leerManifiesto(DataInputStream entrada, byte[] original)
            throws IOException, GeneralSecurityException {
        UUID instalacion = leerUuid(entrada);
        long version = entrada.readLong();
        int cantidad = entrada.readInt();
        ResultadoOperacion<ManifiestoClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (cantidad >= 0 && cantidad <= MAX_ENTRADAS) {
            ResultadoOperacion<List<ClavePublicaFirma>> claves = leerClaves(entrada, cantidad);
            if (claves.esAceptado() && entrada.read() == -1) {
                ResultadoOperacion<ManifiestoClavesFirma> candidato = crear(instalacion, version,
                        claves.obtenerValor());
                if (candidato.esAceptado()
                        && Arrays.equals(original, candidato.obtenerValor().obtenerBytesCanonicos())) {
                    resultado = candidato;
                }
            }
        }
        return resultado;
    }

    private static ResultadoOperacion<List<ClavePublicaFirma>> leerClaves(DataInputStream entrada, int cantidad)
            throws IOException, GeneralSecurityException {
        List<ClavePublicaFirma> claves = new ArrayList<ClavePublicaFirma>();
        boolean sonValidas = true;
        while (sonValidas && claves.size() < cantidad) {
            ResultadoOperacion<ClavePublicaFirma> clave = leerClave(entrada);
            sonValidas = clave.esAceptado();
            if (sonValidas) {
                claves.add(clave.obtenerValor());
            }
        }
        ResultadoOperacion<List<ClavePublicaFirma>> resultado = ResultadoOperacion.rechazado();
        if (sonValidas) {
            resultado = ResultadoOperacion.aceptado(claves);
        }
        return resultado;
    }

    private static ResultadoOperacion<ClavePublicaFirma> leerClave(DataInputStream entrada)
            throws IOException, GeneralSecurityException {
        UUID usuario = leerUuid(entrada);
        ResultadoOperacion<byte[]> identificador = leerBloque(entrada, 64);
        ResultadoOperacion<ClavePublicaFirma> clave = ResultadoOperacion.rechazado();
        if (identificador.esAceptado()) {
            ResultadoOperacion<byte[]> spki = leerBloque(entrada, ClavePublicaFirma.MAX_BYTES_SPKI);
            if (spki.esAceptado()) {
                clave = leerMetadatos(entrada, usuario, identificador.obtenerValor(), spki.obtenerValor());
            }
        }
        return clave;
    }

    // Cuatro parametros: lector posicionado y tres campos leidos; no se crea un modelo parcial invalido.
    private static ResultadoOperacion<ClavePublicaFirma> leerMetadatos(DataInputStream entrada, UUID usuario,
            byte[] identificador, byte[] spki) throws IOException, GeneralSecurityException {
        byte[] huella = new byte[BYTES_HUELLA];
        entrada.readFully(huella);
        ResultadoOperacion<ClavePublicaFirma> clave = ClavePublicaFirma.crear(usuario,
                new String(identificador, StandardCharsets.US_ASCII), spki,
                entrada.readLong(), entrada.readLong(), entrada.readLong());
        if (clave.esAceptado() && !MessageDigest.isEqual(huella, clave.obtenerValor().obtenerHuella())) {
            clave = ResultadoOperacion.rechazado();
        }
        return clave;
    }

    private static UUID leerUuid(DataInputStream entrada) throws IOException {
        return new UUID(entrada.readLong(), entrada.readLong());
    }

    private static ResultadoOperacion<byte[]> leerBloque(DataInputStream entrada, int maximo) throws IOException {
        int longitud = entrada.readInt();
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        if (longitud > 0 && longitud <= maximo) {
            byte[] bloque = new byte[longitud];
            entrada.readFully(bloque);
            resultado = ResultadoOperacion.aceptado(bloque);
        }
        return resultado;
    }

    /** Sobre: longitud de manifiesto, manifiesto, longitud de firma y firma RSA. */
    public ResultadoOperacion<byte[]> crearSobre(byte[] firma) throws IOException {
        ResultadoOperacion<byte[]> resultado = ResultadoOperacion.rechazado();
        if (firma != null && firma.length >= 256 && firma.length <= 1024) {
            ByteArrayOutputStream contenido = new ByteArrayOutputStream();
            try (DataOutputStream salida = new DataOutputStream(contenido)) {
                escribirBloque(salida, obtenerBytesCanonicos());
                escribirBloque(salida, firma);
            }
            resultado = ResultadoOperacion.aceptado(contenido.toByteArray());
        }
        return resultado;
    }

    public UUID obtenerInstalacion() {
        return instalacion;
    }

    public long obtenerVersion() {
        return version;
    }

    public List<ClavePublicaFirma> obtenerClaves() {
        return claves;
    }

    public ResultadoOperacion<ClavePublicaFirma> buscar(UUID usuario, String identificadorClave) {
        ResultadoOperacion<ClavePublicaFirma> resultado = ResultadoOperacion.rechazado();
        for (ClavePublicaFirma clave : claves) {
            if (clave.obtenerUsuario().equals(usuario)
                    && clave.obtenerIdentificadorClave().equals(identificadorClave)) {
                resultado = ResultadoOperacion.aceptado(clave);
            }
        }
        return resultado;
    }

    public boolean conservaHistoria(ManifiestoClavesFirma anterior) {
        boolean conserva = instalacion.equals(anterior.instalacion) && version > anterior.version;
        for (ClavePublicaFirma clave : anterior.claves) {
            ResultadoOperacion<ClavePublicaFirma> candidata = buscar(clave.obtenerUsuario(),
                    clave.obtenerIdentificadorClave());
            if (!candidata.esAceptado() || !candidata.obtenerValor().conservaHistoria(clave)) {
                conserva = false;
            }
        }
        return conserva;
    }
}
