package securevault.common.dominio;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import securevault.common.protocolo.ResultadoOperacion;

/** Orden recibida y respaldos coherentes con sus hashes; aun no acredita autenticidad ni autorizacion. */
public final class OrdenFirmada implements AutoCloseable {
    private static final int MIN_BYTES_FIRMA = 256;
    private static final int MAX_BYTES_FIRMA = 1024;
    private static final String ETIQUETA_INTENCION = "SV-IDEMPOTENCY-v1";
    private static final String ACCION_CREACION = "CREATE_ORDER";
    private final OrdenCanonica orden;
    private final List<byte[]> contenidos;
    private final byte[] firma;
    private boolean esCerrada;

    private OrdenFirmada(OrdenCanonica orden, List<byte[]> contenidos, byte[] firma) {
        this.orden = orden;
        this.contenidos = contenidos;
        this.firma = firma;
    }

    /** Propiedad exclusiva por solicitud. El llamador no modifica las entradas mientras se copian. */
    public static ResultadoOperacion<OrdenFirmada> crear(OrdenCanonica orden, List<byte[]> contenidos,
            byte[] firma) throws NoSuchAlgorithmException {
        ResultadoOperacion<OrdenFirmada> solicitud = ResultadoOperacion.rechazado();
        if (esEstructuraValida(orden, contenidos, firma)) {
            List<byte[]> copias = new ArrayList<byte[]>();
            try {
                if (copiarRespaldos(orden, contenidos, copias)) {
                    solicitud = ResultadoOperacion.aceptado(new OrdenFirmada(orden, copias, firma.clone()));
                }
            } finally {
                if (!solicitud.esAceptado()) {
                    limpiarRespaldos(copias);
                }
            }
        }
        return solicitud;
    }

    private static boolean esEstructuraValida(OrdenCanonica orden, List<byte[]> contenidos, byte[] firma) {
        return orden != null && contenidos != null && contenidos.size() == orden.obtenerCantidadRespaldos()
                && firma != null && firma.length >= MIN_BYTES_FIRMA && firma.length <= MAX_BYTES_FIRMA;
    }

    private static boolean copiarRespaldos(OrdenCanonica orden, List<byte[]> contenidos, List<byte[]> copias)
            throws NoSuchAlgorithmException {
        boolean sonValidos = true;
        int posicion = 0;
        while (sonValidos && posicion < orden.obtenerCantidadRespaldos()) {
            byte[] contenido = contenidos.get(posicion);
            sonValidos = contenido != null && contenido.length > 0 && contenido.length <= RespaldoCanonico.MAX_BYTES;
            if (sonValidos) {
                byte[] copia = contenido.clone();
                copias.add(copia);
                sonValidos = orden.coincideContenidoRespaldo(posicion, copia);
            }
            posicion++;
        }
        return sonValidos;
    }

    public OrdenCanonica obtenerOrden() {
        return orden;
    }

    public boolean estaAbierta() {
        return !esCerrada;
    }

    public int obtenerCantidadRespaldos() {
        return orden.obtenerCantidadRespaldos();
    }

    /** El consumidor es responsable de limpiar la copia recibida. */
    public ResultadoOperacion<byte[]> copiarContenidoRespaldo(int posicion) {
        ResultadoOperacion<byte[]> contenido = ResultadoOperacion.rechazado();
        if (estaAbierta() && posicion >= 0 && posicion < contenidos.size()) {
            contenido = ResultadoOperacion.aceptado(contenidos.get(posicion).clone());
        }
        return contenido;
    }

    /** Seleccion por identidad dentro de esta orden; no busca archivos globales ni usa rutas. */
    public ResultadoOperacion<byte[]> copiarContenidoRespaldo(UUID identificador) {
        ResultadoOperacion<byte[]> contenido = ResultadoOperacion.rechazado();
        ResultadoOperacion<Integer> posicion = buscarPosicionRespaldo(identificador);
        if (posicion.esAceptado()) {
            contenido = copiarContenidoRespaldo(posicion.obtenerValor());
        }
        return contenido;
    }

    public boolean contieneRespaldo(UUID identificador) {
        return buscarPosicionRespaldo(identificador).esAceptado();
    }

    private ResultadoOperacion<Integer> buscarPosicionRespaldo(UUID identificador) {
        ResultadoOperacion<Integer> encontrada = ResultadoOperacion.rechazado();
        if (estaAbierta() && identificador != null) {
            List<RespaldoCanonico> respaldos = orden.obtenerRespaldos();
            int posicion = 0;
            while (!encontrada.esAceptado() && posicion < respaldos.size()) {
                if (identificador.toString().equals(respaldos.get(posicion).obtenerIdentificador())) {
                    encontrada = ResultadoOperacion.aceptado(posicion);
                }
                posicion++;
            }
        }
        return encontrada;
    }

    public ResultadoOperacion<byte[]> copiarFirma() {
        ResultadoOperacion<byte[]> copia = ResultadoOperacion.rechazado();
        if (estaAbierta()) {
            copia = ResultadoOperacion.aceptado(firma.clone());
        }
        return copia;
    }

    /** Digest candidato de la intencion; no incluye token, nonce, requestId ni version de registro de claves. */
    public ResultadoOperacion<byte[]> calcularDigestIntencion() throws IOException, NoSuchAlgorithmException {
        ResultadoOperacion<byte[]> digestIntencion = ResultadoOperacion.rechazado();
        if (estaAbierta()) {
            byte[] bytesCanonicos = orden.obtenerBytesCanonicos();
            try {
                MessageDigest calculador = MessageDigest.getInstance("SHA-256");
                actualizarBloque(calculador, ETIQUETA_INTENCION.getBytes(StandardCharsets.US_ASCII));
                actualizarBloque(calculador, ACCION_CREACION.getBytes(StandardCharsets.US_ASCII));
                actualizarBloque(calculador, bytesCanonicos);
                actualizarBloque(calculador, firma);
                calculador.update(orden.obtenerHashRespaldos());
                digestIntencion = ResultadoOperacion.aceptado(calculador.digest());
            } finally {
                Arrays.fill(bytesCanonicos, (byte) 0);
            }
        }
        return digestIntencion;
    }

    private static void actualizarBloque(MessageDigest calculador, byte[] contenido) {
        calculador.update(ByteBuffer.allocate(Integer.BYTES).putInt(contenido.length).array());
        calculador.update(contenido);
    }

    private static void limpiarRespaldos(List<byte[]> respaldos) {
        for (byte[] contenido : respaldos) {
            Arrays.fill(contenido, (byte) 0);
        }
        respaldos.clear();
    }

    @Override
    public void close() {
        limpiarRespaldos(contenidos);
        Arrays.fill(firma, (byte) 0);
        esCerrada = true;
    }
}
