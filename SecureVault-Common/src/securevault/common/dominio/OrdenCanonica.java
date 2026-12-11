package securevault.common.dominio;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import securevault.common.protocolo.ResultadoOperacion;

/** Representacion inmutable SV-ORDER-v1. La identidad y la clave deben autenticarse en Core. */
public final class OrdenCanonica {
    public static final int MAX_BYTES_CANONICOS = 8192;
    private final String identificadorOrden;
    private final String identificadorOperador;
    private final String identificadorClaveOperador;
    private final Monto monto;
    private final String moneda;
    private final String beneficiario;
    private final String descripcion;
    private final List<RespaldoCanonico> respaldos;

    private OrdenCanonica(String identificadorOrden, String identificadorOperador,
            String identificadorClaveOperador, Monto monto,
            String moneda, String beneficiario, String descripcion, List<RespaldoCanonico> respaldos) {
        this.identificadorOrden = identificadorOrden;
        this.identificadorOperador = identificadorOperador;
        this.identificadorClaveOperador = identificadorClaveOperador;
        this.monto = monto;
        this.moneda = moneda;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.respaldos = respaldos;
    }

    // Excepcion de 8 parametros: campos independientes de ORDER-v1; no se duplica el modelo firmado.
    public static ResultadoOperacion<OrdenCanonica> crear(String identificadorOrden, String identificadorOperador,
            String identificadorClaveOperador, Monto monto, String moneda, String beneficiario, String descripcion,
            List<RespaldoCanonico> respaldos) {
        ResultadoOperacion<OrdenCanonica> orden = ResultadoOperacion.rechazado();
        if (esIdentidadValida(identificadorOrden, identificadorOperador, identificadorClaveOperador)
                && esMontoValido(monto, moneda)
                && esDatosDescriptivosValidos(beneficiario, descripcion) && respaldos != null
                && respaldos.size() >= 1 && respaldos.size() <= 3) {
            List<RespaldoCanonico> copia = new ArrayList<RespaldoCanonico>(respaldos);
            if (sonRespaldosValidos(copia)) {
                orden = ResultadoOperacion.aceptado(new OrdenCanonica(identificadorOrden, identificadorOperador,
                        identificadorClaveOperador, monto, moneda, beneficiario, descripcion, copia));
            }
        }
        return orden;
    }

    private static boolean esIdentidadValida(String identificadorOrden, String identificadorOperador,
            String identificadorClaveOperador) {
        return CodificacionCanonica.esUuidCanonico(identificadorOrden)
                && CodificacionCanonica.esUuidCanonico(identificadorOperador)
                && CodificacionCanonica.esIdentificadorClave(identificadorClaveOperador);
    }

    private static boolean esMontoValido(Monto monto, String moneda) {
        return monto != null && "MXN".equals(moneda);
    }

    private static boolean esDatosDescriptivosValidos(String beneficiario, String descripcion) {
        return esBeneficiarioValido(beneficiario) && esDescripcionValida(descripcion);
    }

    public static boolean esBeneficiarioValido(String beneficiario) {
        return CodificacionCanonica.esTextoValido(beneficiario, 120);
    }

    public static boolean esDescripcionValida(String descripcion) {
        return CodificacionCanonica.esTextoValido(descripcion, 1024);
    }

    private static boolean sonRespaldosValidos(List<RespaldoCanonico> respaldos) {
        boolean validos = respaldos.size() >= 1 && respaldos.size() <= 3;
        Set<String> identificadores = new HashSet<String>();
        for (RespaldoCanonico respaldo : respaldos) {
            if (respaldo == null || !identificadores.add(respaldo.obtenerIdentificador())) {
                validos = false;
            }
        }
        return validos;
    }

    /** Lee metadatos firmados del detalle; no acredita firma ni posesion del contenido de los respaldos. */
    public static ResultadoOperacion<OrdenCanonica> interpretar(byte[] contenido) {
        ResultadoOperacion<OrdenCanonica> orden = ResultadoOperacion.rechazado();
        if (contenido != null && contenido.length > 0 && contenido.length <= MAX_BYTES_CANONICOS) {
            orden = new LectorOrdenCanonica(contenido).interpretar();
        }
        return orden;
    }

    public byte[] obtenerBytesCanonicos() throws IOException {
        ByteArrayOutputStream bytesCanonicos = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(bytesCanonicos)) {
            CodificacionCanonica.escribirTexto(salida, "SV-ORDER-v1");
            CodificacionCanonica.escribirTexto(salida, identificadorOrden);
            CodificacionCanonica.escribirTexto(salida, identificadorOperador);
            CodificacionCanonica.escribirTexto(salida, identificadorClaveOperador);
            CodificacionCanonica.escribirTexto(salida, monto.obtenerTextoCanonico());
            CodificacionCanonica.escribirTexto(salida, moneda);
            CodificacionCanonica.escribirTexto(salida, beneficiario);
            CodificacionCanonica.escribirTexto(salida, descripcion);
            escribirRespaldos(salida);
        }
        return bytesCanonicos.toByteArray();
    }

    public String obtenerIdentificadorOrden() {
        return identificadorOrden;
    }

    public String obtenerMontoCanonico() {
        return monto.obtenerTextoCanonico();
    }

    public String obtenerMoneda() {
        return moneda;
    }

    public String obtenerBeneficiario() {
        return beneficiario;
    }

    public String obtenerDescripcion() {
        return descripcion;
    }

    /** Lista de descriptores inmutables; no expone la coleccion interna. */
    public List<RespaldoCanonico> obtenerRespaldos() {
        return Collections.unmodifiableList(new ArrayList<RespaldoCanonico>(respaldos));
    }

    public String obtenerIdentificadorOperador() {
        return identificadorOperador;
    }

    public String obtenerIdentificadorClaveOperador() {
        return identificadorClaveOperador;
    }

    int obtenerCantidadRespaldos() {
        return respaldos.size();
    }

    boolean coincideContenidoRespaldo(int posicion, byte[] contenido) throws NoSuchAlgorithmException {
        boolean coincide = false;
        if (posicion >= 0 && posicion < respaldos.size()) {
            coincide = respaldos.get(posicion).coincideContenido(contenido);
        }
        return coincide;
    }

    private void escribirRespaldos(DataOutputStream salida) throws IOException {
        salida.writeInt(respaldos.size());
        for (int posicion = 0; posicion < respaldos.size(); posicion++) {
            respaldos.get(posicion).escribir(salida, posicion);
        }
    }

    /** Hash del sufijo canonico de respaldos, incluida cantidad y posiciones. */
    byte[] obtenerHashRespaldos() throws IOException, NoSuchAlgorithmException {
        ByteArrayOutputStream bytesRespaldos = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(bytesRespaldos)) {
            escribirRespaldos(salida);
        }
        byte[] manifiestoRespaldos = bytesRespaldos.toByteArray();
        byte[] hashRespaldos;
        try {
            hashRespaldos = MessageDigest.getInstance("SHA-256").digest(manifiestoRespaldos);
        } finally {
            Arrays.fill(manifiestoRespaldos, (byte) 0);
        }
        return hashRespaldos;
    }

    public byte[] obtenerHash() throws IOException, NoSuchAlgorithmException {
        byte[] bytesCanonicos = obtenerBytesCanonicos();
        byte[] hashOrden;
        try {
            hashOrden = MessageDigest.getInstance("SHA-256").digest(bytesCanonicos);
        } finally {
            Arrays.fill(bytesCanonicos, (byte) 0);
        }
        return hashOrden;
    }
}
