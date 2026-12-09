package securevault.common.dominio;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import securevault.common.protocolo.ResultadoOperacion;

/** Representacion inmutable SV-ORDER-v1. La identidad y la clave deben autenticarse en Core. */
public final class OrdenCanonica {
    private final String identificador;
    private final String operador;
    private final String llaveOperador;
    private final Monto monto;
    private final String moneda;
    private final String beneficiario;
    private final String descripcion;
    private final List<RespaldoCanonico> respaldos;

    private OrdenCanonica(String identificador, String operador, String llaveOperador, Monto monto,
            String moneda, String beneficiario, String descripcion, List<RespaldoCanonico> respaldos) {
        this.identificador = identificador;
        this.operador = operador;
        this.llaveOperador = llaveOperador;
        this.monto = monto;
        this.moneda = moneda;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.respaldos = respaldos;
    }

    // La factoria conserva los campos independientes de ORDER-v1 sin agregar un DTO mutable artificial.
    public static ResultadoOperacion<OrdenCanonica> crear(String identificador, String operador,
            String llaveOperador, Monto monto, String moneda, String beneficiario, String descripcion,
            List<RespaldoCanonico> respaldos) {
        ResultadoOperacion<OrdenCanonica> orden = ResultadoOperacion.rechazado();
        if (CodificacionCanonica.esUuidCanonico(identificador) && CodificacionCanonica.esUuidCanonico(operador)
                && CodificacionCanonica.esIdentificadorClave(llaveOperador) && monto != null && "MXN".equals(moneda)
                && CodificacionCanonica.esTextoValido(beneficiario, 120)
                && CodificacionCanonica.esTextoValido(descripcion, 1024) && respaldos != null
                && respaldos.size() >= 1 && respaldos.size() <= 3) {
            List<RespaldoCanonico> copia = new ArrayList<RespaldoCanonico>(respaldos);
            if (sonRespaldosValidos(copia)) {
                orden = ResultadoOperacion.aceptado(new OrdenCanonica(identificador, operador, llaveOperador,
                        monto, moneda, beneficiario, descripcion, copia));
            }
        }
        return orden;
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

    public byte[] obtenerBytesCanonicos() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(bytes)) {
            CodificacionCanonica.escribirTexto(salida, "SV-ORDER-v1");
            CodificacionCanonica.escribirTexto(salida, identificador);
            CodificacionCanonica.escribirTexto(salida, operador);
            CodificacionCanonica.escribirTexto(salida, llaveOperador);
            CodificacionCanonica.escribirTexto(salida, monto.obtenerTextoCanonico());
            CodificacionCanonica.escribirTexto(salida, moneda);
            CodificacionCanonica.escribirTexto(salida, beneficiario);
            CodificacionCanonica.escribirTexto(salida, descripcion);
            salida.writeInt(respaldos.size());
            for (int posicion = 0; posicion < respaldos.size(); posicion++) {
                respaldos.get(posicion).escribir(salida, posicion);
            }
        }
        return bytes.toByteArray();
    }

    public byte[] obtenerHash() throws IOException, NoSuchAlgorithmException {
        byte[] bytes = obtenerBytesCanonicos();
        byte[] hash;
        try {
            hash = MessageDigest.getInstance("SHA-256").digest(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        return hash;
    }
}
