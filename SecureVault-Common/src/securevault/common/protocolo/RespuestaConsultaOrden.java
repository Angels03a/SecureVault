package securevault.common.protocolo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenCanonica;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.dominio.RespaldoCanonico;

/** Carga JSON de consulta validado y correlacionado; los datos binarios son de propiedad exclusiva. */
public final class RespuestaConsultaOrden implements AutoCloseable {
    private final List<UUID> pagina;
    private final OrdenCanonica detalle;
    private final UUID orden;
    private final UUID respaldo;
    private final EstadoFirmaConsultada estadoFirma;
    private final byte[] firma;
    private final byte[] contenido;
    private boolean esCerrada;

    private RespuestaConsultaOrden(List<UUID> pagina, OrdenCanonica detalle, UUID orden, UUID respaldo,
            EstadoFirmaConsultada estadoFirma, byte[] firma, byte[] contenido) {
        this.pagina = pagina;
        this.detalle = detalle;
        this.orden = orden;
        this.respaldo = respaldo;
        this.estadoFirma = estadoFirma;
        this.firma = firma;
        this.contenido = contenido;
    }

    static ResultadoOperacion<RespuestaConsultaOrden> crearPagina(ConsultaOrden consulta, List<UUID> pagina) {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (consulta != null && consulta.obtenerCursor().esAceptado() && pagina != null
                && pagina.size() <= ConsultaOrden.MAX_ORDENES_PAGINA) {
            List<UUID> copia = new ArrayList<UUID>(pagina);
            if (esPaginaValida(consulta.obtenerCursor().obtenerValor(), copia)) {
                respuesta = ResultadoOperacion.aceptado(new RespuestaConsultaOrden(Collections.unmodifiableList(copia),
                        null, null, null, null, null, null));
            }
        }
        return respuesta;
    }

    private static boolean esPaginaValida(String cursor, List<UUID> pagina) {
        String anterior = cursor;
        boolean esValida = true;
        for (UUID identificador : pagina) {
            if (identificador == null || identificador.toString().compareTo(anterior) <= 0) {
                esValida = false;
            } else {
                anterior = identificador.toString();
            }
        }
        return esValida;
    }

    static ResultadoOperacion<RespuestaConsultaOrden> crearDetalle(OrdenCanonica detalle, byte[] firma,
            EstadoFirmaConsultada estado) {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (detalle != null && firma != null && firma.length >= 256 && firma.length <= 1024
                && estado != null && estado.permiteConsulta()) {
            respuesta = ResultadoOperacion.aceptado(new RespuestaConsultaOrden(null, detalle,
                    UUID.fromString(detalle.obtenerIdentificadorOrden()), null, estado, firma.clone(), null));
        }
        return respuesta;
    }

    static ResultadoOperacion<RespuestaConsultaOrden> crearDescarga(ConsultaOrden consulta, byte[] contenido,
            EstadoFirmaConsultada estado) {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (consulta != null && consulta.esDescarga() && contenido != null && contenido.length > 0
                && contenido.length <= RespaldoCanonico.MAX_BYTES && estado != null && estado.permiteConsulta()) {
            respuesta = ResultadoOperacion.aceptado(new RespuestaConsultaOrden(null, null,
                    consulta.obtenerOrden().obtenerValor(), consulta.obtenerRespaldo().obtenerValor(), estado,
                    null, contenido.clone()));
        }
        return respuesta;
    }

    public ResultadoOperacion<List<UUID>> obtenerPagina() {
        ResultadoOperacion<List<UUID>> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && pagina != null) {
            lectura = ResultadoOperacion.aceptado(pagina);
        }
        return lectura;
    }

    public ResultadoOperacion<OrdenCanonica> obtenerDetalle() {
        ResultadoOperacion<OrdenCanonica> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && detalle != null) {
            lectura = ResultadoOperacion.aceptado(detalle);
        }
        return lectura;
    }

    public ResultadoOperacion<UUID> obtenerIdentificadorOrden() {
        ResultadoOperacion<UUID> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && orden != null) {
            lectura = ResultadoOperacion.aceptado(orden);
        }
        return lectura;
    }

    public ResultadoOperacion<UUID> obtenerIdentificadorRespaldo() {
        ResultadoOperacion<UUID> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && respaldo != null) {
            lectura = ResultadoOperacion.aceptado(respaldo);
        }
        return lectura;
    }

    public ResultadoOperacion<EstadoFirmaConsultada> obtenerEstadoFirma() {
        ResultadoOperacion<EstadoFirmaConsultada> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && estadoFirma != null) {
            lectura = ResultadoOperacion.aceptado(estadoFirma);
        }
        return lectura;
    }

    public ResultadoOperacion<byte[]> copiarFirma() {
        return copiarBinario(firma);
    }

    /** El llamador limpia la copia y debe cotejarla con el descriptor firmado de la orden antes de mostrarla. */
    public ResultadoOperacion<byte[]> copiarContenido() {
        return copiarBinario(contenido);
    }

    private ResultadoOperacion<byte[]> copiarBinario(byte[] bytes) {
        ResultadoOperacion<byte[]> lectura = ResultadoOperacion.rechazado();
        if (!esCerrada && bytes != null) {
            lectura = ResultadoOperacion.aceptado(bytes.clone());
        }
        return lectura;
    }

    @Override
    public void close() {
        limpiar(firma);
        limpiar(contenido);
        esCerrada = true;
    }

    /** Interpreta solamente respuestas exitosas de consulta; no autoriza ni abre una ruta de red. */
    public static ResultadoOperacion<RespuestaConsultaOrden> interpretar(byte[] cuerpo, SolicitudTransporte solicitud) {
        ResultadoOperacion<RespuestaConsultaOrden> respuesta = ResultadoOperacion.rechazado();
        if (solicitud != null && solicitud.obtenerConsultaOrden().esAceptado() && cuerpo != null
                && cuerpo.length <= solicitud.obtenerLimiteRespuesta()) {
            ResultadoOperacion<char[]> lectura = DecodificadorUtf8.decodificar(cuerpo);
            if (lectura.esAceptado()) {
                char[] caracteres = lectura.obtenerValor();
                try {
                    respuesta = new AnalizadorJson(caracteres).interpretarRespuestaConsulta(solicitud);
                } finally {
                    Arrays.fill(caracteres, '\0');
                }
            }
        }
        return respuesta;
    }

    /** Cotejo local contra el descriptor firmado recuperado en el detalle de la misma orden. */
    public boolean coincideConDetalle(OrdenCanonica ordenVerificada) throws GeneralSecurityException {
        boolean coincide = false;
        if (!esCerrada && contenido != null && ordenVerificada != null
                && orden.toString().equals(ordenVerificada.obtenerIdentificadorOrden())) {
            for (RespaldoCanonico descriptor : ordenVerificada.obtenerRespaldos()) {
                if (respaldo.toString().equals(descriptor.obtenerIdentificador())) {
                    coincide = descriptor.coincideContenido(contenido);
                }
            }
        }
        return coincide;
    }

    public static byte[] codificarPagina(SolicitudTransporte solicitud, List<UUID> pagina) {
        ConsultaOrden consulta = exigirConsulta(solicitud);
        ResultadoOperacion<RespuestaConsultaOrden> validada = crearPagina(consulta, pagina);
        if (!validada.esAceptado()) {
            throw new IllegalArgumentException("Pagina de ordenes invalida");
        }
        StringBuilder cuerpo = new StringBuilder(RespuestaTransporte.crearInicio(solicitud)).append("\"orderIds\":[");
        try (RespuestaConsultaOrden respuesta = validada.obtenerValor()) {
            List<UUID> identificadores = respuesta.obtenerPagina().obtenerValor();
            for (int indice = 0; indice < identificadores.size(); indice++) {
                if (indice > 0) {
                    cuerpo.append(',');
                }
                cuerpo.append('"').append(identificadores.get(indice)).append('"');
            }
        }
        return cuerpo.append("]}}").toString().getBytes(StandardCharsets.US_ASCII);
    }

    /** Conserva ORDER-v1 exacto, sin volver a serializar el dominio en un segundo formato de negocio. */
    public static byte[] codificarDetalle(SolicitudTransporte solicitud, OrdenFirmada evidencia,
            EstadoFirmaConsultada estado) throws IOException, GeneralSecurityException {
        ConsultaOrden consulta = exigirEvidencia(solicitud, evidencia, estado);
        if (consulta.esDescarga()) {
            throw new IllegalArgumentException("La consulta requiere un respaldo individual");
        }
        byte[] canonica = evidencia.obtenerOrden().obtenerBytesCanonicos();
        byte[] firma = new byte[0];
        byte[] respuesta;
        try {
            firma = exigirBinario(evidencia.copiarFirma());
            if (canonica.length > OrdenCanonica.MAX_BYTES_CANONICOS) {
                throw new GeneralSecurityException("Orden canonica fuera del limite de consulta");
            }
            String prefijo = RespuestaTransporte.crearInicio(solicitud) + "\"orderId\":\""
                    + consulta.obtenerOrden().obtenerValor() + "\",\"orderCanonical\":\"";
            respuesta = codificarBloques(prefijo, canonica, "\",\"signature\":\"", firma, estado);
        } finally {
            limpiar(canonica);
            limpiar(firma);
        }
        return respuesta;
    }

    public static byte[] codificarDescarga(SolicitudTransporte solicitud, OrdenFirmada evidencia,
            EstadoFirmaConsultada estado) throws GeneralSecurityException {
        ConsultaOrden consulta = exigirEvidencia(solicitud, evidencia, estado);
        if (!consulta.esDescarga()) {
            throw new IllegalArgumentException("Identificador de respaldo requerido");
        }
        UUID respaldo = consulta.obtenerRespaldo().obtenerValor();
        byte[] contenido = exigirBinario(evidencia.copiarContenidoRespaldo(respaldo));
        byte[] respuesta;
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(contenido);
            String prefijo = RespuestaTransporte.crearInicio(solicitud) + "\"orderId\":\""
                    + consulta.obtenerOrden().obtenerValor() + "\",\"attachmentId\":\"" + respaldo
                    + "\",\"content\":\"";
            respuesta = codificarBloques(prefijo, contenido, "\",\"sha256\":\"", hash, estado);
        } finally {
            limpiar(contenido);
        }
        return respuesta;
    }

    private static ConsultaOrden exigirEvidencia(SolicitudTransporte solicitud, OrdenFirmada evidencia,
            EstadoFirmaConsultada estado) throws GeneralSecurityException {
        ConsultaOrden consulta = exigirConsulta(solicitud);
        if (evidencia == null || !evidencia.estaAbierta() || estado == null || !estado.permiteConsulta()
                || !consulta.obtenerOrden().esAceptado() || !consulta.obtenerOrden().obtenerValor().toString()
                        .equals(evidencia.obtenerOrden().obtenerIdentificadorOrden())) {
            throw new GeneralSecurityException("Evidencia de consulta invalida o ajena");
        }
        return consulta;
    }

    private static ConsultaOrden exigirConsulta(SolicitudTransporte solicitud) {
        if (solicitud == null || !solicitud.obtenerConsultaOrden().esAceptado()) {
            throw new IllegalArgumentException("Solicitud de consulta requerida");
        }
        return solicitud.obtenerConsultaOrden().obtenerValor();
    }

    private static byte[] exigirBinario(ResultadoOperacion<byte[]> lectura) throws GeneralSecurityException {
        if (!lectura.esAceptado()) {
            throw new GeneralSecurityException("Contenido de consulta no disponible");
        }
        return lectura.obtenerValor();
    }

    // Cinco parametros: dos campos binarios y sus delimitadores fijos, mas estado; evita String para Base64 sensible.
    private static byte[] codificarBloques(String prefijo, byte[] primero, String separador, byte[] segundo,
            EstadoFirmaConsultada estado) {
        byte[] primerBloque = Base64.getEncoder().encode(primero);
        byte[] segundoBloque = new byte[0];
        byte[] respuesta;
        try {
            segundoBloque = Base64.getEncoder().encode(segundo);
            byte[] sufijo = ("\",\"signatureStatus\":\"" + estado.name() + "\"}}")
                    .getBytes(StandardCharsets.US_ASCII);
            respuesta = concatenar(prefijo.getBytes(StandardCharsets.US_ASCII), primerBloque,
                    separador.getBytes(StandardCharsets.US_ASCII), segundoBloque, sufijo);
        } finally {
            limpiar(primerBloque);
            limpiar(segundoBloque);
        }
        return respuesta;
    }

    private static byte[] concatenar(byte[]... bloques) {
        int longitud = 0;
        for (byte[] bloque : bloques) {
            longitud += bloque.length;
        }
        byte[] respuesta = new byte[longitud];
        int posicion = 0;
        for (byte[] bloque : bloques) {
            System.arraycopy(bloque, 0, respuesta, posicion, bloque.length);
            posicion += bloque.length;
        }
        return respuesta;
    }

    static void limpiar(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
