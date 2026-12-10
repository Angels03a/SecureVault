package securevault.common.protocolo;

import java.util.Objects;
import java.util.UUID;

/** Carga JSON tipado de consulta; no contiene identidad, rol, rutas ni permisos del cliente. */
public final class ConsultaOrden {
    public static final int MAX_ORDENES_PAGINA = 25;
    private final AccionProtocolo accion;
    private final String cursor;
    private final UUID orden;
    private final UUID respaldo;

    private ConsultaOrden(AccionProtocolo accion, String cursor, UUID orden, UUID respaldo) {
        this.accion = accion;
        this.cursor = cursor;
        this.orden = orden;
        this.respaldo = respaldo;
    }

    public static ResultadoOperacion<ConsultaOrden> crearListado(String cursor) {
        ResultadoOperacion<ConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (cursor != null && (cursor.isEmpty() || esUuidCanonico(cursor))) {
            consulta = ResultadoOperacion.aceptado(new ConsultaOrden(AccionProtocolo.LIST_PENDING, cursor, null, null));
        }
        return consulta;
    }

    public static ResultadoOperacion<ConsultaOrden> crearDetalle(UUID orden) {
        ResultadoOperacion<ConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (orden != null) {
            consulta = ResultadoOperacion.aceptado(new ConsultaOrden(AccionProtocolo.GET_ORDER, null, orden, null));
        }
        return consulta;
    }

    public static ResultadoOperacion<ConsultaOrden> crearDescarga(UUID orden, UUID respaldo) {
        ResultadoOperacion<ConsultaOrden> consulta = ResultadoOperacion.rechazado();
        if (orden != null && respaldo != null) {
            consulta = ResultadoOperacion.aceptado(new ConsultaOrden(AccionProtocolo.GET_ORDER, null, orden, respaldo));
        }
        return consulta;
    }

    static boolean esUuidCanonico(String texto) {
        return texto != null && texto.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    public AccionProtocolo obtenerAccion() {
        return accion;
    }

    public ResultadoOperacion<String> obtenerCursor() {
        ResultadoOperacion<String> lectura = ResultadoOperacion.rechazado();
        if (cursor != null) {
            lectura = ResultadoOperacion.aceptado(cursor);
        }
        return lectura;
    }

    public ResultadoOperacion<UUID> obtenerOrden() {
        ResultadoOperacion<UUID> lectura = ResultadoOperacion.rechazado();
        if (orden != null) {
            lectura = ResultadoOperacion.aceptado(orden);
        }
        return lectura;
    }

    public ResultadoOperacion<UUID> obtenerRespaldo() {
        ResultadoOperacion<UUID> lectura = ResultadoOperacion.rechazado();
        if (respaldo != null) {
            lectura = ResultadoOperacion.aceptado(respaldo);
        }
        return lectura;
    }

    public boolean esDescarga() {
        return respaldo != null;
    }

    boolean coincideCon(ConsultaOrden otra) {
        return otra != null && accion == otra.accion && Objects.equals(cursor, otra.cursor)
                && Objects.equals(orden, otra.orden) && Objects.equals(respaldo, otra.respaldo);
    }

    String codificarCarga() {
        String cargaJson;
        if (accion == AccionProtocolo.LIST_PENDING) {
            cargaJson = "{\"cursor\":\"" + cursor + "\"}";
        } else if (esDescarga()) {
            cargaJson = "{\"orderId\":\"" + orden + "\",\"attachmentId\":\"" + respaldo + "\"}";
        } else {
            cargaJson = "{\"orderId\":\"" + orden + "\"}";
        }
        return cargaJson;
    }
}
