package securevault.core.persistencia;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.util.concurrent.TimeUnit;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import securevault.common.dominio.DecisionCanonica;
import securevault.common.dominio.DecisionFirmada;
import securevault.common.dominio.EstadoFirmaConsultada;
import securevault.common.dominio.OrdenFirmada;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroClavesFirma;
import securevault.core.seguridad.VerificadorOrdenFirmada;

/** Solo lecturas consistentes bajo el bloqueo de cabeza; no adquiere bloqueos financieros. */
final class VerificadorEvidenciaAuditoria {
    private static final int ORDENES_POR_PAGINA = 25;
    private static final long PRESUPUESTO_NANOS = TimeUnit.SECONDS.toNanos(9);
    private final RepositorioOrdenesJdbc ordenes;
    private final CifradoReposo cifrado;
    private final RegistroClavesFirma registro;
    private final VerificadorOrdenFirmada verificador;

    VerificadorEvidenciaAuditoria(RepositorioOrdenesJdbc ordenes, CifradoReposo cifrado,
            RegistroClavesFirma registro, Clock reloj) {
        this.ordenes = ordenes;
        this.cifrado = cifrado;
        this.registro = registro;
        verificador = new VerificadorOrdenFirmada(registro, reloj);
    }

    EstadoFirmaConsultada verificar(Connection conexion, long inicio)
            throws SQLException, IOException, GeneralSecurityException {
        exigirCorrespondenciaEventos(conexion, inicio);
        EstadoFirmaConsultada estado = EstadoFirmaConsultada.VALIDA_MATEMATICAMENTE;
        String cursor = "";
        boolean hayOrdenes = true;
        RepositorioResolucionesJdbc resoluciones = new RepositorioResolucionesJdbc(conexion, cifrado);
        while (hayOrdenes) {
            comprobarPlazo(inicio);
            String anterior = cursor;
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT o.id,o.estado,o.version,o.creada_utc,r.resuelta_utc,"
                    + "(SELECT b.instante_utc FROM bitacora_seguridad b WHERE b.orden_id=o.id "
                    + "AND b.accion='CREATE_ORDER' AND b.resultado='OK' ORDER BY b.secuencia LIMIT 1) "
                    + "AS registrada_utc FROM ordenes o LEFT JOIN resoluciones_orden r ON r.orden_id=o.id "
                    + "WHERE o.id>? ORDER BY o.id LIMIT ?")) {
                consulta.setQueryTimeout(5);
                consulta.setString(1, cursor);
                consulta.setInt(2, ORDENES_POR_PAGINA);
                try (ResultSet filas = consulta.executeQuery()) {
                    while (filas.next()) {
                        comprobarPlazo(inicio);
                        cursor = filas.getString("id");
                        estado = combinar(estado, verificarOrden(conexion, resoluciones, filas));
                    }
                }
            }
            hayOrdenes = !anterior.equals(cursor);
        }
        comprobarPlazo(inicio);
        if (!registro.sigueInstalado()) {
            throw new GeneralSecurityException("Registro de claves cambio durante la auditoria");
        }
        return estado;
    }

    private static void comprobarPlazo(long inicio) throws SQLTimeoutException {
        if (System.nanoTime() - inicio >= PRESUPUESTO_NANOS) {
            throw new SQLTimeoutException("Auditoria excedio el presupuesto de procesamiento", "HYT00");
        }
    }

    private EstadoFirmaConsultada verificarOrden(Connection conexion, RepositorioResolucionesJdbc resoluciones,
            ResultSet fila) throws SQLException, IOException, GeneralSecurityException {
        String identificador = fila.getString("id");
        if (!identificador.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new GeneralSecurityException("Identificador de orden no canonico");
        }
        UUID orden = UUID.fromString(identificador);
        RepositorioResolucionesJdbc.OrdenBloqueada estado = new RepositorioResolucionesJdbc.OrdenBloqueada(
                fila.getString("estado"), fila.getLong("version"));
        ResultadoOperacion<OrdenFirmada> recuperada = ordenes.recuperarParaAuditoria(conexion, orden);
        if (!recuperada.esAceptado()) {
            throw new GeneralSecurityException("Orden de auditoria ausente");
        }
        EstadoFirmaConsultada firma;
        try (OrdenFirmada original = recuperada.obtenerValor()) {
            firma = verificador.verificarAuditoria(original, obtenerInstanteCreacion(fila));
            if (estado.esPendiente()) {
                resoluciones.exigirSinResolucionPrevia(orden);
            } else {
                DecisionFirmada decision = resoluciones.recuperarParaAuditoria(orden);
                firma = combinar(firma, verificarResolucion(original, decision, fila.getLong("resuelta_utc")));
            }
        }
        return firma;
    }

    private static long obtenerInstanteCreacion(ResultSet fila) throws SQLException, GeneralSecurityException {
        long registrada = fila.getLong("registrada_utc");
        if (fila.wasNull() || fila.getLong("creada_utc") <= 0 || fila.getLong("creada_utc") > registrada) {
            throw new GeneralSecurityException("Fecha de creacion no corresponde al evento confirmado");
        }
        // El evento verificado fija la referencia historica; la columna de orden no esta firmada.
        return registrada;
    }

    private EstadoFirmaConsultada verificarResolucion(OrdenFirmada orden, DecisionFirmada evidencia, long instante)
            throws IOException, GeneralSecurityException {
        DecisionCanonica decision = evidencia.obtenerDecision();
        byte[] firmaOriginal = orden.copiarFirma().obtenerValor();
        try {
            if (orden.obtenerOrden().obtenerIdentificadorOperador().equals(decision.obtenerIdentificadorSupervisor())
                    || !decision.coincideEvidencia(orden.obtenerOrden().obtenerHash(), firmaOriginal)) {
                throw new GeneralSecurityException("Decision ajena a la evidencia original o autoaprobacion");
            }
        } finally {
            Arrays.fill(firmaOriginal, (byte) 0);
        }
        ResultadoOperacion<ClavePublicaFirma> clave = registro.buscarHistorica(
                UUID.fromString(decision.obtenerIdentificadorSupervisor()),
                decision.obtenerIdentificadorClaveSupervisor());
        EstadoFirmaConsultada firma = EstadoFirmaConsultada.INDETERMINADA;
        if (clave.esAceptado()) {
            firma = EstadoFirmaConsultada.INVALIDA;
            if (FirmaDigital.verificar(clave.obtenerValor().obtenerClave(), decision.obtenerBytesCanonicos(),
                    evidencia.copiarFirma())) {
                firma = VerificadorOrdenFirmada.evaluarVigenciaHistorica(clave.obtenerValor(), instante);
            }
        }
        return firma;
    }

    private static EstadoFirmaConsultada combinar(EstadoFirmaConsultada anterior, EstadoFirmaConsultada nueva)
            throws GeneralSecurityException {
        if (nueva == EstadoFirmaConsultada.INVALIDA) {
            throw new GeneralSecurityException("Firma financiera matematicamente invalida");
        }
        EstadoFirmaConsultada estado = anterior;
        if (nueva == EstadoFirmaConsultada.INDETERMINADA) {
            estado = nueva;
        }
        return estado;
    }

    /** Cada exito debe corresponder a su intencion autenticada y viceversa, incluidos los reintentos. */
    private static void exigirCorrespondenciaEventos(Connection conexion, long inicio)
            throws SQLException, GeneralSecurityException {
        exigirSinFilas(conexion, inicio, "SELECT b.secuencia FROM bitacora_seguridad b "
                + "LEFT JOIN idempotencia_financiera i "
                + "ON i.accion=b.accion AND i.actor_id=b.actor_id AND i.request_id=b.request_id "
                + "AND i.orden_id=b.orden_id AND i.digest_intencion=b.digest_evidencia "
                + "WHERE b.accion IN ('CREATE_ORDER','RESOLVE_ORDER') AND b.resultado='OK' AND (i.orden_id IS NULL "
                + "OR NOT ((b.accion='CREATE_ORDER' AND (b.rol<=>'OPERADOR') AND b.motivo='INTENCION_CONFIRMADA') "
                + "OR (b.accion='RESOLVE_ORDER' AND (b.rol<=>'SUPERVISOR') "
                + "AND b.motivo IN ('ORDEN_RESUELTA','INTENCION_RECONCILIADA')))) LIMIT 1");
        exigirSinFilas(conexion, inicio, "SELECT i.orden_id FROM idempotencia_financiera i LEFT JOIN ordenes o "
                + "ON o.id=i.orden_id WHERE o.id IS NULL OR i.accion NOT IN ('CREATE_ORDER','RESOLVE_ORDER') LIMIT 1");
        exigirSinFilas(conexion, inicio, "SELECT r.orden_id FROM resoluciones_orden r LEFT JOIN ordenes o "
                + "ON o.id=r.orden_id WHERE o.id IS NULL LIMIT 1");
        exigirSinFilas(conexion, inicio, "SELECT r.orden_id FROM respaldos r LEFT JOIN ordenes o "
                + "ON o.id=r.orden_id WHERE o.id IS NULL LIMIT 1");
        exigirSinFilas(conexion, inicio, "SELECT i.orden_id FROM idempotencia_financiera i WHERE NOT EXISTS "
                + "(SELECT 1 FROM bitacora_seguridad b WHERE b.accion=i.accion AND b.actor_id=i.actor_id "
                + "AND b.request_id=i.request_id AND b.orden_id=i.orden_id AND b.digest_evidencia=i.digest_intencion "
                + "AND b.resultado='OK') LIMIT 1");
    }

    private static void exigirSinFilas(Connection conexion, long inicio, String sentencia)
            throws SQLException, GeneralSecurityException {
        comprobarPlazo(inicio);
        try (PreparedStatement consulta = conexion.prepareStatement(sentencia)) {
            consulta.setQueryTimeout(5);
            try (ResultSet filas = consulta.executeQuery()) {
                if (filas.next()) {
                    throw new GeneralSecurityException("Evento financiero e idempotencia no corresponden");
                }
            }
        }
        comprobarPlazo(inicio);
    }
}
