package securevault.core.persistencia;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/** Escribe eventos y cabeza en la transaccion del llamador. No confirma ni repara la cadena. */
final class BitacoraSeguridadJdbc {
    private static final int BYTES_HASH = 32;
    private static final int EVENTOS_POR_PAGINA = 128;
    private final UUID identificadorInstalacion;
    private final AnclajeBitacora anclaje;

    BitacoraSeguridadJdbc(UUID identificadorInstalacion) {
        this(identificadorInstalacion, null);
    }

    BitacoraSeguridadJdbc(UUID identificadorInstalacion, AnclajeBitacora anclaje) {
        if (identificadorInstalacion == null) {
            throw new IllegalArgumentException("Identificador de instalacion requerido");
        }
        this.identificadorInstalacion = identificadorInstalacion;
        this.anclaje = anclaje;
    }

    void registrar(Connection conexion, EventoBitacora evento) throws SQLException, GeneralSecurityException {
        CabezaBitacora cabeza = obtenerCabezaVerificada(conexion);
        if (anclaje != null) {
            anclaje.exigirPrefijo(conexion, cabeza);
        }
        CabezaBitacora nueva = insertarEvento(conexion, evento, cabeza);
        actualizarCabeza(conexion, nueva);
    }

    CabezaBitacora obtenerCabezaVerificada(Connection conexion) throws SQLException, GeneralSecurityException {
        exigirTransaccion(conexion);
        CabezaBitacora cabeza = bloquearCabeza(conexion);
        verificarCadena(conexion, cabeza);
        return cabeza;
    }

    /** Solo despues de verificar la cadena con la cabeza bloqueada en la misma transaccion. */
    byte[] obtenerHashPrefijo(Connection conexion, long secuencia) throws SQLException, GeneralSecurityException {
        byte[] hash = new byte[BYTES_HASH];
        if (secuencia > 0) {
            try (PreparedStatement consulta = conexion.prepareStatement(
                    "SELECT hash_evento FROM bitacora_seguridad WHERE secuencia=?")) {
                consulta.setLong(1, secuencia);
                try (ResultSet filas = consulta.executeQuery()) {
                    if (!filas.next()) {
                        throw new GeneralSecurityException("Prefijo de bitacora ausente");
                    }
                    hash = filas.getBytes(1);
                }
            }
        }
        return hash;
    }

    private static void exigirTransaccion(Connection conexion) throws SQLException {
        // Las paginas deben observar la cabeza bloqueada, no una instantanea anterior al bloqueo.
        if (conexion.getAutoCommit() || conexion.getTransactionIsolation() != Connection.TRANSACTION_READ_COMMITTED) {
            throw new SQLException("La bitacora requiere transaccion READ COMMITTED");
        }
    }

    private static CabezaBitacora bloquearCabeza(Connection conexion)
            throws SQLException, GeneralSecurityException {
        CabezaBitacora cabeza;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT secuencia,hash_cabeza FROM cabeza_bitacora WHERE id=1 FOR UPDATE");
                ResultSet filas = consulta.executeQuery()) {
            if (!filas.next()) {
                throw new SQLException("Cabeza de bitacora ausente");
            }
            cabeza = new CabezaBitacora(filas.getLong(1), filas.getBytes(2));
        } catch (IllegalArgumentException excepcion) {
            throw new GeneralSecurityException("Cabeza almacenada invalida", excepcion);
        }
        return cabeza;
    }

    private void verificarCadena(Connection conexion, CabezaBitacora cabeza)
            throws SQLException, GeneralSecurityException {
        verificarAusenciaEventoGenesis(conexion);
        CabezaBitacora comprobada = new CabezaBitacora(0, new byte[BYTES_HASH]);
        boolean tieneEventos = true;
        while (tieneEventos) {
            CabezaBitacora pagina = verificarPagina(conexion, comprobada, cabeza);
            tieneEventos = pagina.secuencia > comprobada.secuencia;
            comprobada = pagina;
        }
        if (comprobada.secuencia != cabeza.secuencia || !MessageDigest.isEqual(comprobada.hash, cabeza.hash)) {
            throw new GeneralSecurityException("Cabeza de bitacora no corresponde a la cadena");
        }
    }

    private static void verificarAusenciaEventoGenesis(Connection conexion)
            throws SQLException, GeneralSecurityException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT secuencia FROM bitacora_seguridad WHERE secuencia=0");
                ResultSet filas = consulta.executeQuery()) {
            if (filas.next()) {
                throw new GeneralSecurityException("Evento de genesis inesperado");
            }
        }
    }

    private CabezaBitacora verificarPagina(Connection conexion, CabezaBitacora anterior, CabezaBitacora cabeza)
            throws SQLException, GeneralSecurityException {
        CabezaBitacora comprobada = anterior;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT secuencia,instante_utc,request_id,actor_id,rol,accion,orden_id,resultado,motivo,"
                + "digest_evidencia,hash_previo,hash_evento FROM bitacora_seguridad "
                + "WHERE secuencia>? ORDER BY secuencia LIMIT ?")) {
            consulta.setLong(1, anterior.secuencia);
            consulta.setInt(2, EVENTOS_POR_PAGINA);
            try (ResultSet filas = consulta.executeQuery()) {
                while (filas.next()) {
                    comprobada = comprobarEvento(filas, comprobada, cabeza);
                }
            }
        }
        return comprobada;
    }

    private CabezaBitacora comprobarEvento(ResultSet filas, CabezaBitacora anterior, CabezaBitacora cabeza)
            throws SQLException, GeneralSecurityException {
        long secuencia = filas.getLong("secuencia");
        byte[] hashPrevio = filas.getBytes("hash_previo");
        byte[] hashAlmacenado = filas.getBytes("hash_evento");
        if (secuencia != Math.addExact(anterior.secuencia, 1) || secuencia > cabeza.secuencia
                || !MessageDigest.isEqual(anterior.hash, hashPrevio)) {
            throw new GeneralSecurityException("Secuencia o enlace de bitacora invalido");
        }
        EventoBitacora evento = leerEvento(filas);
        byte[] hashCalculado = evento.calcularHash(identificadorInstalacion, secuencia, anterior.hash);
        if (!MessageDigest.isEqual(hashCalculado, hashAlmacenado)) {
            throw new GeneralSecurityException("Integridad de evento de bitacora invalida");
        }
        return new CabezaBitacora(secuencia, hashCalculado);
    }

    private static EventoBitacora leerEvento(ResultSet filas) throws SQLException, GeneralSecurityException {
        EventoBitacora evento;
        try {
            evento = new EventoBitacora(filas.getLong("instante_utc"), filas.getString("request_id"),
                    filas.getString("actor_id"), filas.getString("rol"), filas.getString("accion"),
                    filas.getString("orden_id"), filas.getString("resultado"), filas.getString("motivo"),
                    filas.getBytes("digest_evidencia"));
        } catch (IllegalArgumentException excepcion) {
            throw new GeneralSecurityException("Evento almacenado no canonico", excepcion);
        }
        return evento;
    }

    private CabezaBitacora insertarEvento(Connection conexion, EventoBitacora evento, CabezaBitacora anterior)
            throws SQLException, GeneralSecurityException {
        long secuencia = Math.addExact(anterior.secuencia, 1);
        byte[] hashEvento = evento.calcularHash(identificadorInstalacion, secuencia, anterior.hash);
        CabezaBitacora nueva = new CabezaBitacora(secuencia, hashEvento);
        try (PreparedStatement insercion = conexion.prepareStatement(
                "INSERT INTO bitacora_seguridad(secuencia,instante_utc,request_id,actor_id,rol,accion,orden_id,"
                + "resultado,motivo,digest_evidencia,hash_previo,hash_evento) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")) {
            insercion.setLong(1, nueva.secuencia);
            insercion.setLong(2, evento.obtenerInstanteUtc());
            insercion.setString(3, evento.obtenerIdentificadorSolicitud());
            insercion.setString(4, evento.obtenerIdentificadorActor());
            insercion.setString(5, evento.obtenerRol());
            insercion.setString(6, evento.obtenerAccion());
            insercion.setString(7, evento.obtenerIdentificadorOrden());
            insercion.setString(8, evento.obtenerResultado());
            insercion.setString(9, evento.obtenerMotivo());
            insercion.setBytes(10, evento.obtenerDigestEvidencia());
            insercion.setBytes(11, anterior.hash);
            insercion.setBytes(12, nueva.hash);
            exigirUnaFila(insercion.executeUpdate());
        }
        return nueva;
    }

    private static void actualizarCabeza(Connection conexion, CabezaBitacora cabeza) throws SQLException {
        try (PreparedStatement actualizacion = conexion.prepareStatement(
                "UPDATE cabeza_bitacora SET secuencia=?,hash_cabeza=? WHERE id=1")) {
            actualizacion.setLong(1, cabeza.secuencia);
            actualizacion.setBytes(2, cabeza.hash);
            exigirUnaFila(actualizacion.executeUpdate());
        }
    }

    private static void exigirUnaFila(int filas) throws SQLException {
        if (filas != 1) {
            throw new SQLException("Invariante de bitacora incumplida");
        }
    }

    static final class CabezaBitacora {
        private final long secuencia;
        private final byte[] hash;

        private CabezaBitacora(long secuencia, byte[] hash) {
            if (secuencia < 0 || hash == null || hash.length != BYTES_HASH) {
                throw new IllegalArgumentException("Cabeza de bitacora invalida");
            }
            this.secuencia = secuencia;
            this.hash = hash.clone();
        }

        long obtenerSecuencia() {
            return secuencia;
        }

        byte[] copiarHash() {
            return hash.clone();
        }
    }
}
