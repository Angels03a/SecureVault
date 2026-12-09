package securevault.pruebas;

import java.sql.SQLException;
import org.junit.Test;
import static org.junit.Assert.assertTrue;
import securevault.core.persistencia.ConexionesMysql;

public final class PruebasDiagnosticoJdbc {
    @Test
    public void describirFallo_autenticacion_rechazada() {
        assertTrue("autenticacion JDBC", "Autenticacion JDBC rechazada".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLInvalidAuthorizationSpecException("secreto de prueba"))));
    }

    @Test
    public void describirFallo_tiempoEspera_agotado() {
        assertTrue("timeout JDBC", "Tiempo de espera JDBC agotado".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLTimeoutException())));
    }

    @Test
    public void describirFallo_transaccion_revertida() {
        assertTrue("transaccion JDBC", "Transaccion JDBC revertida".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLTransactionRollbackException())));
    }

    @Test
    public void describirFallo_integridad_incumplida() {
        assertTrue("integridad JDBC", "Restriccion de integridad SQL incumplida".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLIntegrityConstraintViolationException())));
    }

    @Test
    public void describirFallo_sentencia_permisoInvalido() {
        assertTrue("permiso JDBC", "Sentencia SQL o permiso invalido".equals(ConexionesMysql.describirFallo(
                new java.sql.SQLSyntaxErrorException())));
    }

    @Test
    public void describirFallo_estadoConexion_noDisponible() {
        assertTrue("estado SQL de conexion",
                "Conexion JDBC no disponible o rechazada".equals(ConexionesMysql.describirFallo(
                new SQLException("secreto de prueba", "08001"))));
    }

    @Test
    public void describirFallo_falloInesperado_noExponeMensaje() {
        assertTrue("fallo JDBC inesperado sin mensaje sensible",
                "Fallo JDBC no clasificado".equals(ConexionesMysql.describirFallo(
                new SQLException("secreto de prueba"))));
    }

}
