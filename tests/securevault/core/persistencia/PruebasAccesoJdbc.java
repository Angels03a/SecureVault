package securevault.core.persistencia;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.CredencialLecturaUnica;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.DerivadorContrasenas;
import securevault.core.seguridad.RegistroIv;
import securevault.core.seguridad.VerificadorTotp;

/** Usa el operador de laboratorio ya enrolado. Todas las mutaciones se revierten. */
public final class PruebasAccesoJdbc {
    private static final String USUARIO_PRUEBA = "operador_prueba";
    private ConexionesMysql conexiones;
    private long instante;

    @Before
    public void preparar() {
        assertEquals("securevault_pruebas", System.getenv("SV_DB_SCHEMA"));
        assertEquals("sv_core_prueba", System.getenv("SV_DB_USER"));
        conexiones = ConexionesMysql.cargar();
        // Ventana futura ficticia, exclusivamente dentro de una transaccion revertida.
        instante = Instant.now().getEpochSecond() + 600;
    }

    @Test
    public void bloquearPorNombre_usuarioInexistenteOInvalido_rechaza() throws SQLException {
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                assertFalse(AccesoUsuarioJdbc.bloquearPorNombre(conexion, "' OR 1=1 --").esAceptado());
                assertFalse(AccesoUsuarioJdbc.bloquearPorNombre(conexion, UUID.randomUUID().toString()).esAceptado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void iniciarVerificacion_vigente_reutilizaYNoAmpliaVigencia() throws SQLException {
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                VerificacionMfaAcceso primera = acceso.iniciarVerificacion(instante).obtenerValor();
                VerificacionMfaAcceso segunda = acceso.iniciarVerificacion(instante + 1).obtenerValor();
                assertEquals(primera.obtenerIdentificador(), segunda.obtenerIdentificador());
                assertEquals(primera.obtenerVenceUtc(), segunda.obtenerVenceUtc());
                assertEquals(acceso.obtenerIdentificadorUsuario(), AccesoUsuarioJdbc.buscarUsuarioPorVerificacion(
                        conexion, primera.obtenerIdentificador()).obtenerValor());
                assertFalse(acceso.consultarVerificacion(primera.obtenerIdentificador(), instante + 90).esAceptado());
                assertNotEquals(primera.obtenerIdentificador(),
                        acceso.iniciarVerificacion(instante + 90).obtenerValor().obtenerIdentificador());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void registrarFalloContrasena_cincoFallos_impideCrearVerificacion() throws SQLException {
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                for (int intento = 0; intento < 5; intento++) {
                    assertTrue(acceso.registrarFalloContrasena(instante));
                }
                assertFalse(acceso.registrarFalloContrasena(instante));
                assertFalse(acceso.iniciarVerificacion(instante + 299).esAceptado());
                assertTrue(acceso.iniciarVerificacion(instante + 300).esAceptado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void registrarFalloMfa_variasVerificaciones_respetaCuotaGlobal() throws SQLException {
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                String primera = acceso.iniciarVerificacion(instante).obtenerValor().obtenerIdentificador();
                for (int intento = 0; intento < 3; intento++) {
                    assertTrue(acceso.registrarFalloMfa(primera, instante));
                }
                assertFalse(acceso.registrarFalloMfa(primera, instante));
                String segunda = acceso.iniciarVerificacion(instante + 1).obtenerValor().obtenerIdentificador();
                assertNotEquals(primera, segunda);
                assertTrue(acceso.registrarFalloMfa(segunda, instante + 1));
                assertTrue(acceso.registrarFalloMfa(segunda, instante + 1));
                assertFalse(acceso.registrarFalloMfa(segunda, instante + 1));
                assertFalse(acceso.iniciarVerificacion(instante + 2).esAceptado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void completarVerificacion_intervaloYaAceptado_rechazaEnOtraVerificacion() throws SQLException {
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                String primera = acceso.iniciarVerificacion(instante).obtenerValor().obtenerIdentificador();
                long intervalo = instante / VerificadorTotp.SEGUNDOS_INTERVALO;
                // Prueba exclusivamente la persistencia de un intervalo ficticio, no la autenticacion TOTP.
                assertTrue(acceso.completarVerificacion(primera, intervalo, instante));
                assertFalse(acceso.completarVerificacion(primera, intervalo, instante));
                String segunda = acceso.iniciarVerificacion(instante + 1).obtenerValor().obtenerIdentificador();
                assertFalse(acceso.completarVerificacion(segunda, intervalo, instante + 1));
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void completarVerificacion_rollback_restauraIntervaloYEliminaAltaTentativa() throws SQLException {
        UUID usuario;
        long intervaloAnterior;
        String identificador;
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                usuario = acceso.obtenerIdentificadorUsuario();
                intervaloAnterior = consultarIntervalo(conexion, usuario);
                identificador = acceso.iniciarVerificacion(instante).obtenerValor().obtenerIdentificador();
                assertTrue(acceso.completarVerificacion(identificador,
                        instante / VerificadorTotp.SEGUNDOS_INTERVALO, instante));
            } finally {
                conexion.rollback();
            }
        }
        try (Connection conexion = conexiones.abrir()) {
            conexion.setAutoCommit(false);
            try {
                assertEquals(intervaloAnterior, consultarIntervalo(conexion, usuario));
                assertFalse(AccesoUsuarioJdbc.buscarUsuarioPorVerificacion(conexion, identificador).esAceptado());
            } finally {
                conexion.rollback();
            }
        }
    }

    @Test
    public void verificarContrasena_incorrecta_rechazaYLimpia() throws SQLException, GeneralSecurityException {
        char[] contrasena = UUID.randomUUID().toString().toCharArray();
        try (Connection conexion = conexiones.abrir();
                CredencialLecturaUnica credencial = new CredencialLecturaUnica(contrasena)) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                assertFalse(acceso.verificarContrasena(credencial, new DerivadorContrasenas()));
                assertArrayEquals(new char[contrasena.length], contrasena);
                assertFalse(credencial.consumir().esAceptado());
            } finally {
                conexion.rollback();
            }
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    @Test
    public void verificarCodigoTotp_claveDistinta_rechazaYLimpia() throws SQLException, GeneralSecurityException {
        byte[] clave = new byte[32];
        new SecureRandom().nextBytes(clave);
        char[] codigo = {'0', '0', '0', '0', '0', '0'};
        try (Connection conexion = conexiones.abrir();
                CredencialLecturaUnica credencial = new CredencialLecturaUnica(codigo)) {
            conexion.setAutoCommit(false);
            try {
                AccesoUsuarioJdbc acceso = bloquearOperador(conexion);
                RegistroIv sinCifrado = new RegistroIv() {
                    @Override
                    public ResultadoOperacion.Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes,
                            byte[] iv) {
                        return ResultadoOperacion.Estado.RECHAZADO;
                    }
                };
                CifradoReposo cifrado = new CifradoReposo("clave-ficticia-distinta", clave, sinCifrado);
                assertEquals(ResultadoOperacion.Estado.FALLO_SEGURIDAD,
                        acceso.verificarCodigoTotp(credencial, cifrado, instante).obtenerEstado());
                assertArrayEquals(new char[codigo.length], codigo);
            } finally {
                conexion.rollback();
            }
        } finally {
            Arrays.fill(clave, (byte) 0);
            Arrays.fill(codigo, '\0');
        }
    }

    private AccesoUsuarioJdbc bloquearOperador(Connection conexion) throws SQLException {
        return AccesoUsuarioJdbc.bloquearPorNombre(conexion, USUARIO_PRUEBA).obtenerValor();
    }

    private long consultarIntervalo(Connection conexion, UUID usuario) throws SQLException {
        long intervalo;
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT ultimo_intervalo_totp_aceptado FROM usuarios WHERE id=?")) {
            consulta.setString(1, usuario.toString());
            try (ResultSet filas = consulta.executeQuery()) {
                assertTrue(filas.next());
                intervalo = filas.getLong(1);
                assertFalse(filas.wasNull());
            }
        }
        return intervalo;
    }
}
