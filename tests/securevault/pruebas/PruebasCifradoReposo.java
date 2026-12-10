package securevault.pruebas;

import org.junit.Test;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertEquals;
import org.junit.Before;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.protocolo.ResultadoOperacion.Estado;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroIv;

public final class PruebasCifradoReposo {
    private static final UUID FILA = UUID.fromString("12345678-1234-1234-1234-123456789abc");
    private static final String IDENTIFICADOR_CLAVE_AES = "prueba-aes";
    private final byte[] clave = new byte[32]; // Vector ficticio, exclusivo de pruebas.
    private final byte[] claro = "Beneficiario ficticio".getBytes(StandardCharsets.UTF_8);
    private final Set<String> reservas = new HashSet<>();
    private final RegistroIv registro = new RegistroIv() {
        @Override
        public Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
            Estado estado = Estado.RECHAZADO;
            if (reservas.add(Base64.getEncoder().encodeToString(iv))) {
                estado = Estado.ACEPTADO;
            }
            return estado;
        }
    };
    private CifradoReposo cifrado;
    private byte[] sobre;

    @Before
    public void preparar() throws GeneralSecurityException {
        cifrado = new CifradoReposo(IDENTIFICADOR_CLAVE_AES, clave, registro);
        sobre = cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).obtenerValor();
    }

    @Test
    public void cifrar_contextoValido_recuperaOriginal()
            throws GeneralSecurityException {
        assertTrue("recupera los bytes originales",
                Arrays.equals(claro, cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).obtenerValor()));
        assertTrue("representacion cifrada", !Arrays.equals(claro, sobre));
        assertTrue("reserva previa", reservas.size() == 1);
        byte[] vacio = cifrado.cifrar(CampoCifrado.DESCRIPCION, FILA, new byte[0]).obtenerValor();
        assertTrue("texto vacio valido",
                cifrado.descifrar(CampoCifrado.DESCRIPCION, FILA, vacio).obtenerValor().length == 0);
    }

    @Test
    public void cifrar_decisionCanonica_respetaNuevoContexto() throws GeneralSecurityException {
        ResultadoOperacion<byte[]> cifrada = cifrado.cifrar(CampoCifrado.DECISION_CANONICA, FILA, claro);
        assertTrue(cifrada.esAceptado());
        comprobarAad(cifrada.obtenerValor(), "resoluciones_orden", "decision_canonica_cifrada");
    }

    @Test
    public void descifrar_decisionDeOtraOrden_rechaza() throws GeneralSecurityException {
        ResultadoOperacion<byte[]> cifrada = cifrado.cifrar(CampoCifrado.DECISION_CANONICA, FILA, claro);
        assertTrue(cifrada.esAceptado());
        UUID otraOrden = UUID.fromString("12345678-1234-1234-1234-123456789abd");
        assertTrue(!cifrado.descifrar(CampoCifrado.DECISION_CANONICA, otraOrden, cifrada.obtenerValor()).esAceptado());
    }

    @Test
    public void cifrar_mismoContenido_reservaIvDistinto()
            throws GeneralSecurityException {
        byte[] segundo = cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).obtenerValor();
        assertTrue("cifrado no determinista", !Arrays.equals(sobre, segundo));
        assertTrue("cada cifrado reserva IV", reservas.size() == 2);
    }

    @Test
    public void descifrar_contextoAjeno_rechaza()
            throws GeneralSecurityException {
        assertTrue("campo distinto", !cifrado.descifrar(CampoCifrado.MONTO, FILA, sobre).esAceptado());
        assertTrue("tabla distinta", !cifrado.descifrar(CampoCifrado.SEMILLA_TOTP, FILA, sobre).esAceptado());
        assertTrue("fila distinta",
                !cifrado.descifrar(CampoCifrado.BENEFICIARIO, UUID.randomUUID(), sobre).esAceptado());
        byte[] otraClave = clave.clone();
        otraClave[0] = 1;
        CifradoReposo distinto = new CifradoReposo(IDENTIFICADOR_CLAVE_AES, otraClave, registro);
        assertTrue("clave distinta", !distinto.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).esAceptado());
        CifradoReposo cifradoOtroIdentificador = new CifradoReposo("otra-key", clave, registro);
        assertTrue("KID distinto",
                !cifradoOtroIdentificador.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).esAceptado());
    }

    @Test
    public void descifrar_manipulacion_rechaza()
            throws GeneralSecurityException {
        int inicioIv = 8 + IDENTIFICADOR_CLAVE_AES.length();
        int[] posiciones = {0, 4, 8, inicioIv, inicioIv + 12, sobre.length - 1};
        for (int posicion : posiciones) {
            byte[] alterado = sobre.clone();
            alterado[posicion] ^= 1;
            assertTrue("alteracion en posicion " + posicion,
                    !cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, alterado).esAceptado());
        }
        assertTrue("truncamiento", !cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, new byte[5]).esAceptado());
    }

    @Test
    public void cifrar_reservaRechazada_noEntregaSobre() throws GeneralSecurityException {
        CifradoReposo rechazo = new CifradoReposo(IDENTIFICADOR_CLAVE_AES, clave, new RegistroIv() {
            @Override
            public Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
                return Estado.RECHAZADO;
            }
        });
        assertEquals(Estado.RECHAZADO, rechazo.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).obtenerEstado());
    }

    @Test
    public void cifrar_falloTecnicoReserva_noEntregaSobre() throws GeneralSecurityException {
        CifradoReposo fallo = new CifradoReposo(IDENTIFICADOR_CLAVE_AES, clave, new RegistroIv() {
            @Override
            public Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv) {
                return Estado.FALLO_TECNICO;
            }
        });
        ResultadoOperacion<byte[]> resultado = fallo.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro);
        assertEquals(Estado.FALLO_TECNICO, resultado.obtenerEstado());
        assertTrue(!resultado.esAceptado());
    }

    @Test
    public void cifrar_entradasInvalidas_rechaza() throws GeneralSecurityException {
        assertTrue("campo nulo", !cifrado.cifrar(null, FILA, claro).esAceptado());
        assertTrue("fila nula", !cifrado.cifrar(CampoCifrado.BENEFICIARIO, null, claro).esAceptado());
        assertTrue("contenido nulo", !cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, null).esAceptado());
        assertTrue("contenido excesivo",
                !cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, new byte[5 * 1024 * 1024 + 1]).esAceptado());
        assertTrue("sobre nulo", !cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, null).esAceptado());
    }

    @Test
    public void cifrar_contratoAad_coincideConJca() throws GeneralSecurityException {
        comprobarAad(sobre, "ordenes", "beneficiario_cifrado");
    }

    private void comprobarAad(byte[] sobreCifrado, String tabla, String columna) throws GeneralSecurityException {
        // Construccion independiente del AAD con los valores exactos del contrato 07.
        byte[][] campos = {"SV-ATREST-v1".getBytes(StandardCharsets.UTF_8),
            tabla.getBytes(StandardCharsets.UTF_8), FILA.toString().getBytes(StandardCharsets.UTF_8),
            columna.getBytes(StandardCharsets.UTF_8), IDENTIFICADOR_CLAVE_AES.getBytes(StandardCharsets.UTF_8),
            "1".getBytes(StandardCharsets.UTF_8)};
        ByteBuffer aad = ByteBuffer.allocate(256);
        for (byte[] campo : campos) {
            aad.putInt(campo.length).put(campo);
        }
        int inicioIv = 8 + IDENTIFICADOR_CLAVE_AES.length();
        byte[] iv = Arrays.copyOfRange(sobreCifrado, inicioIv, inicioIv + 12);
        Cipher jca = Cipher.getInstance("AES/GCM/NoPadding");
        jca.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clave, "AES"), new GCMParameterSpec(128, iv));
        jca.updateAAD(Arrays.copyOf(aad.array(), aad.position()));
        assertTrue("formato y AAD compatibles con JCA independiente",
                Arrays.equals(jca.doFinal(claro),
                        Arrays.copyOfRange(sobreCifrado, inicioIv + 12, sobreCifrado.length)));
    }

}
