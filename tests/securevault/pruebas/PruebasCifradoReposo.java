package securevault.pruebas;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Logger;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import securevault.core.seguridad.CampoCifrado;
import securevault.core.seguridad.CifradoReposo;
import securevault.core.seguridad.RegistroIv;

public final class PruebasCifradoReposo {
    private static final Logger REGISTRO = Logger.getLogger(PruebasCifradoReposo.class.getName());
    private static final UUID FILA = UUID.fromString("12345678-1234-1234-1234-123456789abc");
    private static final String KID = "prueba-aes";
    private final byte[] clave = new byte[32]; // Vector ficticio, exclusivo de pruebas.
    private final byte[] claro = "Beneficiario ficticio".getBytes(StandardCharsets.UTF_8);
    private final Set<String> reservas = new HashSet<>();
    private final RegistroIv registro = new RegistroIv() {
        @Override
        public boolean reservar(String kid, byte[] huella, byte[] iv) {
            return reservas.add(Base64.getEncoder().encodeToString(iv));
        }
    };
    private int aprobadas;

    public static void main(String[] args) throws GeneralSecurityException {
        new PruebasCifradoReposo().ejecutar();
    }

    private void ejecutar() throws GeneralSecurityException {
        CifradoReposo cifrado = new CifradoReposo(KID, clave, registro);
        byte[] sobre = cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).obtenerValor();
        cifrar_contextoValido_recuperaOriginal(cifrado, sobre);
        cifrar_mismoContenido_reservaIvDistinto(cifrado, sobre);
        descifrar_contextoAjeno_rechaza(cifrado, sobre);
        descifrar_manipulacion_rechaza(cifrado, sobre);
        cifrar_falloReserva_noEntregaSobre();
        cifrar_entradasInvalidas_rechaza(cifrado);
        cifrar_contratoAad_coincideConJca(sobre);
        REGISTRO.info("Pruebas AES-GCM aprobadas: " + aprobadas);
    }

    private void cifrar_contextoValido_recuperaOriginal(CifradoReposo cifrado, byte[] sobre)
            throws GeneralSecurityException {
        comprobar(Arrays.equals(claro, cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).obtenerValor()),
                "recupera los bytes originales");
        comprobar(!Arrays.equals(claro, sobre), "representacion cifrada");
        comprobar(reservas.size() == 1, "reserva previa");
        byte[] vacio = cifrado.cifrar(CampoCifrado.DESCRIPCION, FILA, new byte[0]).obtenerValor();
        comprobar(cifrado.descifrar(CampoCifrado.DESCRIPCION, FILA, vacio).obtenerValor().length == 0,
                "texto vacio valido");
    }

    private void cifrar_mismoContenido_reservaIvDistinto(CifradoReposo cifrado, byte[] sobre)
            throws GeneralSecurityException {
        byte[] segundo = cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).obtenerValor();
        comprobar(!Arrays.equals(sobre, segundo), "cifrado no determinista");
        comprobar(reservas.size() == 3, "cada cifrado reserva IV");
    }

    private void descifrar_contextoAjeno_rechaza(CifradoReposo cifrado, byte[] sobre)
            throws GeneralSecurityException {
        comprobar(!cifrado.descifrar(CampoCifrado.MONTO, FILA, sobre).esAceptado(), "campo distinto");
        comprobar(!cifrado.descifrar(CampoCifrado.SEMILLA_TOTP, FILA, sobre).esAceptado(), "tabla distinta");
        comprobar(!cifrado.descifrar(CampoCifrado.BENEFICIARIO, UUID.randomUUID(), sobre).esAceptado(),
                "fila distinta");
        byte[] otraClave = clave.clone();
        otraClave[0] = 1;
        CifradoReposo distinto = new CifradoReposo(KID, otraClave, registro);
        comprobar(!distinto.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).esAceptado(), "clave distinta");
        CifradoReposo otroKid = new CifradoReposo("otra-key", clave, registro);
        comprobar(!otroKid.descifrar(CampoCifrado.BENEFICIARIO, FILA, sobre).esAceptado(), "KID distinto");
    }

    private void descifrar_manipulacion_rechaza(CifradoReposo cifrado, byte[] sobre)
            throws GeneralSecurityException {
        int inicioIv = 8 + KID.length();
        int[] posiciones = {0, 4, 8, inicioIv, inicioIv + 12, sobre.length - 1};
        for (int posicion : posiciones) {
            byte[] alterado = sobre.clone();
            alterado[posicion] ^= 1;
            comprobar(!cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, alterado).esAceptado(),
                    "alteracion en posicion " + posicion);
        }
        comprobar(!cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, new byte[5]).esAceptado(), "truncamiento");
    }

    private void cifrar_falloReserva_noEntregaSobre() throws GeneralSecurityException {
        CifradoReposo rechazo = new CifradoReposo(KID, clave, new RegistroIv() {
            @Override
            public boolean reservar(String kid, byte[] huella, byte[] iv) {
                return false;
            }
        });
        comprobar(!rechazo.cifrar(CampoCifrado.BENEFICIARIO, FILA, claro).esAceptado(), "reserva rechazada");
    }

    private void cifrar_entradasInvalidas_rechaza(CifradoReposo cifrado) throws GeneralSecurityException {
        comprobar(!cifrado.cifrar(null, FILA, claro).esAceptado(), "campo nulo");
        comprobar(!cifrado.cifrar(CampoCifrado.BENEFICIARIO, null, claro).esAceptado(), "fila nula");
        comprobar(!cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, null).esAceptado(), "contenido nulo");
        comprobar(!cifrado.cifrar(CampoCifrado.BENEFICIARIO, FILA, new byte[5 * 1024 * 1024 + 1]).esAceptado(),
                "contenido excesivo");
        comprobar(!cifrado.descifrar(CampoCifrado.BENEFICIARIO, FILA, null).esAceptado(), "sobre nulo");
    }

    private void cifrar_contratoAad_coincideConJca(byte[] sobre) throws GeneralSecurityException {
        // Construccion independiente del AAD con los valores exactos del contrato 07.
        byte[][] campos = {"SV-ATREST-v1".getBytes(StandardCharsets.UTF_8),
            "ordenes".getBytes(StandardCharsets.UTF_8), FILA.toString().getBytes(StandardCharsets.UTF_8),
            "beneficiario_cifrado".getBytes(StandardCharsets.UTF_8), KID.getBytes(StandardCharsets.UTF_8),
            "1".getBytes(StandardCharsets.UTF_8)};
        ByteBuffer aad = ByteBuffer.allocate(256);
        for (byte[] campo : campos) {
            aad.putInt(campo.length).put(campo);
        }
        int inicioIv = 8 + KID.length();
        byte[] iv = Arrays.copyOfRange(sobre, inicioIv, inicioIv + 12);
        Cipher jca = Cipher.getInstance("AES/GCM/NoPadding");
        jca.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(clave, "AES"), new GCMParameterSpec(128, iv));
        jca.updateAAD(Arrays.copyOf(aad.array(), aad.position()));
        comprobar(Arrays.equals(jca.doFinal(claro), Arrays.copyOfRange(sobre, inicioIv + 12, sobre.length)),
                "formato y AAD compatibles con JCA independiente");
    }

    private void comprobar(boolean condicion, String nombre) {
        if (!condicion) {
            throw new AssertionError(nombre);
        }
        aprobadas++;
    }
}
