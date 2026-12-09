package securevault.core.persistencia;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.UUID;

/** Formato canonico de la cadena SV-LOG-v1; los campos opcionales tienen presencia explicita. */
final class EventoBitacora {
    private static final String DOMINIO = "SV-LOG-v1";
    private static final int BYTES_HASH = 32;
    private final long instanteUtc;
    private final String identificadorSolicitud;
    private final String identificadorActor;
    private final String rol;
    private final String accion;
    private final String identificadorOrden;
    private final String resultado;
    private final String motivo;
    private final byte[] digestEvidencia;

    EventoBitacora(long instanteUtc, String identificadorSolicitud, String identificadorActor, String rol,
            String accion, String identificadorOrden, String resultado, String motivo, byte[] digestEvidencia) {
        if (!esContenidoValido(instanteUtc, accion, resultado, motivo)
                || !esUuidOpcional(identificadorSolicitud) || !esUuidOpcional(identificadorActor)
                || !esUuidOpcional(identificadorOrden) || !esRolValido(rol)
                || (digestEvidencia != null && digestEvidencia.length != BYTES_HASH)) {
            throw new IllegalArgumentException("Evento de bitacora invalido");
        }
        this.instanteUtc = instanteUtc;
        this.identificadorSolicitud = identificadorSolicitud;
        this.identificadorActor = identificadorActor;
        this.rol = rol;
        this.accion = accion;
        this.identificadorOrden = identificadorOrden;
        this.resultado = resultado;
        this.motivo = motivo;
        this.digestEvidencia = copiarDigest(digestEvidencia);
    }

    private static boolean esContenidoValido(long instante, String accion, String resultado, String motivo) {
        return instante >= 0 && esEtiqueta(accion, 32) && esEtiqueta(resultado, 32) && esEtiqueta(motivo, 64);
    }

    private static boolean esEtiqueta(String etiqueta, int maximo) {
        return etiqueta != null && etiqueta.length() <= maximo && etiqueta.matches("[A-Z0-9_]+");
    }

    private static boolean esUuidOpcional(String identificador) {
        return identificador == null || identificador.matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    private static boolean esRolValido(String rol) {
        return rol == null || "OPERADOR".equals(rol) || "SUPERVISOR".equals(rol) || "AUDITOR".equals(rol);
    }

    private static byte[] copiarDigest(byte[] digest) {
        byte[] copia = null;
        if (digest != null) {
            copia = digest.clone();
        }
        return copia;
    }

    byte[] calcularHash(UUID identificadorInstalacion, long secuencia, byte[] hashPrevio)
            throws GeneralSecurityException {
        if (identificadorInstalacion == null || secuencia <= 0 || hashPrevio == null
                || hashPrevio.length != BYTES_HASH) {
            throw new IllegalArgumentException("Contexto de cadena invalido");
        }
        MessageDigest calculador = MessageDigest.getInstance("SHA-256");
        agregarTexto(calculador, DOMINIO);
        agregarTexto(calculador, identificadorInstalacion.toString());
        agregarEntero(calculador, secuencia);
        calculador.update(hashPrevio);
        agregarEntero(calculador, instanteUtc);
        agregarTexto(calculador, identificadorSolicitud);
        agregarTexto(calculador, identificadorActor);
        agregarTexto(calculador, rol);
        agregarTexto(calculador, accion);
        agregarTexto(calculador, identificadorOrden);
        agregarTexto(calculador, resultado);
        agregarTexto(calculador, motivo);
        agregarCampo(calculador, digestEvidencia);
        return calculador.digest();
    }

    private static void agregarEntero(MessageDigest calculador, long entero) {
        calculador.update(ByteBuffer.allocate(Long.BYTES).putLong(entero).array());
    }

    private static void agregarTexto(MessageDigest calculador, String texto) {
        byte[] contenido = null;
        if (texto != null) {
            contenido = texto.getBytes(StandardCharsets.UTF_8);
        }
        agregarCampo(calculador, contenido);
    }

    private static void agregarCampo(MessageDigest calculador, byte[] contenido) {
        if (contenido == null) {
            calculador.update((byte) 0);
        } else {
            calculador.update((byte) 1);
            calculador.update(ByteBuffer.allocate(Integer.BYTES).putInt(contenido.length).array());
            calculador.update(contenido);
        }
    }

    long obtenerInstanteUtc() {
        return instanteUtc;
    }

    String obtenerIdentificadorSolicitud() {
        return identificadorSolicitud;
    }

    String obtenerIdentificadorActor() {
        return identificadorActor;
    }

    String obtenerRol() {
        return rol;
    }

    String obtenerAccion() {
        return accion;
    }

    String obtenerIdentificadorOrden() {
        return identificadorOrden;
    }

    String obtenerResultado() {
        return resultado;
    }

    String obtenerMotivo() {
        return motivo;
    }

    byte[] obtenerDigestEvidencia() {
        return copiarDigest(digestEvidencia);
    }
}
