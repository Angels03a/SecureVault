package securevault.core.seguridad;

import securevault.common.protocolo.ResultadoOperacion.Estado;

/** Reserva durable previa al cifrado; un IV reservado nunca se reutiliza. */
public interface RegistroIv {
    /** ACEPTADO solo tras confirmar; RECHAZADO por colision/politica; FALLO_TECNICO ante fallo JDBC. */
    Estado reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv);
}
