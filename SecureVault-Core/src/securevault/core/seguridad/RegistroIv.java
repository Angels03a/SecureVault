package securevault.core.seguridad;

/** Reserva durable previa al cifrado; un IV reservado nunca se reutiliza. */
public interface RegistroIv {
    boolean reservar(String identificadorClaveAes, byte[] huellaClaveAes, byte[] iv);
}
