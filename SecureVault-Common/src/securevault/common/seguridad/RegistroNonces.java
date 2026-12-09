package securevault.common.seguridad;

/** Registro atomico de nonces por identidad autenticada. */
public interface RegistroNonces {
    boolean registrar(String identificador, byte[] nonce, long instante);
}
