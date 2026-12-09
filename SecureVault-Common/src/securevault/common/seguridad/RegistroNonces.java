package securevault.common.seguridad;

/** Registro atomico de nonces por identidad autenticada. */
public interface RegistroNonces {
    boolean registrar(String identificadorClaveM2m, byte[] nonce, long instanteSolicitud);
}
