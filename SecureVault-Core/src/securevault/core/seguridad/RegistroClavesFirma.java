package securevault.core.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.common.configuracion.ConfiguracionEntorno;
import securevault.common.protocolo.ResultadoOperacion;
import securevault.common.seguridad.ClavePublicaFirma;
import securevault.common.seguridad.FirmaDigital;
import securevault.common.seguridad.ManifiestoClavesFirma;

/** Registro autenticado; cargar solo con la raiz fijada por configuracion local protegida del Core. */
public final class RegistroClavesFirma {
    private final ManifiestoClavesFirma manifiesto;
    private final byte[] huellaManifiesto;
    private final byte[] huellaRaiz;
    private final AnclaClavesFirma anclaInstalada;

    private RegistroClavesFirma(ManifiestoClavesFirma manifiesto, byte[] huellaManifiesto, byte[] huellaRaiz) {
        this(manifiesto, huellaManifiesto, huellaRaiz, null);
    }

    private RegistroClavesFirma(ManifiestoClavesFirma manifiesto, byte[] huellaManifiesto, byte[] huellaRaiz,
            AnclaClavesFirma anclaInstalada) {
        this.manifiesto = manifiesto;
        this.anclaInstalada = anclaInstalada;
        this.huellaManifiesto = huellaManifiesto;
        this.huellaRaiz = huellaRaiz;
    }

    /** Configuracion exclusiva del Core: no resuelve archivos ni claves de una solicitud de red. */
    public static ResultadoOperacion<RegistroClavesFirma> cargarConfigurado()
            throws IOException, GeneralSecurityException {
        UUID instalacion = UUID.fromString(ConfiguracionEntorno.obtenerValorObligatorio("SV_INSTALLATION_ID"));
        AnclaClavesFirma ancla = new AnclaClavesFirma(
                Paths.get(ConfiguracionEntorno.obtenerValorObligatorio("SV_FIRMA_ANCLA")), instalacion);
        return cargarDesdeArchivos(ancla, ConfiguracionEntorno.obtenerValorObligatorio("SV_FIRMA_RAIZ_SPKI"),
                ConfiguracionEntorno.obtenerValorObligatorio("SV_FIRMA_MANIFIESTO"));
    }

    static ResultadoOperacion<RegistroClavesFirma> cargarDesdeArchivos(AnclaClavesFirma ancla, String rutaRaiz,
            String rutaManifiesto) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RSAPublicKey> raiz = ClavePublicaFirma.interpretarClave(
                ArchivosClavesFirma.leer(rutaRaiz, 2048));
        ResultadoOperacion<RegistroClavesFirma> registro = ResultadoOperacion.rechazado();
        if (raiz.esAceptado()) {
            byte[] sobre = ArchivosClavesFirma.leer(rutaManifiesto, ArchivosClavesFirma.MAX_SOBRE);
            registro = cargar(ancla, raiz.obtenerValor(), sobre);
        }
        return registro;
    }

    /** Sin ancla coincidente no se entrega un registro utilizable. */
    public static ResultadoOperacion<RegistroClavesFirma> cargar(AnclaClavesFirma ancla, RSAPublicKey raizFijada,
            byte[] sobre) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RegistroClavesFirma> registro = ResultadoOperacion.rechazado();
        if (ancla != null) {
            ResultadoOperacion<RegistroClavesFirma> candidato = autenticar(raizFijada, sobre);
            if (candidato.esAceptado() && ancla.coincide(candidato.obtenerValor())) {
                RegistroClavesFirma vigente = candidato.obtenerValor();
                registro = ResultadoOperacion.aceptado(new RegistroClavesFirma(vigente.manifiesto,
                        vigente.huellaManifiesto, vigente.huellaRaiz, ancla));
            }
        }
        return registro;
    }

    static ResultadoOperacion<RegistroClavesFirma> autenticar(RSAPublicKey raizFijada, byte[] sobre)
            throws IOException, GeneralSecurityException {
        ResultadoOperacion<RegistroClavesFirma> resultado = ResultadoOperacion.rechazado();
        if (ClavePublicaFirma.esRsaValida(raizFijada) && esLongitudValida(sobre)) {
            ByteBuffer lector = ByteBuffer.wrap(sobre.clone());
            int longitud = lector.getInt();
            if (longitud > 0 && longitud <= ManifiestoClavesFirma.MAX_BYTES_MANIFIESTO
                    && longitud <= lector.remaining() - Integer.BYTES) {
                byte[] contenido = new byte[longitud];
                lector.get(contenido);
                resultado = verificarSobre(raizFijada, lector, contenido);
            }
        }
        return resultado;
    }

    private static boolean esLongitudValida(byte[] sobre) {
        return sobre != null && sobre.length >= 8 + 256
                && sobre.length <= ManifiestoClavesFirma.MAX_BYTES_MANIFIESTO + 8 + 1024;
    }

    private static ResultadoOperacion<RegistroClavesFirma> verificarSobre(RSAPublicKey raiz, ByteBuffer lector,
            byte[] contenido) throws IOException, GeneralSecurityException {
        ResultadoOperacion<RegistroClavesFirma> resultado = ResultadoOperacion.rechazado();
        int longitudFirma = lector.getInt();
        if (longitudFirma >= 256 && longitudFirma <= 1024 && longitudFirma == lector.remaining()) {
            byte[] firma = new byte[longitudFirma];
            lector.get(firma);
            if (FirmaDigital.verificar(raiz, contenido, firma)) {
                ResultadoOperacion<ManifiestoClavesFirma> candidato = ManifiestoClavesFirma.interpretar(contenido);
                if (candidato.esAceptado() && esRaizExclusiva(raiz, candidato.obtenerValor())) {
                    resultado = ResultadoOperacion.aceptado(new RegistroClavesFirma(candidato.obtenerValor(),
                            ClavePublicaFirma.calcularHuella(contenido),
                            ClavePublicaFirma.calcularHuella(raiz.getEncoded())));
                }
            }
        }
        return resultado;
    }

    private static boolean esRaizExclusiva(RSAPublicKey raiz, ManifiestoClavesFirma manifiesto) {
        boolean esExclusiva = true;
        for (ClavePublicaFirma clave : manifiesto.obtenerClaves()) {
            if (raiz.getModulus().equals(clave.obtenerClave().getModulus())) {
                esExclusiva = false;
            }
        }
        return esExclusiva;
    }

    /** Bloquea el uso de un manifiesto cargado si el administrador cambio o perdio su ancla. */
    public boolean sigueInstalado() throws IOException {
        return anclaInstalada != null && anclaInstalada.coincide(this);
    }

    /** Clave JWT de la instalacion y version: cambiar el manifiesto invalida todas las sesiones anteriores. */
    public byte[] derivarClaveSesion(byte[] secretoJwt) throws IOException, GeneralSecurityException {
        if (secretoJwt == null || secretoJwt.length < 32 || secretoJwt.length > 64 || !sigueInstalado()) {
            throw new GeneralSecurityException("Configuracion de sesion financiera invalida");
        }
        Mac derivador = Mac.getInstance("HmacSHA256");
        derivador.init(new SecretKeySpec(secretoJwt, "HmacSHA256"));
        derivador.update("SV-JWT-MANIFEST-v1".getBytes(StandardCharsets.US_ASCII));
        derivador.update(huellaRaiz);
        return derivador.doFinal(huellaManifiesto);
    }

    public ResultadoOperacion<ClavePublicaFirma> buscarActiva(UUID usuarioAutenticado, String identificadorClave,
            long instanteUtc) {
        ResultadoOperacion<ClavePublicaFirma> resultado = manifiesto.buscar(usuarioAutenticado, identificadorClave);
        if (resultado.esAceptado() && !resultado.obtenerValor().estaActiva(instanteUtc)) {
            resultado = ResultadoOperacion.rechazado();
        }
        return resultado;
    }

    /** Solo evidencia historica: no acredita que una firma anteceda al compromiso de la privada. */
    public ResultadoOperacion<ClavePublicaFirma> buscarHistorica(UUID usuario, String identificadorClave) {
        return manifiesto.buscar(usuario, identificadorClave);
    }

    ManifiestoClavesFirma obtenerManifiesto() {
        return manifiesto;
    }

    UUID obtenerInstalacion() {
        return manifiesto.obtenerInstalacion();
    }

    long obtenerVersion() {
        return manifiesto.obtenerVersion();
    }

    byte[] obtenerHuellaManifiesto() {
        return huellaManifiesto.clone();
    }

    byte[] obtenerHuellaRaiz() {
        return huellaRaiz.clone();
    }

    boolean esSucesorDe(RegistroClavesFirma anterior) {
        return MessageDigest.isEqual(huellaRaiz, anterior.huellaRaiz)
                && manifiesto.conservaHistoria(anterior.manifiesto);
    }
}
