$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
$keytool = Join-Path $env:JAVA_HOME 'bin\keytool.exe'
foreach ($ejecutable in @($java, $javac, $keytool)) {
    if (-not (Test-Path -LiteralPath $ejecutable -PathType Leaf)) { throw 'JDK no disponible.' }
}
try {
    $ErrorActionPreference = 'Continue'
    $version = (& $javac -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $version -notmatch 'javac 1\.8\.0') { throw 'Se requiere JDK 8.' }
} finally { $ErrorActionPreference = 'Stop' }
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-ClavesPrueba-' + [Guid]::NewGuid().ToString('N'))
$anterior = $env:SV_FIRMA_TEST_PASSWORD
$aleatorio = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    New-Item -ItemType Directory -Path $output | Out-Null
    $rng.GetBytes($aleatorio)
    $env:SV_FIRMA_TEST_PASSWORD = [Convert]::ToBase64String($aleatorio)
    foreach ($nombre in @('firma', 'tls')) {
        $almacen = Join-Path $output "$nombre.p12"
        $opciones = @('-genkeypair','-alias','firma','-keyalg','RSA','-keysize','2048','-sigalg','SHA256withRSA',
            '-validity','30','-dname','CN=Prueba SecureVault','-storetype','PKCS12','-keystore',$almacen,
            '-storepass:env','SV_FIRMA_TEST_PASSWORD','-keypass:env','SV_FIRMA_TEST_PASSWORD',
            '-ext','BC=ca:false','-ext','KU=digitalSignature')
        if ($nombre -eq 'tls') { $opciones += @('-ext','EKU=clientAuth') }
        & $keytool @opciones
        if ($LASTEXITCODE -ne 0) { throw 'Fallo la generacion de material PKCS12 de pruebas.' }
    }
    $common = Join-Path $root 'SecureVault-Common\src'
    $sources = @(Get-ChildItem $common -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    foreach ($ruta in @('SecureVault-Cliente\src\securevault\client\seguridad\CustodiaClaveFirma.java',
            'SecureVault-Core\src\securevault\core\seguridad\RegistroClavesFirma.java',
            'SecureVault-Core\src\securevault\core\seguridad\AnclaClavesFirma.java',
            'SecureVault-Core\src\securevault\core\seguridad\ArchivosClavesFirma.java',
            'tools\securevault\core\seguridad\AprovisionamientoClavesFirma.java',
            'tests\securevault\common\seguridad\PruebasClavePublicaFirma.java',
            'tests\securevault\common\seguridad\PruebasPruebaPosesionClave.java',
            'tests\securevault\core\seguridad\PruebasRegistroClavesFirma.java',
            'tests\securevault\client\seguridad\PruebasCustodiaClaveFirma.java')) {
        $sources += Join-Path $root $ruta
    }
    $classes = Join-Path $output 'classes'
    New-Item -ItemType Directory -Path $classes | Out-Null
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp $junit -d $classes @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de claves de firma.' }
    & $java "-Dsv.test.firma.dir=$output" -cp "$classes;$junit" org.junit.runner.JUnitCore `
        securevault.common.seguridad.PruebasClavePublicaFirma securevault.common.seguridad.PruebasPruebaPosesionClave `
        securevault.core.seguridad.PruebasRegistroClavesFirma securevault.client.seguridad.PruebasCustodiaClaveFirma
    if ($LASTEXITCODE -ne 0) { throw 'Fallaron las pruebas de claves de firma.' }
} finally {
    $rng.Dispose()
    [Array]::Clear($aleatorio, 0, $aleatorio.Length)
    $env:SV_FIRMA_TEST_PASSWORD = $anterior
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
}
