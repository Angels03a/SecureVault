$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
if (-not (Test-Path -LiteralPath $java -PathType Leaf) -or
    -not (Test-Path -LiteralPath $javac -PathType Leaf)) { throw 'JDK no disponible.' }
try {
    $ErrorActionPreference = 'Continue'
    $version = (& $javac -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $version -notmatch 'javac 1\.8\.0') { throw 'Se requiere JDK 8.' }
} finally { $ErrorActionPreference = 'Stop' }
$common = Join-Path $root 'SecureVault-Common\src'
$sources = @(Get-ChildItem $common -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
foreach ($ruta in @('SecureVault-Core\src\securevault\core\seguridad\IdentidadSesion.java',
        'SecureVault-Core\src\securevault\core\seguridad\RegistroClavesFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\AnclaClavesFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\ArchivosClavesFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\VerificadorOrdenFirmada.java',
        'tests\securevault\common\dominio\PruebasOrdenFirmada.java',
        'tests\securevault\core\seguridad\PruebasVerificadorOrdenFirmada.java')) {
    $sources += Join-Path $root $ruta
}
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Ordenes-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp $junit -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de ordenes firmadas.' }
    & $java -cp "$output;$junit" org.junit.runner.JUnitCore `
        securevault.common.dominio.PruebasOrdenFirmada securevault.core.seguridad.PruebasVerificadorOrdenFirmada
    if ($LASTEXITCODE -ne 0) { throw 'Fallaron las pruebas de ordenes firmadas.' }
} finally {
    Remove-Item -LiteralPath $output -Recurse -Force
}
