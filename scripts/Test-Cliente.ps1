$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
if (-not (Test-Path $java -PathType Leaf) -or -not (Test-Path $javac -PathType Leaf)) {
    throw 'No se encontro un JDK completo en JAVA_HOME.'
}
try {
    $ErrorActionPreference = 'Continue'
    $version = (& $javac -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $version -notmatch 'javac 1\.8\.0') { throw 'Se requiere JDK 8.' }
} finally { $ErrorActionPreference = 'Stop' }
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Cliente-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Cliente\src') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    $sources += Join-Path $root 'tests\securevault\common\protocolo\PruebasProtocoloCliente.java'
    $sources += Join-Path $root 'tests\securevault\client\aplicacion\PruebasCliente.java'
    $sources += Join-Path $root 'tests\securevault\common\configuracion\PruebasConfiguracionLocal.java'
    $sources += Join-Path $root 'tests\securevault\common\transporte\PruebasPlazoAuditoria.java'
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp $junit -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de JavaFX, Common o las pruebas del cliente.' }
    & $java -cp "$output;$junit" org.junit.runner.JUnitCore `
        securevault.common.protocolo.PruebasProtocoloCliente securevault.client.aplicacion.PruebasCliente `
        securevault.common.configuracion.PruebasConfiguracionLocal securevault.common.transporte.PruebasPlazoAuditoria
    if ($LASTEXITCODE -ne 0) { throw 'Fallaron las pruebas del cliente.' }
} finally {
    Remove-Item -LiteralPath $output -Recurse -Force
}
