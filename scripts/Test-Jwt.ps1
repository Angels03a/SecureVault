$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
$jwt = & (Join-Path $PSScriptRoot 'Get-JwtClasspath.ps1')
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
try {
    $ErrorActionPreference = 'Continue'
    $version = (& $javac -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $version -notmatch 'javac 1\.8\.0') { throw 'Se requiere JDK 8.' }
} finally { $ErrorActionPreference = 'Stop' }
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Jwt-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Core\src','SecureVault-Consola\src',
        'SecureVault-Cliente\src') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    $sources += Join-Path $root 'tests\securevault\core\seguridad\PruebasTokenSesion.java'
    $sources += Join-Path $root 'tests\securevault\common\protocolo\PruebasRespuestaAutenticacion.java'
    $sources += Join-Path $root 'tests\securevault\proxy\seguridad\PruebasCuotaAutenticacionIp.java'
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "$junit;$jwt" -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion del flujo de autenticacion.' }
    & $java -cp "$output;$junit;$jwt" org.junit.runner.JUnitCore securevault.core.seguridad.PruebasTokenSesion `
        securevault.common.protocolo.PruebasRespuestaAutenticacion securevault.proxy.seguridad.PruebasCuotaAutenticacionIp
    if ($LASTEXITCODE -ne 0) { throw 'Fallaron las pruebas JWT, respuesta o cuota de acceso.' }
} finally {
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
}
