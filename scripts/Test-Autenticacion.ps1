param([switch]$ConMysql)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
$jwt = & (Join-Path $PSScriptRoot 'Get-JwtClasspath.ps1')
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
$driver = $env:SV_DB_DRIVER_JAR
if ($ConMysql) {
    if ($env:SV_DB_SCHEMA -ne 'securevault_pruebas' -or $env:SV_DB_USER -ne 'sv_core_prueba') {
        throw 'Configure el esquema y cuenta de pruebas aislados.'
    }
    if (-not $driver -or -not (Test-Path -LiteralPath $driver -PathType Leaf) -or
        (Split-Path -Leaf $driver) -ne 'mysql-connector-j-26.10.0.jar') { throw 'Conector JDBC no disponible.' }
}
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Identidad-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Core\src') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    foreach ($archivo in @('PruebasContrasenas','PruebasTotp','PruebasIdentidadJdbc')) {
        $sources += Join-Path $root "tests\securevault\pruebas\$archivo.java"
    }
    $sources += Join-Path $root 'tools\securevault\core\persistencia\AprovisionamientoUsuario.java'
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "$junit;$jwt" -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de identidad.' }
    & $java -cp "$output;$junit;$jwt" org.junit.runner.JUnitCore securevault.pruebas.PruebasContrasenas `
        securevault.pruebas.PruebasTotp
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la prueba de fundamentos criptograficos.' }
    if ($ConMysql) {
        & $java -cp "$output;$driver;$junit;$jwt" org.junit.runner.JUnitCore securevault.pruebas.PruebasIdentidadJdbc
        if ($LASTEXITCODE -ne 0) { throw 'Fallo la prueba de identidad JDBC.' }
    }
} finally {
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
}
