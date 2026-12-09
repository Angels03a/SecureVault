param([switch]$SoloCifrado)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
$jwt = & (Join-Path $PSScriptRoot 'Get-JwtClasspath.ps1')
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
$driver = $env:SV_DB_DRIVER_JAR
if (-not $SoloCifrado) {
    if ($env:SV_DB_SCHEMA -ne 'securevault_pruebas' -or $env:SV_DB_USER -ne 'sv_core_prueba') {
        throw 'Configure el esquema y cuenta de pruebas aislados.'
    }
    if (-not $driver -or -not (Test-Path -LiteralPath $driver -PathType Leaf) -or
        (Split-Path -Leaf $driver) -ne 'mysql-connector-j-26.10.0.jar') {
        throw 'SV_DB_DRIVER_JAR debe apuntar al conector JDBC externo.'
    }
}
$output = Join-Path ([System.IO.Path]::GetTempPath()) ('SecureVault-Persistencia-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Core\src') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    $sources += Join-Path $root 'tests\securevault\pruebas\PruebasCifradoReposo.java'
    $sources += Join-Path $root 'tests\securevault\pruebas\PruebasPersistencia.java'
    $sources += Join-Path $root 'tests\securevault\pruebas\PruebasDiagnosticoJdbc.java'
    $sources += Join-Path $root 'tests\securevault\pruebas\PruebasFalloJdbc.java'
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "$junit;$jwt" -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de persistencia.' }
    $fallaron = @()
    & $java -cp "$output;$junit;$jwt" org.junit.runner.JUnitCore `
        securevault.pruebas.PruebasCifradoReposo securevault.pruebas.PruebasDiagnosticoJdbc
    if ($LASTEXITCODE -ne 0) { $fallaron += 'AES-GCM/diagnostico JDBC' }
    if (-not $SoloCifrado) {
        & $java -cp "$output;$driver;$junit;$jwt" org.junit.runner.JUnitCore securevault.pruebas.PruebasPersistencia
        if ($LASTEXITCODE -ne 0) { $fallaron += 'persistencia JDBC' }
        $claveAnterior = $env:SV_DB_PASSWORD
        try {
            $env:SV_DB_PASSWORD = [Guid]::NewGuid().ToString('N')
            & $java -cp "$output;$driver;$junit;$jwt" org.junit.runner.JUnitCore securevault.pruebas.PruebasFalloJdbc
            if ($LASTEXITCODE -ne 0) { $fallaron += 'rechazo JDBC' }
        } finally { $env:SV_DB_PASSWORD = $claveAnterior }
    }
    if ($fallaron.Count -gt 0) { throw ('Suites fallidas: ' + ($fallaron -join ', ')) }
} finally {
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
}
