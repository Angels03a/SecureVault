param([switch]$ConMysql, [switch]$ConResolucionMfa)
if ($ConResolucionMfa -and -not $ConMysql) { throw 'ConResolucionMfa requiere ConMysql.' }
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
        throw 'Se requiere el esquema aislado de pruebas.'
    }
    if (-not $driver -or -not (Test-Path -LiteralPath $driver -PathType Leaf) -or
        (Split-Path -Leaf $driver) -ne 'mysql-connector-j-26.10.0.jar') { throw 'Conector JDBC no disponible.' }
    $instalacion = [Guid]::Empty
    if (-not [Guid]::TryParse($env:SV_INSTALLATION_ID, [ref]$instalacion)) {
        throw 'Conserve SV_INSTALLATION_ID original de la cadena de pruebas.'
    }
}
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Finanzas-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Core\src') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    foreach ($ruta in @('tests\securevault\common\protocolo\PruebasCreacionOrdenJson.java',
        'tests\securevault\common\protocolo\PruebasConsultaOrdenJson.java',
        'tests\securevault\common\protocolo\PruebasDecisionProtocolo.java',
        'tests\securevault\core\seguridad\PruebasSesionFinanciera.java',
        'tests\securevault\core\persistencia\PruebasCreacionOrdenJdbc.java',
        'tests\securevault\core\persistencia\PruebasResolucionOrdenJdbc.java',
        'tests\securevault\core\persistencia\PruebasResultadoAutorizacion.java')) {
        $sources += Join-Path $root $ruta
    }
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "$junit;$jwt" -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de finanzas.' }
    $fallaron = @()
    & $java -cp "$output;$junit;$jwt" org.junit.runner.JUnitCore `
        securevault.common.protocolo.PruebasCreacionOrdenJson securevault.core.seguridad.PruebasSesionFinanciera `
        securevault.common.protocolo.PruebasConsultaOrdenJson `
        securevault.core.persistencia.PruebasResultadoAutorizacion `
        securevault.common.protocolo.PruebasDecisionProtocolo
    if ($LASTEXITCODE -ne 0) { $fallaron += 'protocolo y sesion' }
    if ($ConMysql) {
        & $java -cp "$output;$driver;$junit;$jwt" org.junit.runner.JUnitCore `
            securevault.core.persistencia.PruebasCreacionOrdenJdbc
        if ($LASTEXITCODE -ne 0) { $fallaron += 'creacion JDBC' }
    }
    if ($ConResolucionMfa) {
        & $java -cp "$output;$driver;$junit;$jwt" org.junit.runner.JUnitCore `
            securevault.core.persistencia.PruebasResolucionOrdenJdbc
        if ($LASTEXITCODE -ne 0) { $fallaron += 'resolucion MFA JDBC' }
    }
    if ($fallaron.Count -gt 0) { throw ('Fallaron las suites: ' + ($fallaron -join ', ')) }
} finally {
    Remove-Item -LiteralPath $output -Recurse -Force
}
