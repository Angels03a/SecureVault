param([switch]$ConAutenticacion, [switch]$ConFinanzas)
if ($ConAutenticacion -and $ConFinanzas) { throw 'Seleccione una modalidad de integracion.' }
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
$jwt = & (Join-Path $PSScriptRoot 'Get-JwtClasspath.ps1')
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
if ($env:SV_DB_SCHEMA -ne 'securevault_pruebas' -or $env:SV_DB_USER -ne 'sv_core_prueba') {
    throw 'Configure el esquema y cuenta de pruebas antes de la integracion M2M.'
}
$driver = $env:SV_DB_DRIVER_JAR
if (-not $driver -or -not (Test-Path -LiteralPath $driver -PathType Leaf) -or
        (Split-Path -Leaf $driver) -ne 'mysql-connector-j-26.10.0.jar') {
    throw 'SV_DB_DRIVER_JAR debe apuntar al conector JDBC externo.'
}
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
$output = Join-Path ([System.IO.Path]::GetTempPath()) ('SecureVault-M2M-' + [Guid]::NewGuid().ToString('N'))
$oldStorePassword = $env:SV_TLS_STORE_PASSWORD
$oldTestPassword = $env:SV_TLS_TEST_PASSWORD
$random = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($random)
    $env:SV_TLS_STORE_PASSWORD = [Convert]::ToBase64String($random)
    $env:SV_TLS_TEST_PASSWORD = $env:SV_TLS_STORE_PASSWORD
    New-Item -ItemType Directory -Path $output | Out-Null
    $generator = Join-Path $PSScriptRoot 'New-TlsIdentity.ps1'
    & $generator -Name proxy-server -Purpose Server -San 'ip:127.0.0.1' -OutputDirectory $output
    & $generator -Name core-server -Purpose Server -San 'ip:127.0.0.1' -OutputDirectory $output
    & $generator -Name proxy-client -Purpose Client -OutputDirectory $output
    & $generator -Name outsider -Purpose Client -OutputDirectory $output
    $sourceRoots = @('SecureVault-Common\src','SecureVault-Cliente\src','SecureVault-Consola\src',
        'SecureVault-Core\src','tests') | ForEach-Object { Join-Path $root $_ }
    $sources = @(Get-ChildItem $sourceRoots -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
    $classes = Join-Path $output 'classes'
    New-Item -ItemType Directory -Path $classes | Out-Null
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp "$junit;$jwt" -d $classes @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de M2M y aplicaciones.' }
    $fallaron = @()
    if ($ConFinanzas) {
        & $java "-Dsv.test.tls.dir=$output" -cp "$classes;$driver;$junit;$jwt" `
            org.junit.runner.JUnitCore securevault.core.persistencia.PruebasFinanzasRed
    } elseif ($ConAutenticacion) {
        & $java "-Dsv.test.tls.dir=$output" -cp "$classes;$driver;$junit;$jwt" securevault.pruebas.PruebasRed
    } else {
        & $java -cp "$classes;$junit;$jwt" org.junit.runner.JUnitCore securevault.pruebas.PruebasM2m
        if ($LASTEXITCODE -ne 0) { $fallaron += 'M2M' }
        & $java "-Dsv.test.tls.dir=$output" -cp "$classes;$driver;$junit;$jwt" `
            org.junit.runner.JUnitCore securevault.pruebas.PruebasRed
    }
    if ($LASTEXITCODE -ne 0) {
        $fallaron += 'red'
        Get-ChildItem -LiteralPath $output -Filter '*.log' -File | ForEach-Object {
            Write-Output $_.Name
            Get-Content -LiteralPath $_.FullName
        }
    }
    if ($fallaron.Count -gt 0) { throw ('Suites fallidas: ' + ($fallaron -join ', ')) }
} finally {
    $rng.Dispose()
    [Array]::Clear($random, 0, $random.Length)
    $env:SV_TLS_STORE_PASSWORD = $oldStorePassword
    $env:SV_TLS_TEST_PASSWORD = $oldTestPassword
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
}
