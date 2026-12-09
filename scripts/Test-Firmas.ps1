$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = & (Join-Path $PSScriptRoot 'Get-JUnitClasspath.ps1')
if (-not $env:JAVA_HOME) {
    throw 'JAVA_HOME debe apuntar al JDK 8.'
}
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
if (-not (Test-Path $java -PathType Leaf) -or -not (Test-Path $javac -PathType Leaf)) {
    throw 'No se encontro un JDK completo en JAVA_HOME.'
}
$previousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $version = (& $javac -version 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0 -or $version -notmatch 'javac 1\.8\.0') {
        throw 'Las pruebas requieren el compilador JDK 8.'
    }
} finally {
    $ErrorActionPreference = $previousPreference
}
$sourceRoot = Join-Path $root 'SecureVault-Common\src'
$testRoot = Join-Path $root 'tests\securevault\common\dominio'
$sources = @(Get-ChildItem $sourceRoot,$testRoot -Recurse -Filter '*.java' -File | Select-Object -ExpandProperty FullName)
$output = Join-Path ([System.IO.Path]::GetTempPath()) ('SecureVault-Firmas-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -cp $junit -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de las pruebas.' }
    & $java -cp "$output;$junit" org.junit.runner.JUnitCore `
        securevault.common.dominio.PruebasOrdenCanonica securevault.common.dominio.PruebasDecisionCanonica `
        securevault.common.dominio.PruebasFirmaDigital
    if ($LASTEXITCODE -ne 0) { throw 'Fallaron las pruebas de firmas.' }
} finally {
    Remove-Item -LiteralPath $output -Recurse -Force
}
