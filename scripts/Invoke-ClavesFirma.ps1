param(
    [Parameter(Mandatory=$true)][ValidateSet('exportar','responder','alta','revocar','instalar','comprobar')]
    [string]$Operacion,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Argumentos
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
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
foreach ($ruta in @('SecureVault-Cliente\src\securevault\client\seguridad\CustodiaClaveFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\RegistroClavesFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\AnclaClavesFirma.java',
        'SecureVault-Core\src\securevault\core\seguridad\ArchivosClavesFirma.java',
        'tools\securevault\core\seguridad\AprovisionamientoClavesFirma.java')) {
    $sources += Join-Path $root $ruta
}
$output = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Claves-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null
try {
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -d $output @sources
    if ($LASTEXITCODE -ne 0) { throw 'Fallo la compilacion de aprovisionamiento.' }
    & $java -cp $output securevault.core.seguridad.AprovisionamientoClavesFirma $Operacion @Argumentos
    if ($LASTEXITCODE -ne 0) { throw 'La operacion administrativa no fue confirmada.' }
} finally {
    Remove-Item -LiteralPath $output -Recurse -Force
}
