param([ValidateSet('CORE','PROXY')][string]$Componente)
$ErrorActionPreference = 'Stop'
$raiz = Split-Path -Parent $PSScriptRoot
if (-not $env:JAVA_HOME -or -not $env:LOCALAPPDATA) { throw 'JAVA_HOME y LOCALAPPDATA requeridos.' }
$java = Join-Path $env:JAVA_HOME 'bin\java.exe'
$javac = Join-Path $env:JAVA_HOME 'bin\javac.exe'
if (-not (Test-Path $java -PathType Leaf) -or -not (Test-Path $javac -PathType Leaf)) { throw 'JDK no disponible.' }
$directorio = Join-Path $env:LOCALAPPDATA 'SecureVault\Configuracion'
New-Item -ItemType Directory -Path $directorio -Force | Out-Null
if ((Get-Item -LiteralPath $directorio).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'No se permiten redirecciones en la carpeta de configuracion.'
}
$cuenta = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $directorio /inheritance:r /grant:r "${cuenta}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F'
if ($LASTEXITCODE -ne 0) { throw 'No se pudo proteger la carpeta.' }
$salida = Join-Path ([IO.Path]::GetTempPath()) ('SecureVault-Config-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $salida | Out-Null
try {
    $fuentes = @(Get-ChildItem (Join-Path $raiz 'SecureVault-Common\src') -Recurse -Filter '*.java' -File |
        Select-Object -ExpandProperty FullName)
    $fuentes += Join-Path $raiz 'tools\securevault\common\configuracion\AprovisionamientoConfiguracion.java'
    & $javac -encoding UTF-8 -source 1.8 -target 1.8 -d $salida @fuentes
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo compilar la herramienta de configuracion.' }
    & $java -cp $salida securevault.common.configuracion.AprovisionamientoConfiguracion $Componente
    if ($LASTEXITCODE -ne 0) { throw 'Configuracion no confirmada; no se sobrescribe una custodia existente.' }
} finally {
    Remove-Item -LiteralPath $salida -Recurse -Force
}
