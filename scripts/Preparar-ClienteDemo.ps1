param(
    [Parameter(Mandatory=$true)][string]$IpProxy,
    [Parameter(Mandatory=$true)][string]$CertificadoProxy
)
$ErrorActionPreference = 'Stop'
$ip = [Net.IPAddress]::Parse($IpProxy)
if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -ne $IpProxy) {
    throw 'Indique la IPv4 exacta del Proxy.'
}
if (-not (Test-Path -LiteralPath $CertificadoProxy -PathType Leaf)) { throw 'Certificado publico no encontrado.' }
$directorio = Join-Path $env:LOCALAPPDATA 'SecureVault\Configuracion'
New-Item -ItemType Directory -Path $directorio -Force | Out-Null
if ((Get-Item -LiteralPath $directorio).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'No se permiten redirecciones en configuracion.'
}
$cuenta = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $directorio /inheritance:r /grant:r "${cuenta}:(OI)(CI)F" 'SYSTEM:(OI)(CI)F'
if ($LASTEXITCODE -ne 0) { throw 'No se pudo proteger la carpeta.' }
$certificado = Join-Path $directorio 'proxy.cer'
$configuracion = Join-Path $directorio 'cliente.properties'
if ((Test-Path -LiteralPath $certificado) -or (Test-Path -LiteralPath $configuracion)) {
    throw 'Ya existe configuracion de cliente. Revise antes de sustituir el certificado fijado.'
}
Copy-Item -LiteralPath $CertificadoProxy -Destination $certificado
@("SV_PROXY_HOST=$IpProxy", 'SV_PROXY_PORT=8443', 'SV_PROXY_TLS_CERT=proxy.cer') |
    Set-Content -LiteralPath $configuracion -Encoding ASCII
Get-FileHash -LiteralPath $certificado -Algorithm SHA256
Write-Host 'Configuracion de cliente creada. Verifique la huella por un canal independiente.'
