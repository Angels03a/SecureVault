param([Parameter(Mandatory=$true)][string]$IpProxy)
$ErrorActionPreference = 'Stop'
$ip = [Net.IPAddress]::Parse($IpProxy)
if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -ne $IpProxy) {
    throw 'Indique la IPv4 exacta del adaptador del hotspot.'
}
if (-not (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $IpProxy -ErrorAction SilentlyContinue)) {
    throw 'La IPv4 no pertenece a este equipo.'
}
foreach ($puerto in @(9443,8443)) {
    if (Get-NetTCPConnection -LocalPort $puerto -State Listen -ErrorAction SilentlyContinue) {
        throw 'Detenga Core y Proxy antes de preparar la demostracion.'
    }
}
foreach ($nombre in @('SV_DB_TRUSTSTORE','SV_DB_TRUSTSTORE_PASSWORD','SV_INSTALLATION_ID',
        'SV_CORE_TLS_KEYSTORE','SV_CORE_TLS_PASSWORD','SV_PROXY_MTLS_CERT','SV_PROXY_MTLS_KEYSTORE',
        'SV_PROXY_MTLS_PASSWORD','SV_CORE_TLS_CERT','SV_FIRMA_RAIZ_SPKI','SV_FIRMA_ANCLA','SV_FIRMA_MANIFIESTO')) {
    if (-not [Environment]::GetEnvironmentVariable($nombre)) { throw "Falta la configuracion anterior: $nombre" }
}
$directorio = Join-Path $env:LOCALAPPDATA 'SecureVault\DemostracionTLS'
$privado = Join-Path $directorio 'proxy-lan'
if (Test-Path -LiteralPath $privado) { throw 'Ya existe la identidad proxy-lan; no regenerar a ciegas.' }
$config = Join-Path $env:LOCALAPPDATA 'SecureVault\Configuracion'
if (Test-Path -LiteralPath (Join-Path $config 'core.secrets')) { throw 'Ya existe configuracion Core.' }
if (Test-Path -LiteralPath (Join-Path $config 'proxy.secrets')) { throw 'Ya existe configuracion Proxy.' }
function Leer-ValorProtegido([string]$mensaje) {
    $seguro = Read-Host $mensaje -AsSecureString
    $puntero = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($seguro)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($puntero) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($puntero); $seguro.Dispose() }
}
function Nueva-ClaveDemo {
    $bytes = New-Object byte[] 32
    $generador = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generador.GetBytes($bytes); [Convert]::ToBase64String($bytes) }
    finally { [Array]::Clear($bytes,0,$bytes.Length); $generador.Dispose() }
}
# Se ejecuta en la terminal original. No cambia el esquema anterior ni sus claves guardadas.
$env:SV_DB_SCHEMA = 'securevault_demo'
$env:SV_DB_USER = 'sv_core_demo'
$env:SV_DB_PASSWORD = Leer-ValorProtegido 'Contrasena generada por MySQL para sv_core_demo'
$env:SV_TLS_STORE_PASSWORD = Leer-ValorProtegido 'Nueva contrasena TLS exclusiva de proxy-lan (minimo 16)'
try {
    & (Join-Path $PSScriptRoot 'New-TlsIdentity.ps1') -Name proxy-lan -Purpose Server -San "ip:$IpProxy" `
        -OutputDirectory $directorio
    $env:SV_PROXY_TLS_PASSWORD = $env:SV_TLS_STORE_PASSWORD
} finally {
    Remove-Item Env:SV_TLS_STORE_PASSWORD -ErrorAction SilentlyContinue
}
$env:SV_PROXY_TLS_KEYSTORE = Join-Path $privado 'proxy-lan.p12'
$env:SV_PROXY_TLS_CERT = Join-Path $privado 'proxy-lan.cer'
$env:SV_PROXY_BIND = $IpProxy
$env:SV_PROXY_HOST = $IpProxy
$env:SV_PROXY_PORT = '8443'
$env:SV_CORE_PORT = '9443'
$env:SV_M2M_AKID = 'sv-demo-lan'
$env:SV_M2M_PSK_BASE64 = Nueva-ClaveDemo
$env:SV_JWT_KEY_BASE64 = Nueva-ClaveDemo
$env:SV_AES_KID = 'aes-demo-v1'
$env:SV_AES_KEY_BASE64 = Nueva-ClaveDemo
$env:SV_AUTH_ENABLED = 'true'
$env:SV_FINANCE_ENABLED = 'true'
$env:SV_AUDIT_ENABLED = 'true'
$env:SV_CHECKPOINT_ENABLED = 'false'
Write-Host 'Entorno preparado. Guarde las custodias Core y Proxy antes de aprovisionar usuarios.'
