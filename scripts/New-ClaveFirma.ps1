param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z][a-z0-9-]{0,39}$')][string]$Nombre,
    [Parameter(Mandatory=$true)][string]$Directorio
)
$ErrorActionPreference = 'Stop'
if (-not $env:JAVA_HOME) { throw 'JAVA_HOME debe apuntar al JDK 8.' }
$keytool = Join-Path $env:JAVA_HOME 'bin\keytool.exe'
if (-not (Test-Path -LiteralPath $keytool -PathType Leaf)) { throw 'Keytool no encontrado.' }
$destino = [IO.Path]::GetFullPath($Directorio)
$repo = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
if ($destino.StartsWith('\\')) { throw 'No se permite un directorio de red.' }
foreach ($raiz in @($repo, $env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) {
    if ($raiz) {
        $prohibido = [IO.Path]::GetFullPath($raiz).TrimEnd('\')
        if ($destino.TrimEnd('\') -eq $prohibido -or
            $destino.StartsWith($prohibido + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'La custodia debe estar fuera del repositorio y OneDrive.'
        }
    }
}
if (-not (Test-Path -LiteralPath $destino -PathType Container)) {
    throw 'Cree primero un directorio privado con permisos restringidos.'
}
$actual = Get-Item -LiteralPath $destino -Force
while ($actual) {
    if (($actual.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'No se permiten enlaces ni puntos de reanalisis en la ruta de custodia.'
    }
    $actual = $actual.Parent
}
$almacen = Join-Path $destino "$Nombre.p12"
if (Test-Path -LiteralPath $almacen) { throw 'La identidad ya existe; no se sobrescribe.' }
$secreto = Read-Host 'Contrasena nueva de custodia (minimo 16 caracteres)' -AsSecureString
$anterior = $env:SV_FIRMA_STORE_PASSWORD
$puntero = [IntPtr]::Zero
try {
    if ($secreto.Length -lt 16) { throw 'Contrasena de custodia demasiado corta.' }
    $puntero = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secreto)
    $env:SV_FIRMA_STORE_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($puntero)
    & $keytool -genkeypair -alias firma -keyalg RSA -keysize 3072 -sigalg SHA256withRSA `
        -validity 365 -dname 'CN=SecureVault Firma' -storetype PKCS12 -keystore $almacen `
        -storepass:env SV_FIRMA_STORE_PASSWORD -keypass:env SV_FIRMA_STORE_PASSWORD `
        -ext 'BC=ca:false' -ext 'KU=digitalSignature'
    if ($LASTEXITCODE -ne 0) { throw 'No se genero la identidad de firma.' }
} finally {
    $env:SV_FIRMA_STORE_PASSWORD = $anterior
    if ($puntero -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($puntero)
    }
    $secreto.Dispose()
}
