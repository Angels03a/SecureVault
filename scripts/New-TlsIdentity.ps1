param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z][a-z0-9-]{0,39}$')][string]$Name,
    [Parameter(Mandatory=$true)][ValidateSet('Server','Client')][string]$Purpose,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$San
)
$ErrorActionPreference = 'Stop'
if (-not $env:JAVA_HOME -or -not $env:SV_TLS_STORE_PASSWORD -or $env:SV_TLS_STORE_PASSWORD.Length -lt 16) {
    throw 'Se requiere JAVA_HOME y una contrasena externa SV_TLS_STORE_PASSWORD de al menos 16 caracteres.'
}
$keytool = Join-Path $env:JAVA_HOME 'bin\keytool.exe'
if (-not (Test-Path -LiteralPath $keytool -PathType Leaf)) { throw 'Keytool no encontrado.' }
$parent = [System.IO.Path]::GetFullPath($OutputDirectory)
$repo = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
if ($parent.TrimEnd('\') -eq $repo.TrimEnd('\') -or $parent.StartsWith($repo.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Guarde las identidades fuera del repositorio y de carpetas sincronizadas.'
}
foreach ($syncRoot in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) {
    if ($syncRoot) {
        $syncPath = [System.IO.Path]::GetFullPath($syncRoot).TrimEnd('\')
        if ($parent.TrimEnd('\') -eq $syncPath -or $parent.StartsWith($syncPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'No almacene identidades en OneDrive.'
        }
    }
}
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Cree primero un directorio privado.' }
if ($Purpose -eq 'Server' -and $San -notmatch '^(ip:[0-9.]+|dns:[a-zA-Z0-9.-]+)$') {
    throw 'El certificado de servidor requiere SAN ip:IPv4 o dns:nombre.'
}
if ($Purpose -eq 'Client' -and $San) { throw 'SAN no esperado para identidad M2M de cliente.' }
$target = Join-Path $parent $Name
if (Test-Path -LiteralPath $target) { throw 'La identidad ya existe; no se sobrescribe.' }
New-Item -ItemType Directory -Path $target | Out-Null
$store = Join-Path $target "$Name.p12"
$publicCertificate = Join-Path $target "$Name.cer"
$usage = 'clientAuth'
if ($Purpose -eq 'Server') { $usage = 'serverAuth' }
$arguments = @('-genkeypair','-alias',$Name,'-keyalg','RSA','-keysize','3072','-sigalg','SHA256withRSA',
    '-validity','30','-dname',"CN=$Name",'-storetype','PKCS12','-keystore',$store,
    '-storepass:env','SV_TLS_STORE_PASSWORD','-keypass:env','SV_TLS_STORE_PASSWORD',
    '-ext','BC=ca:false','-ext','KU=digitalSignature','-ext',"EKU=$usage")
if ($Purpose -eq 'Server') { $arguments += @('-ext',"SAN=$San") }
& $keytool @arguments
if ($LASTEXITCODE -ne 0) { throw 'Fallo la generacion de identidad TLS.' }
& $keytool -exportcert -alias $Name -keystore $store -storetype PKCS12 `
    -storepass:env SV_TLS_STORE_PASSWORD -file $publicCertificate
if ($LASTEXITCODE -ne 0) { throw 'Fallo la exportacion de certificado publico.' }
& $keytool -printcert -file $publicCertificate
if ($LASTEXITCODE -ne 0) { throw 'No se pudo inspeccionar el certificado generado.' }
