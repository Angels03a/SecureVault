param([string]$Directorio)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Directorio) { $Directorio = Join-Path $root 'SecureVault-Core\lib' }
$hashes = [ordered]@{
    'java-jwt-4.6.2.jar' = '41b24ee7d9268ce2a14000049901334129d003788993f760a9dd6ccd9381e943'
    'jackson-core-2.23.0.jar' = '449798beb4c4ec26de9cc25b39ca2198036883fb905ca968cbef7136d19a25d9'
    'jackson-databind-2.23.0.jar' = 'abd1edd2736c764da03fe6cb7a9de70d48dd0a198aed131604c564bff62f9cc1'
    'jackson-annotations-2.23.jar' = 'e5b60c3088e0887b290ff9226394354589a1dad583743944b7f5538661056b4c'
}
$archivos = @()
foreach ($nombre in $hashes.Keys) {
    $archivo = Join-Path $Directorio $nombre
    if (-not (Test-Path -LiteralPath $archivo -PathType Leaf)) { throw "Falta biblioteca JWT revisada: $nombre" }
    if ((Get-FileHash -LiteralPath $archivo -Algorithm SHA256).Hash -ne $hashes[$nombre]) {
        throw "Integridad de biblioteca JWT rechazada: $nombre"
    }
    $archivos += (Get-Item -LiteralPath $archivo).FullName
}
$archivos -join ';'
