param([string]$Origen = (Join-Path $env:LOCALAPPDATA 'SecureVault\RevisionJWT'))
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$verificador = Join-Path $PSScriptRoot 'Get-JwtClasspath.ps1'
$archivos = (& $verificador -Directorio $Origen).Split(';')
$destino = Join-Path $root 'SecureVault-Core\lib'
New-Item -ItemType Directory -Path $destino -Force | Out-Null
foreach ($archivo in $archivos) {
    $final = Join-Path $destino (Split-Path -Leaf $archivo)
    if (Test-Path -LiteralPath $final) {
        if ((Get-FileHash -LiteralPath $final -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $archivo -Algorithm SHA256).Hash) {
            throw 'Existe una biblioteca diferente; no se sobrescribio.'
        }
    }
}
foreach ($archivo in $archivos) {
    $final = Join-Path $destino (Split-Path -Leaf $archivo)
    if (-not (Test-Path -LiteralPath $final)) { Copy-Item -LiteralPath $archivo -Destination $final }
}
& $verificador -Directorio $destino | Out-Null
Write-Host 'OK: cuatro bibliotecas JWT verificadas e instaladas solo en Core.'
