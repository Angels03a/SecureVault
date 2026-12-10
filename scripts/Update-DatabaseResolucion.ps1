param(
    [Parameter(Mandatory=$true)][string]$MySqlExe,
    [Parameter(Mandatory=$true)][string]$CaPem,
    [Parameter(Mandatory=$true)][switch]$MigracionAutorizada
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $MigracionAutorizada) { throw 'Se requiere autorizacion de la migracion.' }
if (-not (Test-Path -LiteralPath $MySqlExe -PathType Leaf)) { throw 'No se encontro mysql.exe.' }
if (-not (Test-Path -LiteralPath $CaPem -PathType Leaf)) { throw 'CA MySQL no encontrada.' }
$sql = Get-Content -LiteralPath (Join-Path $root 'sql\07-migrar-resolucion.sql') -Raw
$sql = $sql.Replace('securevault', 'securevault_pruebas').Replace('sv_core', 'sv_core_prueba')
& $MySqlExe '--skip-force' '--host=127.0.0.1' '--port=3306' '--ssl-mode=VERIFY_CA' "--ssl-ca=$CaPem" `
    '--user=root' '--password' "--execute=$sql"
if ($LASTEXITCODE -ne 0) { throw 'Migracion incompleta: revisar DDL y permisos antes de reintentar.' }
