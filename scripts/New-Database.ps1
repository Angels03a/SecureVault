param(
    [Parameter(Mandatory=$true)][string]$MySqlExe,
    [Parameter(Mandatory=$true)][string]$CaPem,
    [ValidateSet('Pruebas','Produccion','Demostracion')][string]$Modo = 'Pruebas'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath $MySqlExe -PathType Leaf)) { throw 'No se encontro mysql.exe.' }
if (-not (Test-Path -LiteralPath $CaPem -PathType Leaf)) { throw 'CA MySQL no encontrada.' }
$sql = (Get-Content -LiteralPath (Join-Path $root 'sql\01-esquema.sql') -Raw) + "`n" +
       (Get-Content -LiteralPath (Join-Path $root 'sql\02-permisos.sql') -Raw) + "`n" +
       (Get-Content -LiteralPath (Join-Path $root 'sql\06-migrar-finanzas.sql') -Raw) + "`n" +
       (Get-Content -LiteralPath (Join-Path $root 'sql\07-migrar-resolucion.sql') -Raw)
if ($Modo -eq 'Pruebas') {
    $sql = $sql.Replace('securevault', 'securevault_pruebas').Replace('sv_core', 'sv_core_prueba')
    $sql += @'

CREATE TABLE securevault_pruebas.pruebas_cifrado (
    id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
    contenido VARBINARY(512) NOT NULL
) ENGINE=InnoDB;
GRANT SELECT, INSERT ON securevault_pruebas.pruebas_cifrado TO 'sv_core_prueba'@'127.0.0.1';
'@
}
if ($Modo -eq 'Demostracion') {
    $sql = $sql.Replace('securevault', 'securevault_demo').Replace('sv_core', 'sv_core_demo')
    $sql += "`nCREATE INDEX idx_bitacora_orden_evento ON securevault_demo.bitacora_seguridad (orden_id,accion,resultado,secuencia);"
}
# No se incluyen contrasenas en los argumentos. MySQL solicita la clave administrativa y genera otra para runtime.
& $MySqlExe '--skip-force' '--host=127.0.0.1' '--port=3306' '--ssl-mode=VERIFY_CA' "--ssl-ca=$CaPem" `
    '--user=root' '--password' "--execute=$sql"
if ($LASTEXITCODE -ne 0) { throw 'Fallo el aprovisionamiento; no reejecutar a ciegas sobre un esquema parcial.' }
