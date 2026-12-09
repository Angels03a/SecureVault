$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$junit = Join-Path $root 'tests\lib\junit-4.13.2.jar'
$hamcrest = Join-Path $root 'tests\lib\hamcrest-core-1.3.jar'
foreach ($archivo in @($junit, $hamcrest)) {
    if (-not (Test-Path -LiteralPath $archivo -PathType Leaf)) {
        throw "Falta dependencia exclusiva de pruebas: $archivo"
    }
}
"$junit;$hamcrest"
