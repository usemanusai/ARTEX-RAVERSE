param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$KitArgs
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Script = Join-Path $Root "scripts\artex_kit.py"

$py = $null
$prefix = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    $py = "py"
    $prefix = @("-3")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $py = "python"
} elseif (Get-Command python3 -ErrorAction SilentlyContinue) {
    $py = "python3"
}

if (-not $py) {
    Write-Error "Python 3.9+ is required (py, python or python3 not found in PATH)"
    exit 1
}

& $py @prefix $Script uninstall @KitArgs
exit $LASTEXITCODE
