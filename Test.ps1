$ErrorActionPreference = 'Stop'
$app = Join-Path $PSScriptRoot 'Port Cleaner Pro.exe'
if (!(Test-Path -LiteralPath $app)) { throw 'Build the application first with Build.ps1.' }
$log = Join-Path ([IO.Path]::GetTempPath()) ('port-cleaner-test-' + [Guid]::NewGuid() + '.log')
try {
    $process = Start-Process -FilePath $app -ArgumentList @('--self-test', ('"' + $log + '"')) -WindowStyle Hidden -PassThru -Wait
    if (!(Test-Path -LiteralPath $log)) { throw 'Self-test did not produce a result.' }
    $result = Get-Content -LiteralPath $log -Raw
    Write-Output $result.Trim()
    if ($process.ExitCode -ne 0 -or !$result.StartsWith('PASS:')) { throw "Self-test failed ($($process.ExitCode))." }
} finally {
    if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log }
}
