$ErrorActionPreference = 'Stop'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (!(Test-Path -LiteralPath $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (!(Test-Path -LiteralPath $csc)) { throw 'Windows .NET Framework C# compiler not found.' }
$out = Join-Path $PSScriptRoot 'Port Cleaner Pro.exe'
$source = Join-Path $PSScriptRoot 'PortCleanerPro.cs'
& $csc /nologo /target:winexe /optimize+ /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Management.dll /r:System.Web.Extensions.dll "/out:$out" $source
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)." }
