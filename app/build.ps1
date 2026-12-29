#Requires -Version 5.1
<#
.SYNOPSIS  Builds the TidyShield app (build\app) and its installer (build\TidyShield-Setup.exe). Needs only Windows:
           the C# compiler is part of .NET Framework; Inno Setup and WebView2 are downloaded once to .tools and checked by hash.
           -Test also builds build\test: same files, but its data folder comes from TIDYSHIELD_DATA and the page can be driven
           by a test tool. Never ship that one.
.EXAMPLE   .\build.ps1
#>
[CmdletBinding()] param([string]$Version = '1.3.2', [switch]$Test)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$repo = Split-Path $PSScriptRoot -Parent; $tools = "$PSScriptRoot\.tools"; $build = "$PSScriptRoot\build"; $wv = "$tools\webview2"
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Version must look like 1.2.3' }

# ---------- tools
function Get-Tool([string]$Url, [string]$File, [string]$Sha) {
    $p = "$tools\dl\$File"; New-Item -ItemType Directory "$tools\dl" -Force | Out-Null
    if (-not (Test-Path $p)) { [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; Invoke-WebRequest $Url -OutFile $p -UseBasicParsing }
    if ((Get-FileHash $p).Hash -ne $Sha) { throw "$File is not the expected file. Delete it and try again." }; $p
}
$z = Get-Tool 'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4443.33/microsoft.web.webview2.1.0.4443.33.nupkg' 'webview2.zip' 'a570cb0767db31c525040c4f889aa32cedbd71ff92d5fc2e0e98b85f9530d44b'
if (-not (Test-Path $wv)) { Expand-Archive $z $wv }
$i = Get-Tool 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_3/innosetup-6.7.3.exe' 'innosetup-6.7.3.exe' '9c73c3bae7ed48d44112a0f48e66742c00090bdb5bef71d9d3c056c66e97b732'
$iscc = "$tools\inno\ISCC.exe"
if (-not (Test-Path $iscc)) { Start-Process $i "/PORTABLE=1 /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /DIR=`"$tools\inno`"" -Wait; if (-not (Test-Path $iscc)) { throw 'Inno Setup could not be unpacked.' } }

# ---------- icon: the shield from the menu, white on petrol, drawn at every size
function New-Icon([string]$Path) {
    Add-Type -AssemblyName System.Drawing
    $png = foreach ($s in 16, 20, 24, 32, 40, 48, 64, 256) {
        $b = New-Object Drawing.Bitmap $s, $s; $g = [Drawing.Graphics]::FromImage($b); $g.SmoothingMode = 'AntiAlias'; $g.ScaleTransform($s / 24, $s / 24)
        $r = New-Object Drawing.Drawing2D.GraphicsPath; foreach ($a in @(0, 0, 180), @(14, 0, 270), @(14, 14, 0), @(0, 14, 90)) { $r.AddArc($a[0], $a[1], 10, 10, $a[2], 90) }; $r.CloseFigure()
        $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(13, 68, 81))), $r)
        $p = New-Object Drawing.Drawing2D.GraphicsPath; $p.AddLines([Drawing.PointF[]]@([Drawing.PointF]::new(12, 3.5), [Drawing.PointF]::new(19, 6.5), [Drawing.PointF]::new(19, 11)) ); $p.AddBezier(19, 11, 19, 16, 16, 19, 12, 21); $p.AddBezier(12, 21, 8, 19, 5, 16, 5, 11); $p.AddLine(5, 11, 5, 6.5); $p.CloseFigure()
        $g.FillPath([Drawing.Brushes]::White, $p)
        $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(13, 68, 81)), 2.4; $pen.StartCap = $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'; $g.DrawLines($pen, [Drawing.PointF[]]@([Drawing.PointF]::new(8.6, 12), [Drawing.PointF]::new(11.1, 14.5), [Drawing.PointF]::new(15.4, 9.8)))
        $m = New-Object IO.MemoryStream; $b.Save($m, [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $b.Dispose(); @{ size = $s; data = $m.ToArray() }
    }
    $w = New-Object IO.BinaryWriter ([IO.File]::Create($Path)); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$png.Count); $at = 6 + 16 * $png.Count
    foreach ($x in $png) { $w.Write([byte]($x.size % 256)); $w.Write([byte]($x.size % 256)); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$x.data.Length); $w.Write([uint32]$at); $at += $x.data.Length }
    foreach ($x in $png) { $w.Write([byte[]]$x.data) }; $w.Close()
}

# ---------- program
function New-App([string]$Dir, [string[]]$Extra) {
    if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
    New-Item -ItemType Directory "$Dir\ui", "$Dir\tools\app" -Force | Out-Null
    $dll = "$wv\lib\net462\Microsoft.Web.WebView2.Core.dll", "$wv\lib\net462\Microsoft.Web.WebView2.WinForms.dll"
    $fw = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
    & "$fw\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /warnaserror+ "/out:$Dir\TidyShield.exe" "/win32icon:$build\TidyShield.ico" "/win32manifest:$PSScriptRoot\app.manifest" "/r:$($dll[0])" "/r:$($dll[1])" /r:System.Web.Extensions.dll /r:System.Security.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll @Extra "$PSScriptRoot\TidyShield.cs" "$build\Version.cs"
    if ($LASTEXITCODE) { throw 'The program did not compile.' }
    Copy-Item ($dll + "$wv\runtimes\win-x64\native\WebView2Loader.dll") $Dir; Copy-Item "$wv\LICENSE.txt" "$Dir\WebView2-LICENSE.txt"; Copy-Item "$repo\LICENSE" "$Dir\LICENSE.txt"
    Copy-Item "$PSScriptRoot\ui\index.html", "$PSScriptRoot\ui\app.css", "$PSScriptRoot\ui\app.js" "$Dir\ui"
    # same layout as the repository: the scripts find each other by relative path
    Copy-Item "$PSScriptRoot\Engine.ps1", "$PSScriptRoot\SecondLook.ps1" "$Dir\tools\app"; Copy-Item "$repo\pc_attack_surface_scan.ps1", "$repo\known-false-alarms.csv" "$Dir\tools"
    foreach ($k in 'pc-security-scan', 'pc-space-speed') { $to = "$Dir\tools\.claude\skills\$k\scripts"; New-Item -ItemType Directory $to -Force | Out-Null; Copy-Item "$repo\.claude\skills\$k\scripts\*.ps1" $to -Exclude Invoke-Scan.ps1, Show-Dashboard.ps1, Get-ScanSummary.ps1 }   # the app does not use these
    Get-ChildItem $Dir -Recurse -File | Unblock-File   # source downloaded as a ZIP is marked as from the internet, and RemoteSigned refuses such scripts
}
New-Item -ItemType Directory $build -Force | Out-Null
New-Icon "$build\TidyShield.ico"
[IO.File]::WriteAllText("$build\Version.cs", "[assembly: System.Reflection.AssemblyVersion(`"$Version.0`")]")
New-App "$build\app" @()
if ($Test) { New-App "$build\test" @('/define:TEST') }

# ---------- installer
& $iscc /Qp "/DAppVersion=$Version" "$PSScriptRoot\installer.iss"; if ($LASTEXITCODE) { throw 'The installer was not built.' }
Get-Item "$build\TidyShield-Setup.exe" | Select-Object FullName, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
