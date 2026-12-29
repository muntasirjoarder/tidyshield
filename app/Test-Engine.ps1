#Requires -Version 5.1
<#
.SYNOPSIS  Self-test for Engine.ps1's changing commands. Works only on things it makes itself: a scratch folder, one startup
           entry, one scheduled task (skipped when the app's own task exists) and one registry key, all removed at the end.
           Not covered, because they would change this PC for real: Backup, Update, Move, Net, DeepScan, Restart.
#>
[CmdletBinding()] param([string]$Engine)
if (-not $Engine) { $Engine = "$PSScriptRoot\Engine.ps1" }   # $PSScriptRoot is empty in param defaults on 5.1
$ErrorActionPreference = 'Stop'; $script:bad = 0
$dir = Join-Path $env:TEMP "tidyshield-test-$PID"; $data = "$dir\data"; New-Item -ItemType Directory "$data\undo", "$dir\tmp" -Force | Out-Null
$run = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; $appr = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'; $reg = 'HKCU:\Software\TidyShieldTest'; $name = "TidyShieldTest$PID"
function Invoke-Engine([string]$Cmd, $A = @{}) {
    # started and quoted as TidyShield.cs does: "&" in 5.1 breaks arguments that contain quotes
    $b = '"' + (($A | ConvertTo-Json -Compress) -replace '(\\*)"', '$1$1\"') + '"'
    $i = New-Object Diagnostics.ProcessStartInfo "$PSHOME\powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$Engine`" -Cmd $Cmd -ArgsJson $b -DataDir `"$data`" -Exe `"$PSHOME\powershell.exe`""
    $i.UseShellExecute = $false; $i.RedirectStandardOutput = $true; $i.StandardOutputEncoding = [Text.Encoding]::UTF8
    $p = [Diagnostics.Process]::Start($i); $o = $p.StandardOutput.ReadToEnd() -split '\r?\n'; $p.WaitForExit()
    $r = @($o | Where-Object { $_ -like '@@R *' }); if ($r.Count -ne 1) { throw "$Cmd gave $($r.Count) results: $o" }; $r[0].Substring(4) | ConvertFrom-Json
}
function Test-That([string]$What, [bool]$Ok, $Info) { if ($Ok) { "ok    $What" } else { $script:bad++; "FAIL  $What  $($Info | ConvertTo-Json -Compress)" } }
function Save($n, $d) { [IO.File]::WriteAllText("$data\$n.json", ($d | ConvertTo-Json -Depth 6)) }
try {
    $exe = "$dir\bad file.exe"; [IO.File]::WriteAllText($exe, 'not a real program')
    Save scan @{ items = @(); report = 'AttackSurface-X-new.html'; signs = @(@{ fp = 'mine'; path = $exe }, @{ fp = 'win'; path = "$env:SystemRoot\System32\notepad.exe" }) }
    foreach ($c in @('Fix', 'Nope'), @('Fix', 'Llmnr; calc'), @('Undo', 'StaleFirewall'), @('Update', 'update:Not.InScan'), @('Uninstall', 'uninstall:Not in scan'), @('Clean', 'space:Nope'), @('StartOff', 'boot:0'), @('Block', 'unknown'), @('Block', 'win'), @('Unblock', 'mine'), @('Schedule', ''), @('Nope', '')) {
        $r = Invoke-Engine $c[0] @{ id = $c[1] }; Test-That "refuses $($c -join ' ')" (-not $r.ok -and $r.text) $r }
    $odd = 'a "b" \"c\\ $(calc) `x; -Cmd Scan ' + [char]0xE9 + [char]0x639; $r = Invoke-Engine Fix @{ id = $odd }; Test-That 'odd text arrives unchanged, as data' ($r.text -ceq "Unknown setting: $odd") $r
    $r = Invoke-Engine Move @{ id = 'space:ollama'; to = $env:SystemDrive }; Test-That 'refuses to move onto the Windows drive' (-not $r.ok) $r

    $r = Invoke-Engine Block @{ id = 'mine' }; Test-That 'block moves the file away' ($r.ok -and -not (Test-Path -LiteralPath $exe)) $r
    $r = Invoke-Engine Unblock @{ id = 'mine' }; Test-That 'unblock brings it back' ($r.ok -and [IO.File]::ReadAllText($exe) -eq 'not a real program') $r

    New-ItemProperty $run -Name $name -Value "`"$exe`"" -Force | Out-Null
    . (Join-Path (Split-Path $Engine -Parent) '..\.claude\skills\pc-space-speed\scripts\Lib.ps1')
    $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("HKCU Run|$name")); $id = 'boot:' + -join ($h[0..7] | ForEach-Object { $_.ToString('x2') })
    $state = { (Get-StartupEntries | Where-Object Name -eq $name).Enabled }
    $r = Invoke-Engine StartOff @{ id = $id }; Test-That 'startup app off' ($r.ok -and -not (& $state)) $r
    $r = Invoke-Engine StartOn @{ id = $id }; Test-That 'startup app on again' ($r.ok -and (& $state)) $r

    New-Item $reg -Force | Out-Null; New-ItemProperty $reg -Name A -Value 1 -PropertyType DWord | Out-Null; New-ItemProperty $reg -Name B -Value 1 -PropertyType DWord | Out-Null
    [IO.File]::WriteAllText("$data\undo\ScriptHostOff.json", (@{ reg = @(@{ key = $reg; name = 'A'; value = 7 }, @{ key = $reg; name = 'B'; value = $null }) } | ConvertTo-Json -Depth 5))
    $r = Invoke-Engine Undo @{ id = 'ScriptHostOff' }; $v = Get-ItemProperty $reg
    Test-That 'undo puts back a value and removes a new one' ($r.ok -and $v.A -eq 7 -and $null -eq $v.B) $r
    $r = Invoke-Engine Undo @{ id = 'ScriptHostOff' }; Test-That 'undo works once' (-not $r.ok) $r

    # a fresh PC lacks some of the registry keys the backup saves; the app calls it with 'Stop' and *>&1, as here
    New-Item "$reg\Here" -Force | Out-Null; $k = 'HKCU\Software\TidyShieldTest'; $bs = Join-Path (Split-Path $Engine -Parent) '..\.claude\skills\pc-security-scan\scripts\Backup-State.ps1'
    $o = try { @(& $bs -NoRestorePoint -OutDir $dir -Keys "$k\Missing", "$k\Here" -AclPaths "$dir\tmp" *>&1 | ForEach-Object { "$_" }) } catch { "$_" }
    Test-That 'backup: skips missing keys and saves the rest' ((Test-Path "$($o[-1])\*TidyShieldTest_Here.reg") -and (Test-Path "$($o[-1])\firewall.wfw") -and (Test-Path "$($o[-1])\auditpol.csv") -and (Test-Path "$($o[-1])\acl-*") -and -not (Test-Path "$($o[-1])\*Missing.reg")) $o

    # a developer tool that prints a warning but works (a stand-in, with a scratch cache folder)
    New-Item -ItemType Directory "$dir\bin", "$dir\local\pip\Cache" -Force | Out-Null; [IO.File]::WriteAllText("$dir\bin\pip.cmd", "@echo ran>`"$dir\bin\ran.txt`"`r`n@echo WARNING: harmless 1>&2`r`n@exit /b 0")
    $path = $env:PATH; $la = $env:LOCALAPPDATA; $env:PATH = "$dir\bin;$path"; $env:LOCALAPPDATA = "$dir\local"
    try { $r = Invoke-Engine Clean @{ id = 'space:pip' } } finally { $env:PATH = $path; $env:LOCALAPPDATA = $la }
    Test-That 'clean: a warning from the tool is not a failure' ($r.ok -and (Test-Path "$dir\bin\ran.txt")) $r

    # the engine's own functions, on scratch settings: everything above its commands
    $src = [IO.File]::ReadAllText($Engine); $src = $src.Substring(0, $src.IndexOf('# ===================================================================== commands')).Replace('$PSScriptRoot', "'$(Split-Path $Engine -Parent)'")
    . ([scriptblock]::Create($src)) -Cmd x -DataDir $data; . (Join-Path (Split-Path $Engine -Parent) 'SecondLook.ps1')
    $Settings.T1 = @{ control = 'x'; undo = $true; reg = @(@($reg, 'N', 3), @("$reg\New", 'S', 'Warn')); save = { 'was' }; fix = { @{ restart = $true } }; back = { param($s) $script:back = $s }; ok = { $true } }
    Save-Undo T1; $r = Set-Setting T1; Test-That 'setting: numbers, text and restart flag' ($r.restart -and (Get-ItemProperty $reg).N -eq 3 -and (Get-ItemProperty "$reg\New").S -eq 'Warn') $r
    Restore-Setting T1; Test-That 'setting: undo restores everything' ($null -eq (Get-ItemProperty $reg).N -and $null -eq (Get-ItemProperty "$reg\New").S -and $script:back -eq 'was') $script:back
    $Settings.T2 = @{ control = 'x'; ok = { $false } }; $e2 = try { Set-Setting T2; '' } catch { "$_" }; Test-That 'setting: a change that does not stay is an error' ($e2 -like 'The change did not stay*') $e2
    $Npmrc = "$dir\.npmrc"; [IO.File]::WriteAllText($Npmrc, "registry=https://x`nignore-scripts=false"); Save-Undo NpmScripts; $null = Set-Setting NpmScripts; $on = [IO.File]::ReadAllText($Npmrc); Restore-Setting NpmScripts; $off = [IO.File]::ReadAllText($Npmrc)
    Test-That 'npm: changes one line and puts it back' ($on -match 'registry=https://x' -and $on -match 'ignore-scripts=true' -and $on -notmatch 'false' -and $off -match 'registry=https://x' -and $off -match 'ignore-scripts=false') "$on / $off"
    $gaps = @($Settings.Keys | Where-Object { $s = $Settings[$_]; -not ($s.name -and $s.why -and $s.area -in 'win', 'acc', 'app', 'net', 'brow' -and $s.kind -in 'setting', 'update', 'choice') -and $_ -notlike 'T?' }); Test-That 'every setting has its texts' (-not $gaps) $gaps
    $gaps = @($Settings.Keys | Where-Object { $s = $Settings[$_]; $s.undo -and $s.fix -and -not $s.back }); Test-That 'every undoable fix can go back' (-not $gaps) $gaps

    # second look: a real reason clears an item, a look-alike never does
    $fk = { param($fp, $t, $i, $d) [pscustomobject]@{ Fingerprint = $fp; Technique = $t; Item = $i; Detail = $d } }; $tpl = "$dir\roam\Microsoft\Templates"; New-Item -ItemType Directory $tpl -Force | Out-Null
    $copy = "$dir\hosts-copy.dll"; [IO.File]::WriteAllText($copy, 'evil'); $ap = $env:APPDATA; $env:APPDATA = "$dir\roam"
    $l = @((& $fk clean 'T1137 Risky Office trusted location' "Word : $tpl" ''), (& $fk fake 'T1137 Risky Office trusted location' "Word : $dir\Microsoft Office\root\Templates" ''),
           (& $fk note 'T1059 Suspicious process' 'Notepad.exe (PID 1)' "$dir\Notepad.exe | blob"), (& $fk com 'T1546.015 COM hijacking' '{x}' "LocalServer32 -> $dir\WindowsApps\a.exe | not signed"),
           (& $fk file 'T1204.002 User execution' $copy "unsigned; SHA256 $((Get-FileHash $copy).Hash)"), (& $fk bcd 'T1219 Dual-use tool executed' 'BCDEDIT.EXE' 'Prefetch: BCDEDIT.EXE last ran 01/02/2020 03:04:05.'))
    try { $w = Get-SecondLook $l "$data\reports"; Test-That 'second look: clears only the clean Office folder' (($w.Keys -join ',') -eq 'clean') $w
        [IO.File]::WriteAllText("$tpl\Normal.dotm", 'not a zip'); $w = Get-SecondLook $l "$data\reports"; Test-That 'second look: an unreadable template stays flagged' ($w.Count -eq 0) $w } finally { $env:APPDATA = $ap }
    Test-That 'second look: who can change a file' ((Test-AdminOnly "$env:SystemRoot\System32\notepad.exe") -and -not (Test-AdminOnly $copy)) ''

    # uninstall: a real entry with a real uninstaller; one that any program could have written is refused
    $uk = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$name"; $hk = $uk -replace 'HKLM', 'HKCU'; $pd = "$env:ProgramFiles\$name"
    try {
        New-Item -ItemType Directory $pd -Force | Out-Null; $null = icacls $pd /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
        Add-Type -OutputAssembly "$pd\uninstall.exe" -OutputType ConsoleApplication -TypeDefinition "class P { static void Main() { Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).DeleteSubKeyTree(@""$($uk.Substring(6))""); } }"
        $null = icacls "$pd\uninstall.exe" /setowner '*S-1-5-32-544'
        New-Item $uk -Force | Out-Null; Set-ItemProperty $uk DisplayName $name; Set-ItemProperty $uk UninstallString "`"$pd\uninstall.exe`""
        Save scan @{ items = @(@{ id = "uninstall:$name" }); report = 'AttackSurface-X-new.html'; signs = @() }
        New-Item $hk -Force | Out-Null; Set-ItemProperty $hk DisplayName $name; Set-ItemProperty $hk UninstallString "`"$pd\uninstall.exe`""
        $r = Invoke-Engine Uninstall @{ id = "uninstall:$name" }; Test-That 'uninstall refuses an entry any program can write' (-not $r.ok -and (Test-Path $uk)) $r
        Remove-Item $hk -Recurse; $r = Invoke-Engine Uninstall @{ id = "uninstall:$name" }; Test-That 'uninstall removes the app' ($r.ok -and -not (Test-Path $uk)) $r
    } finally { Remove-Item $uk, $hk, $pd -Recurse -Force -ErrorAction SilentlyContinue }

    # only the scratch folder is "temp" for these two processes
    $old = "$dir\tmp\old.bin"; $new = "$dir\tmp\new.txt"; [IO.File]::WriteAllText($old, '')
    $null = fsutil sparse setflag $old; $f = [IO.File]::OpenWrite($old); $f.SetLength(3GB); $f.Close()   # above 2 GB, but takes no room
    (Get-Item $old).LastWriteTime = (Get-Date).AddDays(-9); [IO.File]::WriteAllText($new, 'x')
    $t = $env:TEMP, $env:TMP; try { $env:TEMP = $env:TMP = "$dir\tmp"; $r = Invoke-Engine Clean @{ id = 'space:UserTemp' } } finally { $env:TEMP, $env:TMP = $t }
    Test-That 'clean deletes old files only, also above 2 GB' ($r.ok -and $r.gb -gt 2.9 -and -not (Test-Path $old) -and (Test-Path $new)) $r

    $rep = "$data\reports"; foreach ($f in 'AttackSurface-X-old.html', 'AttackSurface-X-new.html', 'state-backup.txt') { [IO.File]::WriteAllText("$rep\$f", 'x'); (Get-Item "$rep\$f").LastWriteTime = (Get-Date).AddDays(-99) }
    $r = Invoke-Engine Prune @{ days = 90 }; Test-That 'prune keeps the newest report and backups' ($r.ok -and -not (Test-Path "$rep\AttackSurface-X-old.html") -and (Test-Path "$rep\AttackSurface-X-new.html") -and (Test-Path "$rep\state-backup.txt")) $r

    if (Get-ScheduledTask 'TidyShield scan' -ErrorAction SilentlyContinue) { 'skip  schedule: the app''s own task exists' } else {
        $r = Invoke-Engine Schedule @{ every = 'month' }; $k = Get-ScheduledTask 'TidyShield scan' -ErrorAction SilentlyContinue
        Test-That 'schedule every 4 weeks' ($r.ok -and $k.Triggers[0].WeeksInterval -eq 4 -and $k.Actions[0].Arguments -eq '--background') $r
        $r = Invoke-Engine Schedule @{ every = 'never' }; Test-That 'schedule off' ($r.ok -and -not (Get-ScheduledTask 'TidyShield scan' -ErrorAction SilentlyContinue)) $r
    }
} finally {
    Remove-ItemProperty $run -Name $name -ErrorAction SilentlyContinue; Remove-ItemProperty $appr -Name $name -ErrorAction SilentlyContinue
    Remove-Item $reg -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:bad) { "$($script:bad) FAILED"; exit 1 } else { 'All passed'; exit 0 }
