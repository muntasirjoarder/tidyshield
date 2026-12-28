# Dot-source this. Checks flagged items a second time, with evidence a program running as the user can't fake:
# files only administrators can change, packages Windows itself verified, and earlier scans. Never a name or a path alone.
# Returns fingerprint -> why it is a false alarm. The app still lists those, with the reason (TRIAGE.md has the background).

$AdminSids = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Test-AdminOnly([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path; $sid = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($sid).Value -notin $AdminSids) { return $false }   # an owner can change the permissions
    $write = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    foreach ($r in $acl.GetAccessRules($true, $true, $sid)) {
        if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $AdminSids -and -not ($r.PropagationFlags -band 2) -and ($r.FileSystemRights -band $write)) { return $false }
    }
    $true
}
# An uninstall entry is only text, and one in the user's own part of the registry can be written by any program. The app runs as
# administrator, so it only starts uninstallers that only administrators can change (winget entries run without admin rights).
function Test-CanUninstall([string]$Name) {
    $k = 'Microsoft\Windows\CurrentVersion\Uninstall\*'
    $all = @(Get-ItemProperty "HKLM:\SOFTWARE\$k", "HKLM:\SOFTWARE\WOW6432Node\$k", "HKCU:\SOFTWARE\$k" -ErrorAction SilentlyContinue | Where-Object DisplayName -eq $Name)
    foreach ($e in $all) {
        $u = "$($e.UninstallString)"
        if ($u -match '^\s*winget\s+uninstall\s+--product-code\s+[\w.+-]+\s*$') { continue }
        if ($e.PSPath -match 'HKEY_CURRENT_USER') { return $false }
        if ("$u $($e.QuietUninstallString)" -match '(?i)msiexec(\.exe)?"?\s+/[IX]\s*\{[0-9A-F-]{36}\}') { continue }
        $c = [Environment]::ExpandEnvironmentVariables($(if ($e.QuietUninstallString) { $e.QuietUninstallString } else { $u })).Trim()
        if ($c -notmatch '^"([^"]+\.exe)"' -and $c -notmatch '(?i)^(.+?\.exe)(\s|$)') { return $false }
        $x = $Matches[1]
        if ($x -notmatch '^[A-Za-z]:\\' -or $x -match '(?i)\\(cmd|rundll32|powershell|pwsh|wscript|cscript|mshta|regsvr32)\.exe$' -or -not (Test-Path -LiteralPath $x) -or -not (Test-AdminOnly $x)) { return $false }
    }
    [bool]$all
}
function Test-HasMacros([string]$Dir) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($f in Get-ChildItem -LiteralPath $Dir -Recurse -File -Force | Where-Object Extension -match '^\.(do[ct]|xl|pp|pot)') {
        if ($f.Name -like '~$*') { continue }
        try { $z = [IO.Compression.ZipFile]::OpenRead($f.FullName) } catch { return $true }   # old format, locked or damaged: can't tell
        try { if ($z.Entries | Where-Object Name -match '(?i)^vba.*\.bin$|^intlsheet|^macrosheet') { return $true }; if ($z.Entries | Where-Object FullName -match '(?i)macrosheets/') { return $true } } finally { $z.Dispose() }
    }
    $false
}
function Get-StorePackage([string]$Path) {
    if (-not $script:StorePackages) { $script:StorePackages = @(Get-AppxPackage -AllUsers | Where-Object { $_.SignatureKind -in 'Store', 'System' -and "$($_.Status)" -eq 'Ok' -and $_.InstallLocation -like "$env:ProgramFiles\WindowsApps\*" }) }
    @($script:StorePackages | Where-Object { $Path.StartsWith("$($_.InstallLocation)\", [StringComparison]::OrdinalIgnoreCase) })[0]
}
function Get-SecondLook($Findings, [string]$OutDir) {
    $why = @{}; $files = @()
    foreach ($f in $Findings) {
        try {
            $path = [regex]::Match("$($f.Item) $($f.Detail)", '[A-Za-z]:\\[^"|<>*?\r\n]+?\.(exe|dll)(?![\w.])').Value
            if ($f.Technique -match 'Office trusted location') {
                $p = "$(($f.Item -split ' : ', 2)[1])".TrimEnd('\')
                if ($p -in "$env:ProgramFiles\Microsoft Office\root\Templates", "${env:ProgramFiles(x86)}\Microsoft Office\root\Templates" -and (Test-AdminOnly $p)) { $why[$f.Fingerprint] = 'Office sets this folder up itself, and only administrators can change it.' }
                elseif ($p -eq "$env:APPDATA\Microsoft\Templates" -and -not (Test-HasMacros $p)) { $why[$f.Fingerprint] = 'Office sets this folder up itself, and no file in it contains macros.' }
            } elseif ($f.Technique -match 'COM hijacking' -and $path) {
                $k = Get-StorePackage $path; if ($k) { $why[$f.Fingerprint] = "Part of $($k.Name) from the Microsoft Store. Windows verified it." }
            } elseif ($f.Technique -match 'Suspicious process' -and $path -like '*\Notepad.exe') {
                if ((Get-StorePackage $path).Name -eq 'Microsoft.WindowsNotepad') { $why[$f.Fingerprint] = 'The real Windows Notepad. It only shows files and can''t run them.' }
            } elseif ($f.Technique -match 'Dual-use tool' -and $f.Item -eq 'BCDEDIT.EXE' -and $f.Detail -match 'last ran (\S+ \S+?)\.?$') {
                $t = [datetime]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
                foreach ($h in Get-ChildItem -LiteralPath $OutDir -Filter 'AttackSurface-*.html' -File) {
                    if ($h.Name -match '(\d{4}-\d\d-\d\d_\d\d-\d\d)\.html$' -and $t -ge [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd_HH-mm', $null) -and $t -le $h.LastWriteTime) { $why[$f.Fingerprint] = 'This scan uses the tool itself, and it last ran during a scan.' }
                }
            } elseif ($f.Detail -match 'SHA256 ([0-9A-F]{64})') { $files += @{ fp = $f.Fingerprint; name = (Split-Path $f.Item -Leaf); sha = $Matches[1] } }
        } catch { [Console]::WriteLine("second look failed for $($f.Item): $($_.Exception.Message)") }   # stays flagged
    }
    # an exact copy of a file that belongs to an installed program
    $names = @($files.name | Where-Object { $_ -match '^[\w.()+ -]+$' } | Select-Object -Unique)
    if ($names) {
        $dirArgs = foreach ($r in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($r) { foreach ($n in $names) { "`"$r\$n`"" } } }
        for ($i = 0; $i -lt $dirArgs.Count; $i += 40) {
            foreach ($c in (& "$env:SystemRoot\System32\cmd.exe" /d /c "dir /s /b /a-d $($dirArgs[$i..($i + 39)] -join ' ') 2>nul")) {
                foreach ($x in @($files | Where-Object { $_.name -eq (Split-Path $c -Leaf) -and -not $why[$_.fp] })) {
                    try { if ((Get-FileHash -LiteralPath $c).Hash -eq $x.sha -and (Test-AdminOnly $c)) { $why[$x.fp] = "An exact copy of a file from an installed program: $c" } } catch { }
                }
            }
        }
    }
    $why
}
# 'Temp\claude' for everything below that folder: many files with one cause are looked over together
function Get-SignGroup([string]$Path) {
    foreach ($b in @(@($env:TEMP, 'Temp'), @($env:APPDATA, 'AppData\Roaming'), @($env:LOCALAPPDATA, 'AppData\Local'))) {
        $root = (Get-Item -LiteralPath $b[0]).FullName   # %TEMP% can be a short name (DATAGE~1)
        if ($Path.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase)) { $r = $Path.Substring($root.Length + 1) -split '\\'; if ($r.Count -gt 1) { return "$($b[1])\$($r[0])" } }
    }
    ''
}
# winget lists some programs as "Unknown" version and offers the newest one for ever
function Test-AlreadyNewest([string]$Id, [string]$Available) {
    if ($Id -ne 'Google.CloudSDK') { return $false }
    $v = "${env:ProgramFiles(x86)}\Google\Cloud SDK\google-cloud-sdk\VERSION", "$env:ProgramFiles\Google\Cloud SDK\google-cloud-sdk\VERSION", "$env:LOCALAPPDATA\Google\Cloud SDK\google-cloud-sdk\VERSION" | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $v) { return $false }
    try { [version]("$([IO.File]::ReadAllText($v))".Trim()) -ge [version]$Available } catch { $false }
}
# the program as winget knows it: @{ id; version; available } ('' = already the newest), or nothing if winget can't tell
function Find-WingetApp([string]$Name) {
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { return }
    $o = @(& winget.exe list --name $Name --exact --accept-source-agreements --disable-interactivity 2>$null | Where-Object { $_ -match '\swinget\s*$' })
    if ($o.Count -ne 1 -or -not $o[0].StartsWith("$Name ")) { return }
    $c = @($o[0].Substring($Name.Length).Trim() -split '\s+'); if ($c.Count -notin 3, 4 -or $c[0] -notmatch '^[\w.+-]+$' -or $c[1] -notmatch '^\d') { return }
    @{ id = $c[0]; version = $c[1]; available = $(if ($c.Count -eq 4) { $c[2] } else { '' }) }
}
