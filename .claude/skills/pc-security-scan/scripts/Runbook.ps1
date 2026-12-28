#Requires -Version 5.1
<#
.SYNOPSIS  Read-only. Step-by-step instructions for what Set-Hardening.ps1 and Update-Apps.ps1 cannot fix, written for this
           PC (firmware, Windows edition, CPU, motherboard, sign-in type) from the newest scan in output\.
           Writes output\Manual-Fix-Runbook-<PC>.md. Show-Dashboard.ps1 dot-sources it for the same steps.
.EXAMPLE   .\Runbook.ps1
#>
[CmdletBinding()]
param([string]$OutDir)
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }

# checks Set-Hardening.ps1 can fix: the dashboard lists them from its live report instead
$AutoControls = @{
    'SMB signing required' = 'SmbSigning'; 'LLMNR disabled' = 'Llmnr'; 'AutoRun/AutoPlay off' = 'AutoRun'
    'Process-creation auditing' = 'ProcessAudit'; 'PowerShell script-block logging' = 'ScriptBlockLogging'
    'Remote Desktop off (or NLA + VPN only)' = 'RdpOff'; 'UAC set to Always notify' = 'UacAlwaysNotify'; 'Windows Script Host disabled' = 'ScriptHostOff'
}

function Get-LatestScan([string]$Dir) {
    $h = Get-ChildItem -LiteralPath $Dir -Filter 'AttackSurface-*-hardening.csv' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $h) { return $null }
    $stem = $h.FullName -replace '-hardening\.csv$', ''
    $s = @{ Time = $h.LastWriteTime; Html = "$stem.html" }
    foreach ($n in 'hardening', 'todo', 'updates', 'apps', 'findings') { $s[$n] = @(if (Test-Path -LiteralPath "$stem-$n.csv") { Import-Csv -LiteralPath "$stem-$n.csv" }) }
    return $s
}

function Test-CpuTooOldForCet([string]$Cpu) {
    # Intel Core before 11th gen has no CET. Anything else: unknown, so the steps say to look in Windows Security.
    if ($Cpu -notmatch 'i[3579]-(\d{4,5})') { return $false }
    $n = $Matches[1]; $gen = if ($n.Length -eq 5 -or $n[0] -eq '1') { [int]$n.Substring(0, 2) } else { [int]$n.Substring(0, 1) }
    return $gen -lt 11
}

function Get-SystemFacts {
    $os = Get-CimInstance Win32_OperatingSystem; $bb = Get-CimInstance Win32_BaseBoard; $bios = Get-CimInstance Win32_BIOS
    $cpu = "$(@(Get-CimInstance Win32_Processor)[0].Name)".Trim()
    $disk = try { Get-Partition -DriveLetter $env:SystemDrive[0] -ErrorAction Stop | Get-Disk -ErrorAction Stop } catch { $null }
    $tpm = try { (Get-Tpm -ErrorAction Stop).TpmPresent } catch { $false }
    [pscustomobject]@{
        PC = $env:COMPUTERNAME; Edition = $os.Caption -replace '^Microsoft ', ''; Home = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID -like 'Core*'
        Version = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion
        Legacy = $env:firmware_type -eq 'Legacy'; Board = "$($bb.Manufacturer) $($bb.Product)"; Gigabyte = $bb.Manufacturer -match 'Gigabyte'
        Bios = "$($bios.SMBIOSBIOSVersion) ($(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { 'date unknown' }))"; Cpu = $cpu; Intel = $cpu -match 'Intel'; NoCet = Test-CpuTooOldForCet $cpu
        DiskNumber = "$($disk.Number)"; Mbr = "$($disk.PartitionStyle)" -eq 'MBR'; Tpm = [bool]$tpm
        Entra = [bool]((dsregcmd /status 2>$null) -match 'AzureAdJoined\s*:\s*YES'); User = "$env:USERDOMAIN\$env:USERNAME"
    }
}

function Get-ManualSteps([string]$Control, $F, [string]$Fix) {
    $ptt = if ($F.Intel) { 'Intel Platform Trust Technology (PTT)' } else { 'AMD fTPM' }
    $bios = if ($F.Gigabyte) { 'Restart and tap Delete at the Gigabyte logo. Menu names below can differ slightly between BIOS versions.' } else { 'Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options > UEFI Firmware Settings (or tap Delete or F2 while the PC starts).' }
    $def = 'Open Windows Security (Start > type "Windows Security") > Virus & threat protection > Manage settings.'
    $core = 'Open Windows Security > Device security > Core isolation details.'
    switch -Wildcard ($Control) {
        'Secure Boot' {
            if (-not $F.Legacy) { return $bios, 'Find Secure Boot (Boot or Security menu) and set it to Enabled. If it asks, load the factory default keys.', 'Save and exit (usually F10).', 'Check: Start > msinfo32 > Secure Boot State says On.' }
            $s = @("This PC ($($F.Board), BIOS $($F.Bios)) starts in Legacy mode. Secure Boot needs UEFI mode. Allow about an hour and do not start if the power may fail.",
                   'Copy your files to a drive you then unplug, and make a full system image if you can. The disk conversion has no undo.',
                   'Make a Windows 11 USB installer (microsoft.com/software-download/windows11) so you can repair startup if needed.')
            if ($F.Mbr) {
                $s += "Open PowerShell as administrator and test the system disk (changes nothing): mbr2gpt /validate /disk:$($F.DiskNumber) /allowFullOS"
                $s += 'Only if it says "Validation completed successfully", go on. Otherwise stop here.'
                $s += "Convert the system disk: mbr2gpt /convert /disk:$($F.DiskNumber) /allowFullOS    From now on the PC starts only in UEFI mode, so do the next steps straight away."
            }
            $s += $bios
            $s += if ($F.Gigabyte) { 'BIOS tab > CSM Support: Disabled. (No picture afterwards means the graphics card needs a UEFI firmware update, or the CSM setting must go back on.)' } else { 'Boot menu > CSM (or Legacy support): Disabled, boot mode: UEFI.' }
            $s += "While you are here, also turn on $ptt (see the TPM item), so you need only one visit."
            $s += 'Choose "Windows Boot Manager" as the first boot option. Save, exit, and check that Windows starts.'
            $s += 'Go back into the firmware, set Secure Boot to Enabled (load the factory default keys if asked), save and exit.'
            $s += 'Check: Start > msinfo32: BIOS Mode = UEFI and Secure Boot State = On. Then, in an administrator PowerShell, run reagentc /info; if Windows RE is Disabled, run reagentc /enable.'
            return $s
        }
        'TPM 2.0 on' {
            $s = @(); if ($F.Legacy) { $s += 'Do this in the same firmware visit as the Secure Boot item: TPM 2.0 needs UEFI mode.' }
            $s += $bios
            $s += if ($F.Gigabyte -and $F.Intel) { "Peripherals tab > $($ptt): Enabled. If it is missing, look for a newer BIOS on Gigabyte's support page for your exact board and revision ($($F.Board), now $($F.Bios))." } else { "Find $ptt (Security, Advanced or Peripherals menu) and set it to Enabled." }
            return $s + 'Save and exit (F10).' + 'Check: Start > tpm.msc says "The TPM is ready for use", Specification Version 2.0.'
        }
        'Drive encryption' {
            $s = @()
            if ($F.Legacy -or -not $F.Tpm) { $s += "Finish the $(if ($F.Legacy) { 'Secure Boot and ' })TPM item$(if ($F.Legacy) { 's' }) first, so the drive can unlock by itself at startup." }
            if ($F.Home) { $s += 'Settings > Privacy & security > Device encryption: On. (Windows Home has no BitLocker settings page.)' }
            else { $s += 'Start > type "Manage BitLocker" > drive C: > Turn on BitLocker.' }
            $s += 'Save the recovery key BEFORE encrypting. Print it, or save it to a USB stick kept away from the PC. Without it, a firmware change can lock you out for good.'
            if ($F.Entra) { $s += 'This PC is joined to Microsoft Entra: you can also save the key to your work or school account. Check it is there at myaccount.microsoft.com > Devices.' }
            if (-not $F.Home) { $s += 'Choose "Encrypt entire drive" and "New encryption mode", leave "Run BitLocker system check" ticked, and restart.'; $s += 'When C: is done, do the same for your other internal drives and turn on automatic unlock for them.' }
            return $s + 'Check, in an administrator PowerShell: manage-bde -status    C: shows Protection On.'
        }
        'Daily account is Standard*' {
            $s = @('Create the new admin account first, and test it, before you change your own account. Otherwise you can lock yourself out of administration.',
                   'Settings > Accounts > Other users > Add account. For a local account choose "I don''t have this person''s sign-in information" > "Add a user without a Microsoft account". Use a long password you do not use elsewhere.',
                   'Select the new account > Change account type > Administrator.',
                   'Sign out, sign in with the new admin account, and check that it can open PowerShell as administrator.')
            if ($F.Entra) { $s += "Your account ($($F.User)) is a work or school (Entra) account. If an organisation manages this PC, ask its administrator first. Otherwise, as the new admin: net localgroup Administrators ""$($F.User)"" /delete" }
            else { $s += "Signed in as the new admin: Settings > Accounts > Other users > $($F.User) > Change account type > Standard User." }
            return $s + 'Sign back in as yourself. Windows now asks for the admin account''s password when something needs admin rights. That includes these scripts.'
        }
        'Accounts: passkeys*' {
            return 'Start with your main email account: whoever controls it can reset the others.', 'In each account''s security settings, add a passkey, or an authenticator app. Remove SMS codes once the app works.', 'Save the backup codes offline (printed, or in your password manager).', 'Repeat for Microsoft, Google, GitHub, banking, cloud consoles and your domain registrar.', 'In each account, sign out sessions and devices you do not recognise.', 'The scan cannot check this: mark it done here when finished.'
        }
        'Windows updates*' { return 'Settings > Windows Update > Check for updates, and install everything listed.', 'Restart when asked, then check again until it says "You''re up to date".', 'If an update keeps failing: Settings > System > Troubleshoot > Other troubleshooters > Windows Update > Run.' }
        'Updates for other Microsoft products' { return 'Settings > Windows Update > Advanced options.', 'Receive updates for other Microsoft products: On.' }
        'Store app updates' { return 'Open Microsoft Store > your profile picture > Settings.', 'App updates: On.', 'Store > Downloads > Check for updates.' }
        'Antivirus real-time protection' { return 'Open your antivirus program and turn on real-time protection.', 'Update it and run a full scan.' }
        'Defender real-time protection' { return $def, 'Real-time protection: On.', 'If the switch is grey or turns itself off, another antivirus or a policy controls it. If you did not set that up, treat it as a warning sign and run the Microsoft Defender Offline scan.' }
        'Defender Tamper Protection' { return $def, 'Tamper Protection: On.' }
        'Defender signatures current' { return 'Windows Security > Virus & threat protection > Protection updates > Check for updates.' }
        'Recent full scan' { return 'Windows Security > Virus & threat protection > Scan options > Full scan > Scan now. It can take hours; you can keep working.', 'Then, with your work saved: Scan options > Microsoft Defender Antivirus (offline scan) > Scan now. The PC restarts and takes about 15 minutes.' }
        'Block potentially unwanted apps' { return 'Windows Security > App & browser control > Reputation-based protection settings.', 'Potentially unwanted app blocking: On, with both "Block apps" and "Block downloads" ticked.' }
        'Cloud-delivered protection' { return $def, 'Cloud-delivered protection: On. Automatic sample submission: On (this sends suspicious files to Microsoft).' }
        'Network protection' { return 'Open PowerShell as administrator.', 'Run: Set-MpPreference -EnableNetworkProtection Enabled', 'Check (should print 1): (Get-MpPreference).EnableNetworkProtection', 'If a site or app you trust stops working, undo with: Set-MpPreference -EnableNetworkProtection Disabled' }
        'Controlled folder access' { return 'Windows Security > Virus & threat protection > Manage ransomware protection.', 'Controlled folder access: On.', 'When a program you trust is blocked from saving: Allow an app through Controlled folder access > Add an allowed app > Recently blocked apps. Expect this for developer tools and games.' }
        'Attack Surface Reduction rules' {
            return 'Open PowerShell as administrator. Start in audit mode, which only logs what would be blocked.',
                '$ids = ''56a863a9-875e-4185-98a7-b882c64b5ce5'',''9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'',''be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'',''d4f940ab-401b-4efc-aadc-ad5f3c50688a'',''3b576869-a4ec-4529-8536-b80a7769e899'',''75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'',''5beb7efe-fd9a-4556-801d-275e5ffc04cc'',''b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'',''e6db77e5-3df2-4cf1-b95a-636979351e5b''',
                'Run: $ids | ForEach-Object { Add-MpPreference -AttackSurfaceReductionRules_Ids $_ -AttackSurfaceReductionRules_Actions AuditMode }',
                'Use the PC normally for a week. Then see what would have been blocked: Get-WinEvent -FilterHashtable @{ LogName=''Microsoft-Windows-Windows Defender/Operational''; Id=1122 } | Format-List TimeCreated, Message',
                'If nothing you need is listed, set $ids again (step 2) and run: $ids | ForEach-Object { Add-MpPreference -AttackSurfaceReductionRules_Ids $_ -AttackSurfaceReductionRules_Actions Enabled }',
                'Undo one rule: Add-MpPreference -AttackSurfaceReductionRules_Ids <id> -AttackSurfaceReductionRules_Actions Disabled'
        }
        'Firewall (*' { return 'Windows Security > Firewall & network protection.', "Open the $($Control -replace '^Firewall \((.+)\)$', '$1') network and turn Microsoft Defender Firewall On." }
        'Guest account disabled' { return 'Open PowerShell as administrator and run: Disable-LocalUser Guest' }
        'SMBv1 disabled' { return 'Check that no old NAS, printer or scanner uses it: those would stop working until updated.', 'Start > "Turn Windows features on or off" > untick "SMB 1.0/CIFS File Sharing Support" > OK.', 'Restart.' }
        'PowerShell 2.0 removed' { return 'Start > "Turn Windows features on or off" > untick "Windows PowerShell 2.0" > OK.' }
        'LSA protection' { return $core, 'Local Security Authority protection: On.', 'Restart.', 'If the switch is missing, in an administrator PowerShell: reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 2 /f    then restart. (Undo: same command with /d 0.)' }
        'WDigest*' { return 'In an administrator PowerShell: reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f', 'Sign out and in again.', 'Windows leaves this off. If you did not turn it on, look closely at the flagged items in the scan report, then change your password.' }
        'Memory integrity (HVCI)' { return "Check that CPU virtualisation is on: Task Manager > Performance > CPU > Virtualisation: Enabled. If not, turn on $(if ($F.Intel) { 'Intel Virtualization Technology (VT-x)' } else { 'SVM Mode' }) in the firmware.", $core, 'Memory integrity: On. If Windows lists incompatible drivers, update or remove those first.', 'Restart. If a device or game stops working, turn it off again on the same page.' }
        'Kernel-mode stack protection' {
            if ($F.NoCet) { return "Nothing to do on this PC: the processor ($($F.Cpu)) does not have the feature this needs (CET, Intel 11th gen or newer).", 'Mark it done. It is worth turning on when you replace the PC.' }
            return 'Turn on Memory integrity first.', $core, 'Kernel-mode Hardware-enforced Stack Protection: On. If the switch is missing, the processor does not support it.', 'Restart.'
        }
        'Vulnerable driver blocklist' { return $core, 'Microsoft Vulnerable Driver Blocklist: On.', 'Restart.' }
        'Smart App Control' { return 'Windows Security > App & browser control > Smart App Control settings.', 'If it offers On or Evaluation, choose it. If the choice is missing or grey, this Windows build needs a clean install to turn it on: leave it, and mark this done.', 'It blocks unsigned programs, including some developer tools. Skip it if you rely on those.' }
        'SmartScreen' { return 'Windows Security > App & browser control > Reputation-based protection settings.', 'Turn on Check apps and files, SmartScreen for Microsoft Edge, Phishing protection and SmartScreen for Microsoft Store apps.' }
        'Exploit protection (system)' { return 'Windows Security > App & browser control > Exploit protection settings > System settings.', 'Set each entry to "Use default (On)".', 'Restart.' }
        'File extensions visible' { return 'Open File Explorer > View > Show > File name extensions.' }
        'Windows Hello sign-in' { return 'Settings > Accounts > Sign-in options.', 'Set up a PIN, or face or fingerprint if your PC has the hardware.' }
        'Networks set to Public' { return 'Only the networks shown as Private above need a decision. Your own VPN (such as Tailscale), or a home network where you share files or cast to devices, can stay Private: mark this done.', 'For any other: Settings > Network & internet > that connection''s Properties > Network profile type: Public network.' }
        'Saved open Wi-Fi networks' { return 'Settings > Network & internet > Wi-Fi > Manage known networks.', 'Forget each network named above that has no password.' }
        'Recall off' { return 'Settings > Privacy & security > Recall & snapshots.', 'Save snapshots: Off. Then Delete snapshots > Delete all.' }
        'Developer Mode off' { return 'If you build or sideload apps, keep it on and mark this done.', 'Settings > System > For developers (on some versions: System > Advanced) > Developer Mode: Off.' }
        'Shadow copies*' { return 'Start > "Create a restore point" > drive C: > Configure.', 'Turn on system protection, Max Usage 5-10% > OK.', 'Create > give it a name.', 'Restore points do not protect your files. Also copy them regularly to a drive you unplug, or to a cloud backup that keeps old versions.' }
        'Sysmon installed' { return "This PC runs $($F.Edition) $($F.Version). Look under Start > ""Turn Windows features on or off"" for Sysmon and tick it. If it is not listed, download it from learn.microsoft.com/sysinternals/downloads/sysmon", 'Get a settings file, for example sysmonconfig-export.xml from github.com/SwiftOnSecurity/sysmon-config, and read through it.', 'In an administrator PowerShell, in that folder: sysmon -i sysmonconfig-export.xml', 'Check: Get-Service Sysmon*    shows Running. Undo: sysmon -u' }
        'Microsoft baseline: *' {
            if ($Fix -notmatch '^Download') { return 'Open the scan report > Windows checks > "Settings that differ from Microsoft''s security baseline".', 'Make a backup first (Backup-State.ps1). Change only what suits how you use this PC, a few at a time: it is written for managed business PCs.' }
            return 'Optional comparison, not a weakness. Open microsoft.com/en-us/download/details.aspx?id=55319', "Download the $($Control -replace '^Microsoft baseline: ', '') security baseline zip$(if ($Control -like '*Windows 11') { " for version $($F.Version)" }).", "Extract it into its own folder inside: $((Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path)\baselines", 'Scan again.'
        }
        default { return $Fix }
    }
}

function Get-ManualItems($Scan, $F) {
    $new = { param($Priority, $Key, $Task, $Now, $Steps) [pscustomobject]@{ Priority = $Priority; Key = $Key; Task = $Task; Now = $Now; Steps = @($Steps | Where-Object { $_ }) } }
    $firmware = 'Secure Boot', 'TPM 2.0 on', 'Drive encryption'   # these depend on each other, in this order
    $items = @(foreach ($h in $Scan.hardening) {
        if ($h.Status -eq 'Pass' -or $AutoControls.ContainsKey($h.Control) -or ($h.Status -eq 'Unknown' -and $h.Current -match '(?i)admin|elevat')) { continue }
        & $new $h.Priority $h.Control $(if ($h.Task) { $h.Task } else { $h.Control }) $h.Current (Get-ManualSteps $h.Control $F $h.Fix)
    })
    foreach ($t in @($Scan.todo | Where-Object { $_.Area -in 'App', 'Apps', 'Review' -and $_.Task -notmatch '^Install \d+ app update' })) {
        $steps = @($t.How -split ' \| ')
        if ($t.Area -eq 'Apps') {
            $steps = @('Settings > Apps > Installed apps. Uninstall each app below that you do not need. Copy out any projects or saves first. Keep drivers and anything another program uses.') +
                     @($Scan.apps | Where-Object Setting -eq 'Not used recently' | ForEach-Object { "$($_.App): $($_.Current)" })
        } elseif ($t.Area -eq 'Review') {
            $steps = @('For each item: is it software you installed, signed by the maker you expect, at a time you did something? If yes, it is probably harmless. If you do not recognise it, do not delete it yet: look up its SHA256 on virustotal.com.') +
                     @($Scan.findings | Where-Object Severity -in 'High', 'Medium' | Group-Object Severity, Technique, Item | ForEach-Object { $g = $_.Group[0]; "[$($g.Severity)] $($g.Technique): $($g.Item)$(if ($_.Count -gt 1) { " (x$($_.Count))" }). $($g.Action)" })
        }
        # the counts in a title change from scan to scan: leave them out of the key progress is saved under
        & $new $t.Priority "$($t.Area): $($t.Task -replace '\d+', '#')" $t.Task $t.Now $steps | ForEach-Object { $items += $_ }
    }
    # winget's Google Cloud SDK package is a web installer that reinstalls it (TRIAGE.md)
    foreach ($u in @($Scan.updates | Where-Object Id -eq 'Google.CloudSDK')) { $items += & $new 'Should' "update:$($u.Id)" "Update $($u.Name)" "$($u.Installed) -> $($u.Available)" @('Open the Google Cloud SDK Shell from the Start menu.', 'Run: gcloud components update', 'Check: gcloud version') }
    $rank = @{ Must = 0; Should = 1; Optional = 2 }
    # the firmware chain goes with its most important member
    $top = @($items | Where-Object Key -in $firmware | ForEach-Object { $rank[$_.Priority] } | Sort-Object)[0]
    $i = 0
    $items | ForEach-Object { $i++; $fw = $firmware.IndexOf($_.Key); $_ | Add-Member Rank $(if ($fw -ge 0) { $top * 1000 + 900 + $fw } else { $rank[$_.Priority] * 1000 + $i }) }
    return @($items | Sort-Object Rank)
}

function Write-Runbook($Scan, $F, $Items, [string]$Path) {
    $md = @("# Manual fixes for $($F.PC)", '', "Scan: $($Scan.Time.ToString('yyyy-MM-dd HH:mm')). $($F.Edition) $($F.Version), $($F.Board), BIOS $($F.Bios), $($F.Cpu), $(if ($F.Legacy) { 'Legacy BIOS' } else { 'UEFI' }) mode.",
            '', 'This describes the PC''s weak points: keep it private.', '')
    foreach ($it in $Items) {
        $md += "## [$($it.Priority)] $($it.Task)", '', "Now: $($it.Now)", ''
        $n = 0; foreach ($s in $it.Steps) { $n++; $md += "$n. $s" }
        $md += ''
    }
    [IO.File]::WriteAllLines($Path, [string[]]$md, [Text.UTF8Encoding]::new($true))
}

if ($MyInvocation.InvocationName -ne '.') {
    $scan = Get-LatestScan $OutDir; if (-not $scan) { throw "No scan results in $OutDir - run Invoke-Scan.ps1 first." }
    $facts = Get-SystemFacts; $items = Get-ManualItems $scan $facts
    $file = Join-Path (Resolve-Path $OutDir).Path "Manual-Fix-Runbook-$($facts.PC).md"
    Write-Runbook $scan $facts $items $file
    "$($items.Count) manual item(s): $file"
}
