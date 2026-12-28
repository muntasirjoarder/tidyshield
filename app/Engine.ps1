#Requires -Version 5.1
<#
.SYNOPSIS  The TidyShield app's only way to touch the PC. TidyShield.exe runs one command per process:
             read-only:  Scan  Space  Speed
             changes:    Backup  Fix  Undo  Update  Clean  Move  StartOff  StartOn  Net  Block  Unblock
                         DeepScan  Restart  Schedule  Prune
           Arguments arrive as base64 JSON, so no value is ever part of a command line. Every id is checked against the
           last scan or the called script's own list. Progress lines start with @@P, the one result line with @@R;
           anything else is log text. Data (reports, undo records) lives in -DataDir, which only admins can write.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Cmd, [string]$ArgsB64, [Parameter(Mandatory)][string]$DataDir, [string]$Exe)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Root = Split-Path $PSScriptRoot -Parent
$Sec = Join-Path $Root '.claude\skills\pc-security-scan\scripts'; $Spc = Join-Path $Root '.claude\skills\pc-space-speed\scripts'
$A = if ($ArgsB64) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ArgsB64)) | ConvertFrom-Json } else { [pscustomobject]@{} }
$Id = "$($A.id)"
$OutDir = Join-Path $DataDir 'reports'; $UndoDir = Join-Path $DataDir 'undo'; $JailDir = Join-Path $DataDir 'quarantine'
foreach ($d in $OutDir, $UndoDir, $JailDir) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }

function Write-Step([int]$P, [string]$Text) { [Console]::WriteLine('@@P ' + (@{ p = $P; text = $Text } | ConvertTo-Json -Compress)) }
function Write-Result([hashtable]$R) { [Console]::WriteLine('@@R ' + ($R | ConvertTo-Json -Compress -Depth 8)) }
function Save-Json([string]$Name, $Data) {
    $p = Join-Path $DataDir "$Name.json"
    [IO.File]::WriteAllText("$p.new", ($Data | ConvertTo-Json -Depth 8 -Compress), [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $p) { [IO.File]::Replace("$p.new", $p, [NullString]::Value) } else { [IO.File]::Move("$p.new", $p) }
}
function Read-Json([string]$Name) { $p = Join-Path $DataDir "$Name.json"; if (Test-Path -LiteralPath $p) { [IO.File]::ReadAllText($p) | ConvertFrom-Json } }
function Get-Hash([string]$s) { $h = [Security.Cryptography.SHA256]::Create(); try { (-join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() } }
function Out-Log($Lines) { $Lines | ForEach-Object { "$_" } | Where-Object { $_ } | ForEach-Object { [Console]::WriteLine($_) } }
function Get-GB([double]$b) { [math]::Round($b / 1GB, 2) }

# ===================================================================== what the screens say
# kind choice: changes how the PC is used, so "Fix all" leaves it out (TRIAGE.md)
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
$Settings = [ordered]@{
    SmbSigning         = @{ kind = 'setting'; area = 'net'; undo = $true; name = 'Require signed file sharing'; why = 'Stops others on the network tampering with shared files.' }
    Llmnr              = @{ kind = 'setting'; area = 'net'; undo = $true; name = 'Turn off an old way of finding other PCs'; why = 'Attackers on the same network can use it to steal passwords.' }
    AutoRun            = @{ kind = 'setting'; area = 'win'; undo = $true; name = 'Stop USB sticks from opening by themselves'; why = 'Blocks a common way for malware to start.' }
    StaleFirewall      = @{ kind = 'setting'; area = 'net'; undo = $false; level = 'optional'; name = 'Remove leftover firewall openings'; why = 'They belong to programs that are no longer installed. This one can''t be undone here.' }
    ProcessAudit       = @{ kind = 'setting'; area = 'win'; undo = $true; level = 'optional'; name = 'Keep a record of programs that start'; why = 'Helps find out what happened after a problem.' }
    ScriptBlockLogging = @{ kind = 'setting'; area = 'win'; undo = $true; level = 'optional'; name = 'Keep a record of scripts that run'; why = 'Helps find out what happened after a problem.' }
    LogSizes           = @{ kind = 'setting'; area = 'win'; undo = $true; level = 'optional'; name = 'Keep security records for longer'; why = 'Uses up to about 230 MB of disk space.' }
    RdpOff             = @{ kind = 'choice'; area = 'net'; undo = $true; level = 'urgent'; verb = 'Turn off'; name = 'Turn off Remote Desktop'; why = 'You will not be able to connect to this PC from another one.' }
    UacAlwaysNotify    = @{ restart = $true; kind = 'choice'; area = 'win'; undo = $true; verb = 'Turn on'; name = 'Always ask before apps make changes'; why = 'You will see more permission prompts.' }
    ScriptHostOff      = @{ kind = 'choice'; area = 'win'; undo = $true; verb = 'Turn off'; name = 'Turn off old Windows scripts'; why = 'Programs that use .vbs or .js scripts stop working.' }
    WritablePath       = @{ kind = 'choice'; area = 'win'; undo = $false; name = 'Protect program folders anyone can change'; why = 'Only administrators can change those folders afterwards. This one can''t be undone here.' }
}
# Fixes the app makes itself for checks Set-Hardening.ps1 does not cover. control/apps = the scan row it answers, if = only on
# PCs where it works, reg = key, name, value; save/fix/back/ok = anything that is not a registry value
$ps = 'HKLM:\SOFTWARE\Policies'; $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$Browsers = @(@('Google Chrome', 'Google\Chrome', 'Google\Chrome'), @('Microsoft Edge', 'Microsoft\Edge', 'Microsoft\Edge'), @('Brave', 'BraveSoftware\Brave', 'BraveSoftware\Brave-Browser')) | Where-Object { Test-Path -LiteralPath "$env:LOCALAPPDATA\$($_[2])\User Data" }
$OfficeKeys = 'Word', 'Excel', 'PowerPoint' | ForEach-Object { "HKCU:\Software\Microsoft\Office\16.0\$_" } | Where-Object { Test-Path -LiteralPath $_ }
$Npmrc = "$env:USERPROFILE\.npmrc"; $MicrosoftUpdate = '7971f918-a847-4430-9279-4a52d1efe18d'
function Get-Npmrc { if (Test-Path -LiteralPath $Npmrc) { if ((Get-Item -LiteralPath $Npmrc -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '.npmrc is a link to another file.' }; [IO.File]::ReadAllText($Npmrc) } else { '' } }
function Set-Npmrc([string]$Value) {   # only this one line; '' removes it
    $t = (Get-Npmrc) -replace '(?im)^[ \t]*ignore-scripts[ \t]*=.*(\r?\n|$)', ''; if ($Value) { if ($t -and $t -notmatch '\n$') { $t += "`r`n" }; $t += "ignore-scripts=$Value`r`n" }
    [IO.File]::WriteAllText($Npmrc, $t)
}
function New-Mp([string]$Control, [string]$Name, $On, $Off, [string]$Title, [string]$Why, [string]$Kind = 'setting') {   # one Microsoft Defender switch
    @{ control = $Control; kind = $Kind; area = 'win'; undo = $true; verb = $(if ($Kind -eq 'choice') { 'Turn on' }); name = $Title; why = $Why
       save = { "$((Get-MpPreference).$Name)" }.GetNewClosure(); ok = { "$((Get-MpPreference).$Name)" -eq "$On" }.GetNewClosure()
       fix = { $a = @{ $Name = $On }; Set-MpPreference @a }.GetNewClosure(); back = { $a = @{ $Name = $Off }; Set-MpPreference @a }.GetNewClosure() }
}
$Settings += [ordered]@{
    Firewall         = @{ control = 'Firewall (*'; kind = 'setting'; area = 'net'; undo = $true; name = 'Turn on the Windows firewall'; why = 'Blocks unwanted connections from other devices.'
                          save = { @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' } | ForEach-Object Name) }; fix = { Set-NetFirewallProfile -All -Enabled True }; back = { param($s) if ($s) { Set-NetFirewallProfile -Name @($s) -Enabled False } }
                          ok = { -not @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }) } }
    DefenderRealTime = New-Mp 'Defender real-time protection' 'DisableRealtimeMonitoring' $false $true 'Turn antivirus protection on' 'Nothing is checking files as they open.'
    DefenderCloud    = New-Mp 'Cloud-delivered protection' 'MAPSReporting' 2 0 'Use Microsoft''s latest virus information' 'Recognises new malware sooner. Sends details of suspicious files to Microsoft.'
    DefenderPua      = New-Mp 'Block potentially unwanted apps' 'PUAProtection' 1 0 'Block unwanted extra programs' 'Stops toolbars, adware and similar extras.'
    DefenderNetwork  = New-Mp 'Network protection' 'EnableNetworkProtection' 1 0 'Block known dangerous websites in every app' 'Stops any program from reaching known bad addresses.'
    DefenderFolders  = New-Mp 'Controlled folder access' 'EnableControlledFolderAccess' 1 0 'Protect your folders from ransomware' 'Some programs can''t save to Documents until you allow them in Windows Security.' 'choice'
    DefenderUpdate   = @{ control = 'Defender signatures current'; kind = 'update'; area = 'win'; undo = $false; name = 'Update your antivirus'; why = 'It can only recognise malware it has heard of.'; fix = { Update-MpSignature }; ok = { (Get-MpComputerStatus).AntivirusSignatureAge -le 1 } }
    WindowsUpdate    = @{ control = 'Windows updates*'; kind = 'update'; area = 'app'; undo = $false; name = 'Install Windows updates'; why = 'Closes known security holes. Can take a while, and usually needs a restart.'; fix = { Install-WindowsUpdates } }
    MicrosoftUpdates = @{ control = 'Updates for other Microsoft products'; kind = 'setting'; area = 'app'; undo = $true; name = 'Get updates for other Microsoft products'; why = 'Updates Office and other Microsoft apps together with Windows.'
                          fix = { $null = (New-Object -ComObject Microsoft.Update.ServiceManager).AddService2($MicrosoftUpdate, 7, '') }; back = { (New-Object -ComObject Microsoft.Update.ServiceManager).RemoveService($MicrosoftUpdate) }
                          ok = { @((New-Object -ComObject Microsoft.Update.ServiceManager).Services | Where-Object ServiceID -eq $MicrosoftUpdate).Count -gt 0 } }
    SmartScreen      = @{ control = 'SmartScreen'; kind = 'setting'; area = 'win'; undo = $true; name = 'Warn about unsafe downloads'; why = 'Windows checks programs from the internet before they run.'; reg = @(, @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', 'Warn')) }
    LsaProtection    = @{ control = 'LSA protection'; if = { [Environment]::OSVersion.Version.Build -ge 22621 }; kind = 'setting'; area = 'acc'; undo = $true; restart = $true; name = 'Protect passwords in memory'; why = 'Makes it harder for malware to steal your sign-in.'; reg = @(, @($lsa, 'RunAsPPL', 2)) }   # 2 = no firmware lock, so Undo works
    WDigest          = @{ control = 'WDigest*'; kind = 'setting'; area = 'acc'; undo = $true; restart = $true; name = 'Stop Windows keeping readable passwords'; why = 'Malware can read them from memory.'; reg = @(, @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0)) }
    DriverBlocklist  = @{ control = 'Vulnerable driver blocklist'; kind = 'setting'; area = 'win'; undo = $true; restart = $true; name = 'Block unsafe drivers'; why = 'Stops drivers that attackers are known to use.'; reg = @(, @('HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable', 1)) }
    RemoteAdmin      = @{ control = 'Remote UAC*'; kind = 'setting'; area = 'acc'; undo = $true; name = 'Limit administrator access over the network'; why = 'A stolen local password is then less useful to an attacker.'; reg = @(, @("$cv\System", 'LocalAccountTokenFilterPolicy', 0)) }
    InstallerRights  = @{ control = 'AlwaysInstallElevated off'; kind = 'setting'; area = 'win'; undo = $true; name = 'Stop installers getting full control by default'; why = 'Any program could use this to take over the PC.'; reg = @(@("$ps\Microsoft\Windows\Installer", 'AlwaysInstallElevated', 0), @('HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0)) }
    Guest            = @{ control = 'Guest account disabled'; kind = 'setting'; area = 'acc'; undo = $true; name = 'Turn off the Guest account'; why = 'Anyone can use it without a password.'; fix = { Get-LocalUser | Where-Object SID -like '*-501' | Disable-LocalUser }; back = { Get-LocalUser | Where-Object SID -like '*-501' | Enable-LocalUser }; ok = { -not (Get-LocalUser | Where-Object SID -like '*-501').Enabled } }
    FileExtensions   = @{ control = 'File extensions visible'; kind = 'setting'; area = 'win'; undo = $true; name = 'Show file name endings'; why = 'Makes it easier to spot a program posing as a document.'; reg = @(, @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'HideFileExt', 0)) }
    RestorePoints    = @{ control = 'Shadow copies*'; kind = 'setting'; area = 'win'; undo = $false; name = 'Turn on restore points'; why = 'Lets you go back if a change causes trouble. They do not protect your own files.'; fix = { Enable-ComputerRestore -Drive "$env:SystemDrive\"; if (-not @(Get-ComputerRestorePoint)) { Checkpoint-Computer -Description 'TidyShield' -RestorePointType MODIFY_SETTINGS } }; ok = { @(Get-ComputerRestorePoint).Count -gt 0 } }
    OldPowerShell    = @{ control = 'PowerShell 2.0 removed'; kind = 'setting'; area = 'win'; undo = $true; restart = $true; name = 'Remove an old version of PowerShell'; why = 'Attackers use it to avoid security records.'; fix = { $null = Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart }; back = { $null = Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -All -NoRestart } }
    OldFileSharing   = @{ control = 'SMBv1 disabled'; kind = 'choice'; area = 'net'; undo = $true; restart = $true; verb = 'Turn off'; name = 'Turn off old file sharing (SMB 1)'; why = 'Ransomware has spread through it. Very old network drives and scanners stop working.'; fix = { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; $null = Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart }; back = { $null = Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -All -NoRestart; Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force } }
    PublicNetworks   = @{ control = 'Networks set to Public'; kind = 'choice'; area = 'net'; undo = $true; verb = 'Hide'; name = 'Hide this PC on your networks'; why = 'Sharing files and casting stop working there. Leave it if these are only your home network or your own VPN:'; shownow = $true
                          save = { @(Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Private' | ForEach-Object InterfaceAlias) }; fix = { Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Private' | Set-NetConnectionProfile -NetworkCategory Public }
                          back = { param($s) foreach ($n in $s) { Set-NetConnectionProfile -InterfaceAlias $n -NetworkCategory Private } }; ok = { -not @(Get-NetConnectionProfile | Where-Object NetworkCategory -eq 'Private') } }
    Recall           = @{ control = 'Recall off'; kind = 'choice'; area = 'win'; undo = $true; restart = $true; verb = 'Turn off'; name = 'Turn off Recall'; why = 'It keeps pictures of your screen that you can search. The ones it has are deleted.'; reg = @(, @("$ps\Microsoft\Windows\WindowsAI", 'DisableAIDataAnalysis', 1)) }
    DeveloperMode    = @{ control = 'Developer Mode off'; kind = 'choice'; area = 'win'; undo = $true; verb = 'Turn off'; name = 'Turn off Developer Mode'; why = 'Leave it on if you build or test apps on this PC.'; reg = @(, @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock', 'AllowDevelopmentWithoutDevLicense', 0)) }
    BrowserPasswords = @{ apps = '^(Google Chrome|Microsoft Edge|Brave)$'; setting = '^Password saving'; kind = 'choice'; area = 'brow'; undo = $true; level = 'optional'; verb = 'Turn off'; name = 'Stop browsers saving passwords'; why = 'Malware looks there first. Get a password manager before this. Passwords already saved still work. Applies to:'; reg = @($Browsers | ForEach-Object { , @("$ps\$($_[1])", 'PasswordManagerEnabled', 0) }) }
    BrowserDownloads = @{ apps = '^(Google Chrome|Microsoft Edge|Brave)$'; setting = '^Ask where to save'; kind = 'choice'; area = 'brow'; undo = $true; level = 'optional'; verb = 'Turn on'; name = 'Ask before every download'; why = 'A website can then not drop a file on this PC unnoticed. Applies to:'; reg = @($Browsers | ForEach-Object { , @("$ps\$($_[1])", 'PromptForDownloadLocation', 1) }) }
    OfficeMacros     = @{ apps = '^Office (Word|Excel|PowerPoint)$'; setting = '^Macros$'; if = { $OfficeKeys }; kind = 'choice'; area = 'brow'; undo = $true; level = 'optional'; verb = 'Turn on'; name = 'Only run Office macros from known makers'; why = 'Macros you or a colleague wrote stop working unless they are signed. Applies to:'; reg = @($OfficeKeys | ForEach-Object { , @("$_\Security", 'VBAWarnings', 3) }) }
    NpmScripts       = @{ apps = '^npm$'; setting = '^ignore-scripts$'; kind = 'choice'; area = 'app'; undo = $true; level = 'optional'; verb = 'Turn off'; name = 'Stop npm packages running scripts by themselves'; why = 'Malicious packages spread this way. A few packages then need an extra step to install.'
                          save = { [regex]::Match((Get-Npmrc), '(?im)^[ \t]*ignore-scripts[ \t]*=[ \t]*(\S+)').Groups[1].Value }; fix = { Set-Npmrc 'true' }; back = { param($s) Set-Npmrc "$s" }; ok = { (Get-Npmrc) -match '(?im)^ignore-scripts=true' } }
}
function Install-WindowsUpdates {
    $s = New-Object -ComObject Microsoft.Update.Session; Write-Step 5 'Looking for updates'
    $found = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0").Updates   # no drivers, no optional previews
    if (-not $found.Count) { return @{ text = 'Already up to date.' } }
    $list = New-Object -ComObject Microsoft.Update.UpdateColl; foreach ($u in $found) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; $null = $list.Add($u) }
    $d = $s.CreateUpdateDownloader(); $d.Updates = $list; $null = $d.Download()
    $i = $s.CreateUpdateInstaller(); $i.Updates = $list; $r = $i.Install()
    if ($r.ResultCode -notin 2, 3) { throw 'Windows could not install the updates. Restart the PC and try again.' }
    $bad = @(for ($k = 0; $k -lt $list.Count; $k++) { if ($r.GetUpdateResult($k).ResultCode -ne 2) { $list.Item($k).Title } }); if ($bad) { throw "Not installed: $($bad -join '; '). Restart the PC and try again." }
    @{ text = "Installed $($list.Count)"; restart = [bool]$r.RebootRequired }
}
# manual jobs: friendlier words for the common ones; the steps themselves come from Runbook.ps1
$Manual = @{
    'Drive encryption' = @{ cant = 'You have to keep the recovery key yourself, or the drive could lock you out.'; name = 'Encrypt your drive'; why = 'Keeps your files private if the PC is stolen.'; open = 'encryption'; risk = 'Without the recovery key, a locked drive can''t be opened by anyone. Save the key before you start.' }
    'Daily account is Standard (not admin)' = @{ cant = 'It needs a new account with a password only you know.'; name = 'Use a standard account day to day'; why = 'Malware can do less when you are not an administrator.'; open = 'accounts'; area = 'acc'; risk = 'Create and test the new administrator account first. Otherwise you could be left without one.' }
    'Accounts: passkeys / app-based 2FA everywhere' = @{ cant = 'You do this on each website, with your phone.'; name = 'Add a second sign-in step to your accounts'; why = 'A stolen password is then not enough to get in. Start with your email.'; area = 'acc'; risk = 'Save the backup codes. If you lose your phone without them, you can be locked out.' }
    'Secure Boot' = @{ cant = 'It is in the PC''s startup (BIOS) settings, which no app can reach.'; why = 'Stops malware that starts before Windows does.'; risk = 'This can involve converting the system disk, which can''t be undone. Make a full backup first.' }
    'TPM 2.0 on' = @{ cant = 'It is in the PC''s startup (BIOS) settings, which no app can reach.'; name = 'Turn on the security chip (TPM)'; why = 'Lets the PC keep its encryption key safe.' }
    'Memory integrity (HVCI)' = @{ cant = 'Windows'' own page checks your drivers first. Without that check the PC might not start.'; why = 'Stops malware from getting into the core of Windows.'; open = 'security'; risk = 'Some old devices and games stop working. You can turn it off again on the same page.' }
    'Networks set to Public' = @{ name = 'Check which networks you trust'; why = 'Public hides this PC from others on the network.'; open = 'network'; area = 'net' }
    'Updates for other Microsoft products' = @{ why = 'Updates Office and other Microsoft apps together with Windows.'; open = 'update'; area = 'app' }
    'Windows updates recent' = @{ why = 'Closes known security holes.'; open = 'update'; area = 'app' }
    'Windows updates: nothing waiting' = @{ why = 'Closes known security holes.'; open = 'update'; area = 'app' }
    'Store app updates' = @{ why = 'Keeps apps from the Microsoft Store up to date.'; open = 'store'; area = 'app' }
    'Antivirus real-time protection' = @{ why = 'Nothing is checking files as they open.'; open = 'security' }
    'Defender real-time protection' = @{ why = 'Nothing is checking files as they open.'; open = 'security' }
    'Defender Tamper Protection' = @{ cant = 'Windows stops apps from changing this.'; why = 'Stops malware from switching off your antivirus.'; open = 'security' }
    'Smart App Control' = @{ cant = 'Windows stops apps from changing this.'; why = 'Blocks unknown programs. On many PCs it can only be turned on after a clean install.'; open = 'security' }
    'Kernel-mode stack protection' = @{ why = 'Extra protection for the core of Windows.'; open = 'security' }
    'SmartScreen' = @{ why = 'Warns you about unsafe downloads and websites.'; open = 'security' }
    'Windows Hello sign-in' = @{ cant = 'It needs your PIN, face or finger.'; why = 'Safer and quicker than typing a password.'; open = 'signin'; area = 'acc' }
    'Shadow copies / restore points exist' = @{ name = 'Turn on restore points'; why = 'Lets you go back if a change causes trouble.' }
    'Saved open Wi-Fi networks' = @{ why = 'Your PC could join a fake network with the same name.'; open = 'network'; area = 'net' }
}
$Tactics = [ordered]@{
    'Initial Access' = 'Risky downloads and Office macros'; 'Execution' = 'Programs and scripts that ran'; 'Persistence' = 'Things that start by themselves'
    'Privilege Escalation' = 'Ways to become administrator'; 'Defense Evasion' = 'Protection being switched off'; 'Credential Access' = 'Password theft'
    'Discovery' = 'Network snooping tools'; 'Lateral Movement' = 'Remote control'; 'Collection' = 'Camera, microphone and copied files'
    'Command and Control' = 'Suspicious connections'; 'Exfiltration' = 'Data being sent out'; 'Impact' = 'Ransomware and coin miners'
}
# Only these, and only when rated High, open the "someone may have got in" screen. Other High findings are often normal
# software (scripts, cleared logs, forced extensions on work PCs): they go to the list to look over instead.
$StrongRx = 'Winlogon|HKCU Shell|AppInit DLLs|AppCert DLLs|LSA package|Port monitor|Office test DLL|Accessibility backdoor|Office spawned a shell|ClickFix|Attack tool executed|Ransom note|Cryptominer|Credential dump file|T1136\.001 Local account'
$ScanSteps = 'Getting ready', 'Checking what starts by itself', 'Checking what starts by itself', 'Checking scheduled tasks', 'Checking services and drivers', 'Looking for hidden startup tricks', 'Checking who can become administrator',
             'Checking programs that ran', 'Checking your protection', 'Checking for password theft', 'Checking remote access', 'Checking camera and microphone use', 'Checking connections', 'Checking for ransomware', 'Checking recent files', 'Checking Office settings',
             'Reading the Windows records', 'Checking your apps', 'Looking up known flaws', 'Checking Windows settings', 'Writing the report'

function Get-Area([string]$Control) {
    if ($Control -match 'Firewall|SMB|LLMNR|Remote Desktop|Network|Wi-Fi') { 'net' } elseif ($Control -match 'account|Hello|WDigest|UAC') { 'acc' } elseif ($Control -match '(?i)update|\bStore\b') { 'app' } else { 'win' }
}
function Get-FindingPath($f) {
    foreach ($s in $f.Item, $f.Detail) { foreach ($m in [regex]::Matches("$s", '[A-Za-z]:\\[^"|<>*?\r\n]+?\.(exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js|jar|hta)(?![\w.])')) { if (Test-Path -LiteralPath $m.Value -PathType Leaf) { return $m.Value } } }
}
# a program may be locked away only if it is an ordinary, unsigned file outside Windows
function Test-CanBlock([string]$Path) {
    if (-not $Path -or $Path -like "$env:SystemRoot\*" -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    return (Get-AuthenticodeSignature -LiteralPath $Path).Status -ne 'Valid'
}
function ConvertTo-Level([string]$Priority) { @{ Must = 'urgent'; Should = ''; Optional = 'optional' }[$Priority] }

# what this PC is, found again at every scan, and what that changes about the advice
function Get-PcProfile($F) {
    $av = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Where-Object { ($_.productState -shr 12) -band 1 } | ForEach-Object displayName | Select-Object -Unique)
    $web = @(Get-ChildItem 'HKLM:\SOFTWARE\Clients\StartMenuInternet', 'HKCU:\SOFTWARE\Clients\StartMenuInternet' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.GetValue(''))" } | Where-Object { $_ -and $_ -ne 'Internet Explorer' } | Select-Object -Unique)
    $battery = [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue); $domain = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
    $work = $domain -or [bool]((dsregcmd /status 2>$null) -match '^\s*MdmUrl\s*:\s*http')
    $notes = @(if ($work) { 'Your workplace or school manages this PC. It can undo changes made here, so ask its IT team first.' }
               if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { 'App updates could not be checked, because Windows'' own installer (winget) is missing. Install "App Installer" from the Microsoft Store, then scan again.' }
               if (-not $av) { 'No antivirus reported itself as on. Open Windows Security and check.' }
               if ($battery -and -not $domain) { 'This is a laptop, so encrypting the drive matters more: it can be lost or stolen.' })
    @{ facts = @("$($F.Edition) $($F.Version)", $(if ($battery) { 'Laptop' } else { 'Desktop PC' }), $(if ($av) { "Antivirus: $($av -join ', ')" }), $(if ($web) { "Browsers: $($web -join ', ')" }) | Where-Object { $_ }); notes = $notes }
}

function New-ScanModel($Scan, $Facts, [string[]]$Hardening, [bool]$Online, [string]$CallRx) {
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($l in $Hardening) {
        if ($l -notmatch '^(TODO|ERROR)\s+(\w+)\s+(.*)$' -or -not $Settings.Contains($Matches[2])) { continue }
        $n = $Matches[2]; $s = $Settings[$n]
        $items.Add(@{ id = $n; sec = 'fix'; kind = $s.kind; area = $s.area; name = $s.name; why = $s.why; level = "$($s.level)"; verb = $(if ($s.verb) { $s.verb } else { 'Fix' }); undo = $s.undo; restart = [bool]$s.restart })
    }
    foreach ($u in $Scan.updates) {
        if (Test-AlreadyNewest $u.Id $u.Available) { continue }
        if ($u.Id -notmatch '^[\w.+-]+$' -or $u.Id -eq 'Google.CloudSDK') { continue }   # shortened ids can't be used; the SDK is a manual job (TRIAGE.md)
        $call = $u.Id -match $CallRx
        $items.Add(@{ id = "update:$($u.Id)"; sec = 'fix'; kind = $(if ($call) { 'choice' } else { 'update' }); area = 'app'; name = "$($u.Name)"; verb = 'Update'; undo = $false; level = ''
                      why = "Version $($u.Installed) to $($u.Available)." + $(if ($call) { ' Large, or needs other programs closed first.' }) })
    }
    # scan rows the app can fix itself become buttons; the steps stay with them in case the fix fails
    $auto = @($Settings.Keys | Where-Object { ($Settings[$_].control -or $Settings[$_].apps) -and (-not $Settings[$_].if -or (& $Settings[$_].if)) })
    $new = { param($n, $m, $on) $s = $Settings[$n]; @{ id = $n; sec = 'fix'; kind = $s.kind; area = $s.area; name = $s.name; why = "$($s.why) $on".Trim(); level = $(if ($s.level) { $s.level } elseif ($m) { ConvertTo-Level $m.Priority } else { '' })
                                                          verb = $(if ($s.verb) { $s.verb } elseif ($s.kind -eq 'update') { 'Update' } else { 'Fix' }); undo = $s.undo; restart = [bool]$s.restart; steps = @(if ($m) { $m.Steps }); now = "$($m.Now)" } }
    $bad = @($Scan.apps | Where-Object Status -in 'Fail', 'Warn')
    foreach ($n in $auto) {
        $s = $Settings[$n]; if (-not $s.apps) { continue }
        $on = @($bad | Where-Object { $_.App -match $s.apps -and $_.Setting -match $s.setting } | ForEach-Object App | Select-Object -Unique); if ($on) { $items.Add((& $new $n $null $(if ($n -ne 'NpmScripts') { "$($on -join ', ')." }))) }
    }
    foreach ($m in (Get-ManualItems $Scan $Facts)) {
        $n = @($auto | Where-Object { $Settings[$_].control -and $m.Key -like $Settings[$_].control })[0]
        if ($n) { if (-not @($items | Where-Object { $_.id -eq $n })) { $items.Add((& $new $n $m $(if ($Settings[$n].shownow) { $m.Now -replace '[^;]+: Public(; )?', '' -replace ': Private', '' -replace '[; ]+$', '.' }))) }; continue }
        $cant = ''
        if ($m.Key -like 'Apps: Uninstall*') {   # one button for each app; steps only for those the app can't remove safely
            $left = @(foreach ($a in @($Scan.apps | Where-Object Setting -eq 'Not used recently')) {
                if (-not (Test-CanUninstall $a.App)) { "$($a.App): $($a.Current)"; continue }
                $items.Add(@{ id = "uninstall:$($a.App)"; sec = 'fix'; kind = 'choice'; area = 'app'; name = $a.App; verb = 'Uninstall'; undo = $false; level = 'optional'; why = "$($a.Current). Keep it if a device, such as a printer, or another program needs it."
                              steps = @('Open Settings > Apps > Installed apps.', "Find $($a.App), select the three dots, then Uninstall."); now = "$($a.Current)" })
            })
            if (-not $left) { continue }
            $m.Task = "Uninstall apps you no longer need ($($left.Count))"; $m.Now = $left -join '; '; $m.Steps = @($m.Steps[0]) + $left
            $cant = 'Other programs could have changed these uninstallers, so the app does not run them as administrator.'
        }
        if ($m.Key -like 'App: Update *' -and ($w = Find-WingetApp ($m.Task -replace '^Update '))) {
            # nothing newer = nothing to do: the published flaw has no fix yet
            if ($w.available -and -not @($items | Where-Object { $_.id -eq "update:$($w.id)" })) { $items.Add(@{ id = "update:$($w.id)"; sec = 'fix'; kind = $(if ($w.id -match $CallRx) { 'choice' } else { 'update' }); area = 'app'; name = ($m.Task -replace '^Update '); verb = 'Update'; undo = $false; level = ''; why = "Version $($w.version) to $($w.available). $($m.Now)." }) }
            continue
        }
        if ($m.Key -match '^App: (.+): change # settings?$') {   # keep only the settings no button covers
            $app = $Matches[1]; $names = @($m.Now -split '; '); $keep = @(0..($names.Count - 1) | Where-Object { $x = $names[$_]; -not @($auto | Where-Object { $Settings[$_].apps -and $app -match $Settings[$_].apps -and $x -match $Settings[$_].setting }) })
            if (-not $keep) { continue }
            $m.Steps = @($m.Steps)[$keep]; $m.Now = $names[$keep] -join '; '; $m.Task = "$($app): change $($keep.Count) setting$(if ($keep.Count -gt 1) { 's' })"
            if (-not ($names[$keep] -notmatch '^Extensions')) { $m.Task = "$($app): look over your extensions"; $cant = 'Only you know which ones you use.' } elseif ($app -in 'Google Chrome', 'Microsoft Edge', 'Brave') { $cant = 'On a home PC the browser ignores this setting when another program changes it.' }
        }
        if ($m.Key -eq 'update:Google.CloudSDK' -and @($Scan.updates | Where-Object { $_.Id -eq 'Google.CloudSDK' -and (Test-AlreadyNewest $_.Id $_.Available) })) { continue }
        if ($m.Key -like 'Microsoft baseline:*' -or $m.Key -like 'Review:*' -or ($m.Key -eq 'Kernel-mode stack protection' -and $Facts.NoCet)) { continue }
        $x = $Manual[$m.Key]; if (-not $x) { $x = @{} }; if (-not $cant) { $cant = "$($x.cant)" }
        $app = $m.Key -match '^(App|Apps):|^update:'
        $items.Add(@{ id = "manual:$($m.Key)"; sec = 'fix'; kind = 'manual'; cant = $cant; level = (ConvertTo-Level $m.Priority); undo = $true; now = "$($m.Now)"; steps = @($m.Steps); risk = "$($x.risk)"; open = "$($x.open)"
                      area = $(if ($x.area) { $x.area } elseif ($m.Key -match '(?i)^App: .*(Chrome|Edge|Brave|Firefox|Office).*setting') { 'brow' } elseif ($app) { 'app' } else { Get-Area $m.Key })
                      name = $(if ($x.name) { $x.name } else { $m.Task }); why = $(if ($x.why) { $x.why } elseif ($m.Task -match 'setting') { 'Safer settings for this app.' } elseif ($m.Task -match '^Update') { 'A newer version is available.' } else { "$($m.Now)" }) })
    }
    $flagged = @($Scan.findings | Where-Object Severity -in 'High', 'Medium' | Select-Object -First 300)
    $second = Get-SecondLook @($flagged | Where-Object { -not ($_.Severity -eq 'High' -and $_.Technique -match $StrongRx) }) $OutDir   # strong signs are never explained away
    $signs = @(foreach ($f in $flagged) {
        $p = Get-FindingPath $f
        @{ fp = $f.Fingerprint; sev = $f.Severity; tactic = $f.Tactic; what = ($f.Technique -replace '^[T\d./ ,]+', ''); item = "$($f.Item)"; detail = "$($f.Detail)"; action = "$($f.Action)"
           strong = ($f.Severity -eq 'High' -and $f.Technique -match $StrongRx); ok = "$($second[$f.Fingerprint])"; group = $(if ($p) { Get-SignGroup $p } else { '' }); path = "$p"; canBlock = (Test-CanBlock $p) }
    })
    $ok = @{ intr = @(); win = @(); acc = @(); app = @(); net = @(); brow = @() }
    foreach ($h in ($Scan.hardening | Where-Object Status -eq 'Pass')) { $ok[(Get-Area $h.Control)] += $h.Control }
    foreach ($g in ($Scan.apps | Group-Object App)) { if (-not @($g.Group | Where-Object Status -ne 'Pass')) { $ok[$(if ($g.Name -match 'Chrome|Edge|Brave|Firefox|Office') { 'brow' } else { 'app' })] += $g.Name } }
    @{ time = $Scan.Time.ToString('o'); online = $Online; pc = (Get-PcProfile $Facts); report = [IO.Path]::GetFileName($Scan.Html); items = $items.ToArray(); signs = $signs; ok = $ok
       tactics = @($Tactics.Keys | ForEach-Object { @{ id = $_; name = $Tactics[$_] } }) }
}

# ===================================================================== undo records for settings
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
$wsh = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings'
$RegValues = @{
    Llmnr = @(, @("$pol NT\DNSClient", 'EnableMulticast')); AutoRun = @(, @("$cv\Explorer", 'NoDriveTypeAutoRun')); ScriptBlockLogging = @(, @("$pol\PowerShell\ScriptBlockLogging", 'EnableScriptBlockLogging'))
    ProcessAudit = @(, @("$cv\System\Audit", 'ProcessCreationIncludeCmdLine_Enabled')); RdpOff = @(, @('HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections'))
    UacAlwaysNotify = @(@("$cv\System", 'ConsentPromptBehaviorAdmin'), @("$cv\System", 'PromptOnSecureDesktop'))
    ScriptHostOff = @(@($wsh[0], 'Enabled'), @($wsh[0], 'IgnoreUserSettings'), @($wsh[1], 'Enabled'), @($wsh[1], 'IgnoreUserSettings'))
}
$AuditGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; $Logs = 'Security', 'Microsoft-Windows-PowerShell/Operational'; $RdpGroup = '@FirewallAPI.dll,-28752'
function Save-Undo([string]$Name) {
    $s = $Settings[$Name]; $u = @{ state = $(if ($s.save) { & $s.save } else { $null }); reg = @(foreach ($r in @($RegValues[$Name]) + @($s.reg) | Where-Object { $_ }) { $v = Get-ItemProperty -LiteralPath $r[0] -Name $r[1] -ErrorAction SilentlyContinue; @{ key = $r[0]; name = $r[1]; value = $(if ($v) { $v.($r[1]) } else { $null }) } }) }
    switch ($Name) {
        'SmbSigning'   { $u.smb = [bool](Get-SmbServerConfiguration).RequireSecuritySignature }
        'ProcessAudit' { $t = Join-Path $UndoDir 'audit.tmp'; Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue; auditpol /backup "/file:$t" | Out-Null
                         $u.audit = [bool](Select-String -LiteralPath $t -Pattern "$([regex]::Escape($AuditGuid)).*,[13]\s*$" -Quiet); Remove-Item -LiteralPath $t -Force }   # numbers, because the words are in the Windows language
        'LogSizes'     { $u.logs = @($Logs | ForEach-Object { (New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $_).MaximumSizeInBytes }) }
        'RdpOff'       { $u.rules = @(Get-NetFirewallRule -Group $RdpGroup -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True' | ForEach-Object Name) }
    }
    [IO.File]::WriteAllText((Join-Path $UndoDir "$Name.json"), ($u | ConvertTo-Json -Depth 5))
}
function Set-Setting([string]$Name) {
    $s = $Settings[$Name]; $r = @{ ok = $true }
    foreach ($v in $s.reg) { if (-not (Test-Path -LiteralPath $v[0])) { New-Item -Path $v[0] -Force | Out-Null }; New-ItemProperty -LiteralPath $v[0] -Name $v[1] -Value $v[2] -PropertyType $(if ($v[2] -is [string]) { 'String' } else { 'DWord' }) -Force | Out-Null }
    if ($s.fix) { $x = & $s.fix; if ($x -is [hashtable]) { $r += $x } }
    foreach ($v in $s.reg) { if ("$((Get-ItemProperty -LiteralPath $v[0] -Name $v[1] -ErrorAction SilentlyContinue).($v[1]))" -ne "$($v[2])") { throw 'Windows did not accept the change.' } }
    if ($s.ok -and -not (& $s.ok)) { throw 'The change did not stay. Another program or your workplace may control this setting.' }
    $r
}
function Restore-Setting([string]$Name) {
    $f = Join-Path $UndoDir "$Name.json"; if (-not (Test-Path -LiteralPath $f)) { throw 'There is no saved earlier value for this setting.' }
    $u = [IO.File]::ReadAllText($f) | ConvertFrom-Json
    foreach ($r in $u.reg) {
        if ($null -eq $r.value) { Remove-ItemProperty -LiteralPath $r.key -Name $r.name -ErrorAction SilentlyContinue }
        else { if (-not (Test-Path -LiteralPath $r.key)) { New-Item -Path $r.key -Force | Out-Null }; New-ItemProperty -LiteralPath $r.key -Name $r.name -Value $r.value -PropertyType $(if ($r.value -is [string]) { 'String' } else { 'DWord' }) -Force | Out-Null }
    }
    if ($null -ne $u.smb) { Set-SmbServerConfiguration -RequireSecuritySignature ([bool]$u.smb) -Force }
    if ($null -ne $u.audit -and -not $u.audit) { auditpol /set /subcategory:$AuditGuid /success:disable | Out-Null }
    for ($i = 0; $u.logs -and $i -lt $u.logs.Count; $i++) { $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $Logs[$i]; $c.MaximumSizeInBytes = [int64]$u.logs[$i]; $c.SaveChanges() }
    foreach ($r in $u.rules) { Enable-NetFirewallRule -Name $r }
    if ($Settings[$Name].back) { $null = & $Settings[$Name].back $u.state }
    Remove-Item -LiteralPath $f -Force
}

# ===================================================================== startup apps
function Get-StartId($e) { 'boot:' + (Get-Hash "$($e.Where)|$($e.Name)") }
function Find-Startup([string]$StartId) { $e = @(Get-StartupEntries | Where-Object { (Get-StartId $_) -eq $StartId }); if ($e.Count -ne 1) { throw 'This app is no longer in the startup list. Check again.' }; $e[0] }
$StartKeep = '(?i)SecurityHealth|Defender|Sophos|Avast|AVG|Norton|McAfee|Bitdefender|Kaspersky|ESET|Malwarebytes|Trend ?Micro|RTHDV|RtkAud|Realtek|Audio'
$StartOffRx = '(?i)Steam|Discord|Slack|Spotify|Teams|Zoom|Epic|EdgeAutoLaunch|Adobe|GoogleUpdate|Google Update|Skype|iTunesHelper|CCleaner|OneNote|EADM|EALauncher|GogGalaxy|Opera.*Assistant|Cortana'

# ===================================================================== commands
$locked = $false; $mutex = New-Object Threading.Mutex($false, 'Global\TidyShieldEngine')
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'TidyShield is already busy with something else on this PC. Try again when it has finished.' }
    switch ($Cmd) {
        'Scan' {
            $t0 = Get-Date; Write-Step 1 'Getting ready'
            if (-not $env:NVD_API_KEY) { $env:NVD_API_KEY = [Environment]::GetEnvironmentVariable('NVD_API_KEY', 'User') }
            $p = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Root 'pc_attack_surface_scan.ps1'), '-OutDir', $OutDir, '-NoOpen'); if (-not $A.online) { $p += '-SkipCveLookup' }
            # Windows keeps logs of the version before an app update: keep those scripts, to recognise them. DataDir is admin-only
            $own = Join-Path $DataDir 'own'; if (-not (Test-Path -LiteralPath $own)) { New-Item -ItemType Directory $own | Out-Null }; $p += '-OwnDir', $own
            foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -Filter *.ps1 -File) { $c = Join-Path $own ((Get-FileHash -LiteralPath $f.FullName).Hash.Substring(0, 24) + '.ps1'); Copy-Item -LiteralPath $f.FullName $c -Force; (Get-Item -LiteralPath $c).LastWriteTime = $t0 }
            Get-ChildItem -LiteralPath $own -File | Where-Object LastWriteTime -lt $t0.AddDays(-60) | Remove-Item -Force
            $ErrorActionPreference = 'Continue'   # 5.1 turns a native program's stderr into errors
            & "$PSHOME\powershell.exe" @p 2>&1 | ForEach-Object {
                $l = "$_"; [Console]::WriteLine($l)
                if ($l -match '^\s*(\d+)\s+\S\s.+\+\d+s\s*$') { $n = [int]$Matches[1]; Write-Step ([math]::Min(90, 2 + 4 * $n)) $ScanSteps[[math]::Min($n, $ScanSteps.Count) - 1] }
            }
            $code = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
            Write-Step 92 'Working out what to fix'
            . (Join-Path $Sec 'Runbook.ps1') -OutDir $OutDir
            . (Join-Path $PSScriptRoot 'SecondLook.ps1')
            Write-Step 95 'Checking the flagged items a second time'
            $scan = Get-LatestScan $OutDir
            if ($code -ne 0 -or -not $scan -or $scan.Time -lt $t0.AddSeconds(-2)) { throw "The scan did not finish (code $code)." }
            $hard = @(& (Join-Path $Sec 'Set-Hardening.ps1') -OutDir $OutDir); Out-Log $hard
            Save-Json 'scan' (New-ScanModel $scan (Get-SystemFacts) $hard ([bool]$A.online) '^(OpenJS\.NodeJS|Microsoft\.WSL|Microsoft\.VisualStudio)')
            Write-Result @{ ok = $true }
        }
        'Space' {
            . (Join-Path $Spc 'Lib.ps1')
            $sys = $env:SystemDrive
            $names = @{ UserTemp = 'Your temporary files|Older than 2 days.'; WindowsTemp = 'Windows temporary files|Older than 2 days.'; UpdateDownloads = 'Windows Update downloads|Windows downloads them again if needed.'
                        DeliveryOptimization = 'Update files kept for other PCs|Only used to share updates.'; ErrorReports = 'Crash and error reports|Only useful if you are looking into a crash.'
                        RecycleBin = 'Recycle Bin|Look inside first. This cannot be undone.'; ComponentStore = 'Old Windows components|Takes 5 to 15 minutes. The size is only known afterwards.'
                        huggingface = 'Downloaded AI models (Hugging Face)|They load more slowly from a hard drive.'; ollama = 'Downloaded AI models (Ollama)|They load more slowly from a hard drive.'
                        playwright = 'Test browsers (Playwright)|Keep working after the move.'; puppeteer = 'Test browsers (Puppeteer)|Keep working after the move.'; gradle = 'Gradle files|Keep working after the move.' }
            $vols = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.Size -gt 5GB } | Sort-Object DriveLetter)
            $other = @($vols | Where-Object { "$($_.DriveLetter):" -ne $sys })
            $buckets = @(Get-Buckets); $n = 0
            $items = foreach ($b in $buckets) {
                $n++; Write-Step ([int](60 * $n / $buckets.Count)) 'Looking for files to clean'
                $gb = Get-GB (($b.Paths | ForEach-Object { Get-DirBytes $_ $b.Age $b.Exclude } | Measure-Object -Sum).Sum)
                if ($b.Name -ne 'ComponentStore' -and ($gb -lt 0.05 -or $b.Paths[0] -notlike "$sys*")) { continue }
                $move = $b.Mode -eq 'move'; if ($move -and -not $other) { continue }
                $t = "$($names[$b.Name])" -split '\|'; if (-not $t[0]) { $t = "Developer downloads ($($b.Name))", 'Downloaded again when a tool needs them.' }
                @{ id = "space:$($b.Name)"; sec = 'space'; kind = $(if ($move) { 'move' } else { 'clean' }); name = $t[0]; why = $t[1]; gb = $(if ($b.Name -eq 'ComponentStore') { $null } else { $gb })
                   verb = $(if ($move) { 'Move' } else { 'Clean' }); undo = $false; sel = ($b.Area -eq 'Clean' -and $b.Name -notin 'RecycleBin', 'ComponentStore') }
            }
            $usf = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'; $big = [System.Collections.Generic.List[object]]::new(); $files = @{}; $seen = @{}
            $known = [ordered]@{ Desktop = 'Desktop'; Documents = 'Personal'; Downloads = '{374DE290-123F-4565-9164-39C4925E467B}'; Pictures = 'My Pictures'; Videos = 'My Video'; Music = 'My Music' }; $n = 0
            foreach ($k in $known.Keys) {
                $n++; Write-Step (60 + 6 * $n) "Measuring your $k folder"
                $p = [Environment]::ExpandEnvironmentVariables("$($usf.($known[$k]))"); if (-not $p -and $k -eq 'Downloads') { $p = "$env:USERPROFILE\Downloads" }
                if (-not $p -or $seen[$p] -or -not (Test-Path -LiteralPath $p)) { continue }; $seen[$p] = 1
                $files[$p.Substring(0, 2).ToUpper()] += Get-DirBytes $p -BigFiles $big
            }
            Save-Json 'space' @{ time = (Get-Date).ToString('o'); sys = $sys; items = @($items)
                drives = @($vols | ForEach-Object { $d = "$($_.DriveLetter):"; @{ id = $d; label = "$($_.FileSystemLabel)"; size = Get-GB $_.Size; free = Get-GB $_.SizeRemaining; files = Get-GB ([double]$files[$d]) } })
                big = @($big | Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object { @{ name = $_.Name; path = $_.FullName; folder = $_.Directory.Name; gb = Get-GB $_.Length } }) }
            Write-Result @{ ok = $true }
        }
        'Speed' {
            . (Join-Path $Spc 'Lib.ps1')
            Write-Step 15 'Reading how long this PC takes to start'
            $since = (Get-Date).AddDays(-30); $log = 'Microsoft-Windows-Diagnostics-Performance/Operational'
            function Get-Ev([hashtable]$f, [int]$Max) { @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction SilentlyContinue) }
            function Get-Fields($e) { $h = @{}; foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[$d.Name] = $d.'#text' }; $h }
            $boots = @(Get-Ev @{ LogName = $log; Id = 100 } 8 | ForEach-Object { $d = Get-Fields $_; @{ time = $_.TimeCreated.ToString('o'); s = [math]::Round([int]$d.BootTime / 1000) } })
            $slow = @{}; Get-Ev @{ LogName = $log; Id = 101; StartTime = $since } 500 | ForEach-Object { $d = Get-Fields $_; foreach ($k in @("$($d.Name)".ToLower(), "$($d.FriendlyName)".ToLower() | Where-Object { $_ } | Select-Object -Unique)) { if (-not $slow[$k]) { $slow[$k] = @() }; $slow[$k] += [int]$d.TotalTime } }
            Write-Step 45 'Checking what starts by itself'
            $items = foreach ($e in Get-StartupEntries) {
                $exe = Get-ExePath $e.Command; $leaf = "$(Split-Path $exe -Leaf)".ToLower()
                $desc = if (Test-Path -LiteralPath $exe -PathType Leaf) { "$([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileDescription)".Trim() } else { '' }
                $name = if ($e.Name -like 'MicrosoftEdgeAutoLaunch*') { 'Edge preloading' } elseif ($desc -and $desc.Length -le 45) { $desc } else { $e.Name -replace '\.lnk$' }
                $ms = if ($slow[$leaf]) { $slow[$leaf] } elseif ($desc) { $slow[$desc.ToLower()] }; $all = "$($e.Name) $desc $exe"; $keep = $all -match $StartKeep
                @{ id = (Get-StartId $e); sec = 'speed'; kind = 'boot'; name = $name; why = $(switch -Wildcard ("$(Get-Publisher $exe)") { '(file missing)' { 'The program itself is gone.' } '(unreadable)' { 'Maker not known.' } '(unsigned*' { 'Maker not confirmed.' } default { $_ } }); on = [bool]$e.Enabled; keep = $keep; rec = (-not $keep -and $all -match $StartOffRx)
                   s = $(if ($ms) { [math]::Round(($ms | Measure-Object -Average).Average / 1000, 1) } else { $null }); times = @($ms | Where-Object { $_ }).Count; undo = $true; verb = 'Turn off' }
            }
            Write-Step 70 'Checking the disks, heat and memory'
            $health = [System.Collections.Generic.List[object]]::new()
            foreach ($d in Get-PhysicalDisk) {
                $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; $good = $d.HealthStatus -eq 'Healthy' -and -not ($r -and $r.Wear -gt 80); $hot = $r -and $r.Temperature -gt $(if ($d.MediaType -eq 'HDD') { 50 } else { 70 })
                $health.Add(@{ name = "Disk: $($d.FriendlyName)"; text = (@($(if ($good) { 'No problems reported.' } else { "Windows reports: $($d.HealthStatus). Back up your files now." }); $(if ($r -and $r.Temperature) { "$($r.Temperature) " + [char]176 + 'C.' }); $(if ($r -and $null -ne $r.Wear -and $d.MediaType -eq 'SSD') { "$($r.Wear)% of its life used." })) | Where-Object { $_ }) -join ' '; ok = ($good -and -not $hot) })
            }
            $lim = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 37; StartTime = $since } 500).Count
            $health.Add(@{ name = 'Processor'; ok = ($lim -eq 0); text = $(if ($lim) { "Slowed down by heat or power limits $lim times in 30 days. Clean out dust and check the fan." } else { 'Not slowed down by heat in the last 30 days.' }) })
            $os = Get-CimInstance Win32_OperatingSystem; $mem = [math]::Round(100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize))
            $top = Get-Process | Group-Object ProcessName | Sort-Object { ($_.Group | Measure-Object WorkingSet64 -Sum).Sum } -Descending | Select-Object -First 1
            $health.Add(@{ name = 'Memory'; ok = ($mem -lt 85); text = "$mem% of $([math]::Round($os.TotalVisibleMemorySize / 1MB)) GB in use. $($top.Name) uses the most." })
            $bad = @(Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since } 200).Count
            $health.Add(@{ name = 'Unexpected shutdowns'; ok = ($bad -eq 0); text = $(if ($bad) { "$bad in the last 30 days. A power cut, a crash or a freeze can cause them." } else { 'None in the last 30 days.' }) })
            foreach ($v in @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass='DISPLAY'" | Where-Object { $_.DriverDate -and $_.DriverProviderName -match 'NVIDIA|AMD|Advanced Micro|Intel' })) {
                $y = [math]::Round(((Get-Date) - $v.DriverDate).TotalDays / 365, 1); $health.Add(@{ name = "Graphics driver: $($v.DeviceName)"; ok = ($y -lt 3); text = $(if ($y -lt 3) { "From $($v.DriverDate.Year)." } else { "From $($v.DriverDate.Year). A newer one from $($v.DriverProviderName) may run better." }) })
            }
            Save-Json 'speed' @{ time = (Get-Date).ToString('o'); boots = $boots; items = @($items); health = $health.ToArray() }
            Write-Result @{ ok = $true }
        }
        'Backup' {
            Write-Step 20 'Saving your current settings'
            # the largest cap: the script's 10 GB default could make Windows delete someone's older restore points
            $o = @(& (Join-Path $Sec 'Backup-State.ps1') -OutDir $OutDir -ShadowMaxBytes ([uint64]::MaxValue) *>&1 | ForEach-Object { "$_" }); Out-Log $o
            if (-not $o -or -not (Test-Path -LiteralPath $o[-1] -PathType Container)) { throw 'The backup could not be made.' }
            Write-Result @{ ok = $true }
        }
        'Fix' {
            if (-not $Settings.Contains($Id)) { throw "Unknown setting: $Id" }
            if ($Settings[$Id].control -or $Settings[$Id].apps) {
                if ($Settings[$Id].undo -and -not (Test-Path -LiteralPath (Join-Path $UndoDir "$Id.json"))) { Save-Undo $Id }
                Write-Result (Set-Setting $Id); break
            }
            $script = Join-Path $Sec 'Set-Hardening.ps1'
            if ($Id -eq 'WritablePath') {   # keep the permissions of exactly the folders about to be locked
                $now = "$(& $script -Only WritablePath -OutDir $OutDir)"
                $acl = @([regex]::Matches($now, '-> lock (.+?) \((?:owned by|[^()]* has )') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
                if ($acl) { Out-Log (& (Join-Path $Sec 'Backup-State.ps1') -OutDir $OutDir -AclPaths $acl -ShadowMaxBytes ([uint64]::MaxValue) *>&1) }
            } elseif ($Settings[$Id].undo -and -not (Test-Path -LiteralPath (Join-Path $UndoDir "$Id.json"))) { Save-Undo $Id }   # a retry keeps the first, true record
            $o = "$(& $script -Apply -Only $Id -OutDir $OutDir)"; Out-Log $o
            if ($o -match '^(FIXED|OK)\s') { Write-Result @{ ok = $true } } else { throw "Windows did not accept the change. $($o -replace '^\w+\s+\w+\s+')" }
        }
        'Undo' { if (-not ($Settings.Contains($Id) -and $Settings[$Id].undo)) { throw "This can't be undone here." }; Restore-Setting $Id; Write-Result @{ ok = $true } }
        'Update' {
            $w = $Id -replace '^update:'; $known = @((Read-Json 'scan').items | Where-Object id -eq "update:$w")
            if ($w -notmatch '^[\w.+-]+$' -or -not $known) { throw 'This update is not in the last scan. Scan again.' }
            $o = @(& (Join-Path $Sec 'Update-Apps.ps1') -Id $w -Apply -OutDir $OutDir) | ForEach-Object { "$_" }; Out-Log $o; $t = $o -join "`n"
            if ($t -match '(?m)^\d\d:\d\d:\d\d OK\s') { Write-Result @{ ok = $true } }
            elseif ($t -match '(?m)^\d\d:\d\d:\d\d SKIP\s') { Write-Result @{ ok = $true; text = 'Already up to date.' } }
            elseif ($t -match 'TIMEOUT') { throw 'It took too long. It may still finish in the background: scan again later.' }
            else { throw 'It could not be updated. Close the app if it is open, then try again.' }
        }
        'Uninstall' {
            $n = $Id -replace '^uninstall:'; . (Join-Path $PSScriptRoot 'SecondLook.ps1')
            if (-not @((Read-Json 'scan').items | Where-Object id -eq "uninstall:$n")) { throw 'This app is not in the last scan. Scan again.' }
            if (-not (Test-CanUninstall $n)) { throw 'It is already gone, or its uninstaller has changed since the scan. Scan again.' }
            $o = @(& (Join-Path $Sec 'Uninstall-Apps.ps1') -Name $n -Apply -OutDir $OutDir) | ForEach-Object { "$_" }; Out-Log $o; $t = $o -join "`n"
            if ($t -match 'TIMEOUT') { throw 'It took too long. Its own window may be waiting for a click.' }
            if ($t -notmatch 'result: removed' -or $t -match 'result: STILL') { throw 'It is still installed. Finish in its own window if one is open, or follow the steps.' }
            Write-Result @{ ok = $true }
        }
        'Clean' {
            $o = @(& (Join-Path $Spc 'Clear-Space.ps1') -Apply -Item ($Id -replace '^space:') -OutDir $OutDir) | ForEach-Object { "$_" }; Out-Log $o; $t = $o -join "`n"
            if ($t -match ': ERROR (.+)') { throw $Matches[1] }
            if ($t -notmatch ': freed (-?[\d.,\s]+?) GB') { throw 'It could not be cleaned.' }
            $gb = [math]::Max(0.0, [double]::Parse($Matches[1], [Globalization.CultureInfo]::CurrentCulture))
            Write-Result @{ ok = $true; gb = $gb; free = Get-GB (Get-PSDrive $env:SystemDrive[0]).Free }
        }
        'Move' {
            $to = "$($A.to)"; if ($to -notmatch '^[A-Z]:$' -or $to -eq $env:SystemDrive -or (Get-Volume -DriveLetter $to[0]).DriveType -ne 'Fixed') { throw 'Choose another drive in Settings first.' }
            $it = @((Read-Json 'space').items | Where-Object id -eq $Id); if ($it.Count -ne 1 -or $it[0].kind -ne 'move') { throw 'Check your space again first.' }
            if ((Get-Volume -DriveLetter $to[0]).SizeRemaining / 1GB -lt $it[0].gb + 5) { throw "There is not enough room on $to" }
            $o = @(& (Join-Path $Spc 'Move-DevCache.ps1') -Name ($Id -replace '^space:') -Target "$to\Users\$env:USERNAME\DevCache" -Apply -OutDir $OutDir) | ForEach-Object { "$_" }; Out-Log $o; $t = $o -join "`n"
            if ($t -match ': ERROR (.+)') { throw $Matches[1] }; if ($t -notmatch ' -> ') { throw 'Nothing was moved.' }
            Write-Result @{ ok = $true; gb = $it[0].gb; free = Get-GB (Get-PSDrive $env:SystemDrive[0]).Free }
        }
        'StartOff' {
            . (Join-Path $Spc 'Lib.ps1'); $e = Find-Startup $Id
            $o = "$(& (Join-Path $Spc 'Set-Startup.ps1') -Startup $e.Name -Apply -OutDir $OutDir)"; Out-Log $o
            if ($o -match 'DONE .*: off') { Write-Result @{ ok = $true } } else { throw 'Windows did not accept the change.' }
        }
        'StartOn' {
            . (Join-Path $Spc 'Lib.ps1'); $e = Find-Startup $Id
            if (-not (Test-Path -LiteralPath $e.Approved)) { New-Item -Path $e.Approved -Force | Out-Null }
            New-ItemProperty -LiteralPath $e.Approved -Name $e.Name -PropertyType Binary -Value ([byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) -Force | Out-Null   # what Task Manager writes
            if ((Find-Startup $Id).Enabled) { Write-Result @{ ok = $true } } else { throw 'Windows did not accept the change.' }
        }
        'Net' {
            if ($A.off) {
                $up = @(Get-NetAdapter | Where-Object Status -eq 'Up'); if (-not $up) { throw 'This PC is not connected to a network.' }
                $old = @((Read-Json 'net').adapters | Where-Object { $_ }); Save-Json 'net' @{ adapters = @(@($old) + @($up.Name) | Select-Object -Unique) }   # saved first, so Reconnect always knows what to turn on
                $up | Disable-NetAdapter -Confirm:$false
                if (@(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')) { throw 'A network connection is still on. Unplug the cable or turn off Wi-Fi yourself.' }
            } else {
                foreach ($n in (Read-Json 'net').adapters) { Get-NetAdapter -Name $n -ErrorAction SilentlyContinue | Enable-NetAdapter -Confirm:$false }
                Remove-Item -LiteralPath (Join-Path $DataDir 'net.json') -Force -ErrorAction SilentlyContinue
            }
            Write-Result @{ ok = $true }
        }
        'Block' {
            $s = @((Read-Json 'scan').signs | Where-Object fp -eq $Id)[0]; if (-not $s) { throw 'This is not in the last scan. Scan again.' }
            if (-not (Test-CanBlock $s.path)) { throw 'TidyShield won''t block this file: it belongs to Windows, is signed by a known company, or is gone.' }
            Get-Process | Where-Object { $_.Path -eq $s.path } | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 700
            $jail = Join-Path $JailDir ((Get-Hash $Id) + '.blocked')
            [IO.File]::WriteAllText("$jail.json", (@{ path = $s.path } | ConvertTo-Json))
            try { Move-Item -LiteralPath $s.path -Destination $jail -Force } catch { Remove-Item -LiteralPath "$jail.json" -Force; throw 'The program is in use and could not be blocked. Run the deep virus scan.' }
            Write-Result @{ ok = $true }
        }
        'Unblock' {
            $jail = Join-Path $JailDir ((Get-Hash $Id) + '.blocked'); if (-not (Test-Path -LiteralPath $jail)) { throw 'This program is not blocked.' }
            $to = ([IO.File]::ReadAllText("$jail.json") | ConvertFrom-Json).path; if (Test-Path -LiteralPath $to) { throw "There is already a file at $to" }
            Move-Item -LiteralPath $jail -Destination $to; Remove-Item -LiteralPath "$jail.json" -Force; Write-Result @{ ok = $true }
        }
        'DeepScan' {
            $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if (-not $mp -or -not $mp.AntivirusEnabled) {
                $av = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Where-Object displayName -notmatch 'Defender' | ForEach-Object displayName)[0]
                throw "Windows' own deep scan is not available$(if ($av) { " because $av protects this PC. Open $av and run a full scan there" })."
            }
            Start-MpWDOScan; Write-Result @{ ok = $true }
        }
        'Restart' { & "$env:SystemRoot\System32\shutdown.exe" /r /t 5; if ($LASTEXITCODE) { throw 'Windows refused to restart.' }; Write-Result @{ ok = $true } }
        'Schedule' {
            $every = "$($A.every)"; if ($every -notin 'never', 'week', 'month') { throw 'Unknown schedule.' }
            Get-ScheduledTask -TaskName 'TidyShield scan' -TaskPath '\' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
            if ($every -ne 'never') {
                if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw 'The program file was not found.' }
                Register-ScheduledTask -TaskName 'TidyShield scan' -TaskPath '\' -Description 'Checks this PC and shows a message if something needs fixing. Changes nothing.' -Action (New-ScheduledTaskAction -Execute """$Exe""" -Argument '--background') `
                    -Trigger (New-ScheduledTaskTrigger -Weekly -WeeksInterval $(if ($every -eq 'week') { 1 } else { 4 }) -DaysOfWeek Monday -At '12:30') -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit '01:00:00') `
                    -Principal (New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest) | Out-Null
            }
            Save-Json 'schedule' @{ every = $every }; Write-Result @{ ok = $true }
        }
        'Prune' {   # reports only: backups and undo records stay
            $cut = (Get-Date).AddDays(-[int]$A.days); $last = "$((Read-Json 'scan').report)" -replace '\.html$'
            Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Name -match '^(AttackSurface|App-Hardening-Guide)-' -and $_.LastWriteTime -lt $cut -and (-not $last -or $A.days -eq 0 -or $_.Name -notlike "$last*") } | Remove-Item -Force
            Write-Result @{ ok = $true }
        }
        default { throw "Unknown command: $Cmd" }
    }
} catch {
    [Console]::WriteLine("ERROR $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)")
    Write-Result @{ ok = $false; text = "$($_.Exception.Message)" }
} finally { if ($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
