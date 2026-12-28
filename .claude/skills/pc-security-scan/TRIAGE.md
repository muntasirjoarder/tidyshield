# Triage reference

Check each High/Medium finding against this file before calling it real or false. Verify; do not pattern-match
blindly: the same signal is a false positive here and a compromise elsewhere.

## Excluded automatically (exact fingerprints)

The scanner moves a finding to the report's "Excluded" list when its SHA-256 fingerprint is in
`known-false-alarms.csv` (Claude Code's PowerShell wrappers), in `known-false-alarms.local.csv` (this PC's
own list, git-ignored), or is the text of one of the repo's scripts as it is on disk. Programs and Windows-flagged
scripts started by a `claude.exe` signed by Anthropic are kept, as Low and labelled "started by Claude Code".
Scripts are traced through the Security log's process starts (4688): elevated scans only, and the trace can be faked
by a program running as the same user (parent spoofing), so read the command in each one. A fingerprint is added to the local list only
when the user approves it after it was checked, and with a reason. Never add one for a finding whose text
changes from run to run, and never use patterns. After a Claude Code update, the wrappers come back as High
with new fingerprints. Check the text is the same wrapper (handover/HMAC launcher, or the AST parser that
never runs the command), then ask before adding the new fingerprint to `known-false-alarms.csv`.

## Known false positives on this PC

| Finding | Why it fires | Confirm by |
|---|---|---|
| T1059.001 script blocks starting `if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage')`, `trap{exit 1};$env:PSModulePath=$PSHOME`, `function Write-Result($Json)`, `$PSDefaultParameterValues['Out-File:Encoding']` | Claude Code's own PowerShell tool wrappers | times match a Claude session |
| T1059.001 "CDXML module wrapper(s)" (Low) and script blocks full of `__cmdletization_` / `Export-ModuleMember -Function 'Update-NetIPsecRule'` | PowerShell generates these when built-in Net*/Defender cmdlets load - the scan itself does | - |
| T1059/T1036 Suspicious process with parent `claude.exe` / `-EncodedCommand`, or parent `cmd.exe` running `chcp 65001 & powershell ... $__claudeCodeScript` | the Claude session that ran the scan | parent chain |
| T1059.001 script blocks starting `# Shared helpers for the pc-space-speed scripts` | the pc-space-speed skill's own `Lib.ps1` | 4104 Path field = `...\pc-space-speed\scripts\Lib.ps1`; time matches a run |
| T1059.001 script block `$Res = 0 $InboxIMEs = (@( '{0000897b-...` | Windows Compatibility Telemetry checking input methods | 4688: powershell.exe parent `C:\Windows\System32\CompatTelRunner.exe` |
| T1219/T1105 Dual-use tool: `BCDEDIT.EXE` | the scan runs bcdedit (elevated) | last-run time = previous scan |
| Dual-use tool: `WEVTUTIL.EXE`, `VSSADMIN.EXE` | uninstallers run `wevtutil um <manifest>` (e.g. Parsec); otherwise only a fix session (the skill's scripts no longer do) | 4688 at the Prefetch time: parent is an uninstaller; time matches `uninstall-*.log` |
| T1204.002 `%APPDATA%\npm\<tool>.cmd` / `.ps1` | npm's generated launchers for global packages (e.g. `codex` = `@openai/codex`) | `npm ls -g --depth=0` lists the package |
| T1053.005 Task registered `pss-asuser-*` / `pss-uninstall-*` (Low) | the skill's temporary limited-rights task (AsUser.ps1) | name |
| T1204.002 Unsigned program executed `%TEMP%\_iu*.tmp` | Inno Setup uninstallers run a temp copy of themselves | time matches an uninstall in `output\uninstall-*.log` |
| T1547.001 Run key / T1546.015 COM / unsigned process under `\WindowsApps\` (Teams, Paint, Widgets) | Store (MSIX) apps are package-signed; Authenticode check says NotSigned | path is `C:\Program Files\WindowsApps\` or a `%LOCALAPPDATA%\Microsoft\WindowsApps` alias |
| T1137 Office trusted location = `...\Microsoft Office\root\Templates\` or `%APPDATA%\Microsoft\Templates` | Office defaults | exact path |
| T1204.002 unsigned files in `%TEMP%\scoped_dir*\CRX_INSTALL`, `%TEMP%\claude\`, `%TEMP%\tmp*\python\` | Chrome extension installs, Claude scratchpads, Python build temp | path |
| T1204.002 `Downloads\pc_attack_surface_scan.ps1` / `pc_beacon_monitor.ps1` from claude.ai | the user's own copies of these scripts | download URL |
| T1176 Bitwarden extension "can steal sessions" | it is the user's password manager | the user confirms |
| T1059/T1036 Suspicious process `powershell.exe -NoLogo -NoExit -EncodedCommand ...` with parent `orca-terminal-host.exe` | the Orca terminal app opening a PowerShell tab; its script only sets environment variables and the prompt (decoded and checked 28 Dec 2026) | parent under `%LOCALAPPDATA%\Orca\`, signed "SignPath Foundation"; decode the command and look for downloads or `iex` |
| T1203 CVEs for an app whose exe is gone (e.g. Firefox 145 with `C:\Program Files\Mozilla Firefox\firefox.exe` missing) | stale uninstall entry | `Test-Path` the exe before recommending an update |

Real signals that look like the above: an unknown parent process, script blocks at times nobody was using a
PowerShell tool, Run keys/COM pointing into `AppData` for apps the user does not recognise, dual-use tools at odd
times. For an unsigned app, read its uninstall entry (Publisher, URLInfoAbout) before judging it.

## Microsoft security baseline differences

The scan compares the PC with Microsoft's Windows 11, Edge and Microsoft 365 Apps baselines (those in `baselines\`;
the column Product says which). They are listed but not scored. Treat every row as the
user's decision: the baseline is for managed business PCs. Summarise by area (security options, user rights,
audit, account policies, then policies) and say what each changes in daily use. Never offer them as one bulk fix.
Known home-PC conflicts: denying network logon to local accounts and removing Users/Everyone from "Access this
computer from the network" break file sharing to this PC; IE11 settings apply to Edge's IE mode and to programs that
use the old IE engine (MSHTML); account policies (password length, lockout) apply to local accounts, not Microsoft or work accounts.
More auditing than the baseline is fine. "Not set" means Windows' default applies: check the default before
calling it a gap. Microsoft 365 Apps: "Require Macro Signing" stops unsigned macros, and "Legacy File Block" stops
Word, Excel and PowerPoint 97-2003 files (.doc, .xls, .ppt) opening or saving at all: ask whether the user has
either before suggesting them.

## Needs the user's decision every time (never "safe fix")

- Remote Desktop on: they may use it. Offer: off (Set-Hardening `RdpOff`), or NLA + VPN only. Check first that
  the current session isn't over RDP (`Get-NetTCPConnection -LocalPort 3389 -State Established`).
- Remote-access tools (Parsec, RustDesk, AnyDesk, TeamViewer): fine if theirs.
- BitLocker: they must save the recovery key somewhere offline first. Legacy BIOS/MBR + TPM 2.0 = no TPM
  unlock until converted to UEFI (`mbr2gpt /validate` first).
- Memory integrity (HVCI): needs a reboot and can block old drivers (Parsec virtual drivers). The user turns
  it on in Windows Security, which lists incompatible drivers first.
- Credential Guard: Enterprise/Education/Server only. On Pro it is not a finding (the scanner skips it).
- UAC "Always notify" (`UacAlwaysNotify`): explain that it closes the silent path for malware to get admin;
  more prompts mainly when changing Windows settings. Give the prompt rule of thumb: did I just ask for this?
  is it the program and publisher I expect? when unsure, No.
- Windows Script Host off (`ScriptHostOff`): first check nothing at startup or in tasks uses wscript/cscript,
  .vbs or .js. Node.js files are unaffected.
- Standard daily account, Office "signed macros only", `npm config set ignore-scripts true`, browser
  settings: workflow changes.
- `E:\Program Files` (or any non-system "Program Files" owned by the user): locking it affects every app in it.
- TPM off, Secure Boot unsupported: firmware settings (and for Secure Boot, the MBR to GPT conversion). The user
  does these; never script them.
- Smart App Control off: on many Windows builds only a clean install turns it back on (check whether Windows Security offers the switch), and it can block unsigned
  developer tools. Exploit protection settings, Kernel-mode stack protection (needs Memory integrity and a CET CPU),
  Developer Mode, Recall, network profile Private/Public, Windows Hello: explain what each changes, the user sets
  them in Settings or Windows Security.
- "Updates for other Microsoft products" and Store app updates: Settings toggles; harmless, but still ask.
- Profile folders in the machine PATH (`AppData\...\Python\bin`, `nvm`): move them to the user PATH by hand.

## Updates

- Use winget ids from the report's "Updates available via winget" table: match name AND installed version
  (the first word alone once mapped "Microsoft Teams Add-in" to .NET 8).
- Node.js: Claude Code's MCP servers run on node.exe; updating it mid-session hits locked files or kills them.
  Tell the user to run `winget upgrade --id OpenJS.NodeJS.24` after closing VS Code.
- Browsers may finish updating before winget returns; check the exe version afterwards.
- Google Cloud SDK: winget's package is Google's web installer (a reinstall) and the installed version shows as
  Unknown. Update in place with `gcloud components update --quiet` instead. Unattended, it refuses the bundled
  Python: run `gcloud components copy-bundled-python`, set `CLOUDSDK_PYTHON` to the path it prints for that process
  only, then update. Delete that `%TEMP%\tmp*\python` copy afterwards: the scan flags its unsigned files.
- After big updates, check the restore point still exists (`Get-ComputerRestorePoint`). If shadow storage is too
  small, Windows deletes it (System log, volsnap event 36 "user imposed limit"). That event is benign; a
  `vssadmin delete shadows` / `wmic shadowcopy delete` in the 4688 log is not.
- `0x80190193 Forbidden (403)` (seen with Epson Photo+ / Software Updater): the vendor's download server refuses
  winget. Not fixable here; tell the user to update from the vendor's site.

## Report priorities

The scan gives each Windows check a priority (Must do, Should do, Optional; the map `$PrioMap` in the scanner) and
builds the to-do list (`-todo.csv`) from failing checks, app updates, app settings, unused apps and the flagged
items. Priority is about how much a fix protects, not how easy it is: a Must do can still be the user's decision
(standard account, drive encryption). Present the to-do list in that order, but keep the approval rules above.

## Unused apps (90+ days)

- Evidence is Prefetch (needs admin), BAM, running processes and services. It is reliable only if Prefetch
  has recent entries for apps the user certainly uses (CODE.EXE, CHROME.EXE): check before trusting "never run".
- Keep: drivers and device suites (Epson Scan 2 carries the scanner driver), runtimes/SDKs other tools need.
- Logon apps can be missed by Prefetch: check `StartupApproved\Run` and whether the process runs.
- Before uninstalling, back up user data the uninstaller may delete: e.g. `%LOCALAPPDATA%\CapCut\User Data\Projects`,
  `~\.ollama\models`, saves inside game folders. Copy to `Documents\<App>-backup`.
- Steam: games need the client; if Steam itself is unused, treat the whole library together, and remove the
  library folder afterwards. EA titles leave a second, orphan uninstall entry - the script removes it.
- Data folders outside the install folder (e.g. `C:\pinokio`) are user files: list them, ask before deleting.
