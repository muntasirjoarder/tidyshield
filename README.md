# TidyShield

A free, open-source Windows app that checks your PC for signs of a break-in, fixes weak settings, frees up space and speeds
up startup. It explains everything in plain words and changes nothing until you say so.

https://github.com/user-attachments/assets/dcff4533-8cdd-481f-a571-cb30ba1031b6

<p align="center"><strong>Press play, then click the speaker icon to turn on the sound.</strong><br>
<em>60-second demo: run a scan, see the results, apply fixes, undo them, free up space and speed up startup.<br>
The results shown are made up, and real scans take a few minutes.</em></p>

<p align="center">
  <a href="https://github.com/muntasirjoarder/tidyshield/releases/latest/download/TidyShield-Setup.exe"><img src="docs/download-button.svg" alt="Download TidyShield for Windows" width="380"></a><br>
  Always the <a href="https://github.com/muntasirjoarder/tidyshield/releases/latest">latest version</a>, about 2 MB. 64-bit Windows 10 (1809 or later) or Windows 11.<br>
  <a href="#windows-or-your-antivirus-warns-you">Got a warning?</a> &nbsp;|&nbsp;
  <a href="#is-it-safe">Is it safe?</a> &nbsp;|&nbsp;
  <a href="#build-it-yourself">Build it yourself</a> &nbsp;|&nbsp;
  <a href="#developers-help-wanted">Contribute</a> &nbsp;|&nbsp;
  <a href="https://github.com/muntasirjoarder/tidyshield/releases">All versions</a>
</p>

**A scan only looks. Nothing is sent to us. Your PC changes only when you click a fix.** [See how it works](#is-it-safe)

> [!NOTE]
> **Expect a warning when you download it.** TidyShield is new and not signed yet, so Edge, Windows or your antivirus may stop it.
> [Here is what each warning means and what to do](#windows-or-your-antivirus-warns-you). Download it only from this page.

![Scan screen: checks grouped by area, with what to fix](docs/screens/scan.png)

| Fix | Free space | Speed up |
|---|---|---|
| ![Fix screen: a button for each fix](docs/screens/fix.png) | ![Free space screen: what fills the drive and what is safe to clean](docs/screens/space.png) | ![Speed up screen: start times and apps that start with Windows](docs/screens/speed.png) |

*The screens show made-up data.*

## At a glance

| | |
|---|---|
| **What it is** | A Windows desktop app that checks a PC's security, fixes weak settings, frees disk space and speeds up startup |
| **Who it's for** | Anyone with a Windows PC, and whoever looks after the family's PCs. No technical knowledge needed |
| **Price** | Free, with no paid version |
| **License** | [MIT](LICENSE), open source |
| **Works on** | 64-bit Windows 10 (1809 or later) and Windows 11. Not on Mac, Linux or phones |
| **Language** | The app is in English. It is made to work on Windows in any language |
| **Latest version** | [See what's new](https://github.com/muntasirjoarder/tidyshield/releases/latest) ([all versions](https://github.com/muntasirjoarder/tidyshield/releases)) |
| **Needs** | Administrator rights. No account. Internet only for updates and the optional online look-up |
| **Signed** | Not yet, so [Windows warns you](#windows-or-your-antivirus-warns-you) |
| **Replaces antivirus** | No. Keep yours on |
| **Built with** | C#, PowerShell, HTML and JavaScript |
| **AI use** | Developed with the help of [Claude](https://claude.com/claude-code), an AI assistant. The maintainer decides what goes in, and all the code is here for anyone to check. The app itself contains no AI |

## Is it safe?

It's right to be careful with an app that asks for administrator rights. Here is what TidyShield does, and how you can check it.

> [!IMPORTANT]
> - **A scan only looks.** It changes none of your settings, apps or files. The only thing it saves is its own report, on your PC.
> - **We receive nothing.** TidyShield has no server, no account, no ads and no tracking. We can't see your PC or your report. All we see is GitHub's download count.
> - **It changes something only when you ask for it**, by clicking a fix, clean-up or update.
> - **Your settings are backed up before a fix**, and most setting changes can be undone with one click.
> - **All of TidyShield's code is on this page.** Anyone can read it, or build the app from it.

```mermaid
flowchart TD
    A([You click Scan]) --> B[Reads settings, security logs<br>and the list of installed apps]
    B --> C[Report saved on your PC]
    C --> D{You choose<br>what to fix}
    D -- Nothing --> E([Nothing changes])
    D -- You click a fix --> F[Saves your current settings]
    F --> G[Makes that change<br>and checks that it worked]
    G --> H([Listed in History,<br>with Undo where possible])
    B -. Only if you turn on<br>the online look-up .-> I[(Public lists of<br>security flaws)]
```

**The same in words:** you click Scan. TidyShield reads your settings, security logs and list of apps, and saves a report on your PC. If you do
nothing, nothing changes. If you click a setting fix, it saves your current settings, makes that one change, checks that it worked and lists it in
History, with Undo where possible.

| You may wonder | Answer |
|---|---|
| Why does it need administrator rights? | Windows only lets administrators read security logs and change security settings. |
| Does it send anything to anyone? | Nothing to us, and nothing about you or your files to anyone. It checks for app and Windows updates through Microsoft's own tools. The online look-up is **off** until you turn it on; it then sends app names and version numbers to `nvd.nist.gov` and flaw numbers to `api.first.org`. The window is shown by Microsoft Edge WebView2, which may contact Microsoft by itself. **Check for updates** asks `api.github.com` for the newest version number, only when you press it. If you press a **Share** button, your browser opens the website you pick, with the text you saw. Nothing is posted until you press Post there. If the app shows an error, **Report this problem** opens GitHub with a text you can check and change first. TidyShield takes out your name and PC name where it finds them. |
| What can't be undone? | App and Windows updates, uninstalled apps, cleaned files, moved folders, removed firewall rules, locked program folders and restore points. |
| Where is my data? | In `C:\ProgramData\TidyShield`. Only administrators can change it. |
| How do I remove it? | **Settings > Apps > TidyShield > Uninstall**. It asks if you also want to delete your reports and backups. Fixes you made stay, so undo any you don't want first. |
| Can it promise that my PC is clean? | No. No tool can. Keep your antivirus on: TidyShield doesn't replace it. |

**Check it yourself:** everything that reads or changes your PC is in [`app/Engine.ps1`](app/Engine.ps1), the
[scanner](pc_attack_surface_scan.ps1) and the [fix scripts](.claude/skills). They are plain text, and they are installed as plain text too, in
`C:\Program Files\TidyShield\tools`. Found something that worries you? [Tell us](https://github.com/muntasirjoarder/tidyshield/issues).

## Windows or your antivirus warns you

**Why it happens:** a *signature* tells Windows who made a program, and a *reputation* builds up as more people download it. TidyShield has
neither yet. It also reads security settings and runs PowerShell as administrator, which some malware does too. A warning doesn't prove that
a file is harmful, but don't ignore it: check the file first.

### 1. Check your download

Open PowerShell from the Start menu and paste all three lines, then press Enter. It asks GitHub for the fingerprint (SHA256) of the latest version and compares your file with it:

```powershell
$h = ((Invoke-RestMethod https://api.github.com/repos/muntasirjoarder/tidyshield/releases/latest).assets | Where-Object name -like 'TidyShield-Setup*.exe').digest -replace '^sha256:'
$f = Get-ChildItem "$((New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path)\TidyShield-Setup*.exe"
if (-not $h) { 'NOT CHECKED: GitHub could not be reached' } elseif (-not $f) { 'NOT FOUND in your Downloads folder' } else { $f | ForEach-Object { $_.Name + $(if ((Get-FileHash $_.FullName).Hash -eq $h) { ': MATCHES' } else { ': DOES NOT MATCH' }) } }
```

- **MATCHES**: it is exactly the latest file published here.
- **DOES NOT MATCH**: it is an older version, or not our file. Delete it, don't run it, and download it again from this page.
- **NOT FOUND**: the file isn't in your Downloads folder, so nothing was checked. If you saved it somewhere else, move it to Downloads and try again.
- **NOT CHECKED**: check your internet connection and try again.

### 2. Find your warning

| What you see | What it means | What to do |
|---|---|---|
| **Edge:** "isn't commonly downloaded" | Few people have downloaded this file | In Downloads, point to the file, then select **... > Keep > Show more > Keep anyway**. Then do the check above. |
| **Windows:** "Windows protected your PC" | The maker is not known to Windows | If the check said MATCHES, select **More info > Run anyway**. |
| **Windows:** "Do you want to allow this app..." with an unknown publisher | It needs administrator rights and isn't signed | Select **Yes** if you started it yourself. |
| **Smart App Control** blocked it | Windows 11 blocks unsigned apps in this mode | Don't turn Smart App Control off for this. Wait for a signed version. |
| **Sophos:** "Malicious behavior prevented", *Lockdown*. The app closes when you start a scan | Sophos probably stopped the app from starting PowerShell, which every scan needs. Seen on one PC; we are looking into it | See below. |
| **Another antivirus** blocks or removes it | It may not know the file, or not like what it does | See below. |
| "TidyShield needs Microsoft Edge WebView2" | A Microsoft part that shows the window is missing | Select **Yes** to open Microsoft's download page, install it, then open TidyShield again. |
| It won't install on a work or school PC | Your IT team controls what runs | Ask them first. |

### If your antivirus blocks it

> [!WARNING]
> **Don't turn your antivirus off.** If you aren't sure, leave TidyShield blocked. That is a perfectly good choice.

1. [Open an issue](https://github.com/muntasirjoarder/tidyshield/issues) with the antivirus name, the exact words of the warning and the TidyShield version. Don't attach reports: they list your PC's weak points.
2. Report it to your antivirus maker as a possible false alarm, so that they can check the file.
3. If you checked the file and decide to trust it, allow only `C:\Program Files\TidyShield\TidyShield.exe`, never a whole folder or drive. Remove that exception if you uninstall TidyShield.

## Build it yourself

Would you rather not trust a ready-made file? Read the code and make your own. You need only Windows and
[Git](https://git-scm.com/downloads/win), and no programming knowledge.

1. Open PowerShell and get the code of the latest version:

   ```powershell
   git clone https://github.com/muntasirjoarder/tidyshield.git
   cd tidyshield
   git checkout (Invoke-RestMethod https://api.github.com/repos/muntasirjoarder/tidyshield/releases/latest).tag_name
   ```

2. Build it. The first time, this downloads two tools, [Inno Setup](https://jrsoftware.org/isinfo.php) and Microsoft WebView2, and stops if either isn't the expected file:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\app\build.ps1
   ```

3. Your installer is in `app\build`. To try the program without installing it, run `app\build\app\TidyShield.exe`.

The first command in step 2 lets scripts run in that window only. Your file will have a different hash from ours, because each build
stores its own date and time. It isn't signed either, so your antivirus may still warn you.

## Developers: help wanted

TidyShield is made by one person and has been tried on only a few PCs. Your help makes it safer for everyone, and small contributions count.

| Help with | What to do | Skills |
|---|---|---|
| **Testing** | Try it on Windows 10, Windows Home or Windows in another language, and tell us what went wrong | None |
| **Antivirus warnings** | Tell us which antivirus warned you, with its exact words | None |
| **False alarms** | Tell us what was flagged and why it's harmless | None |
| **Security review** | Read the code that runs as administrator and look for ways to misuse it | PowerShell, C# |
| **New checks and fixes** | Add one that works on any PC and can be undone | PowerShell |
| **Screens** | Make them clearer, or easier to use with a keyboard or screen reader | HTML, CSS, JavaScript |

**To report something,** [open an issue](https://github.com/muntasirjoarder/tidyshield/issues). If the app shows an error, press **Report this problem** there: it fills in the details for you. Don't attach reports or logs: they list your PC's weak points.

**To change the code:**

1. Fork this repository and make a branch.
2. Make your change, build with `.\app\build.ps1`, then run `.\app\Test-Engine.ps1` in PowerShell as administrator. It must end with "All passed".
3. Open a pull request that says what changed and how you tested it. `main` changes only through pull requests.

[CONTRIBUTING.md](CONTRIBUTING.md) shows where everything is and the rules that keep users safe. For a big change, open an issue first so that we can agree on it.

## Use it without the app

The app is built on PowerShell tools that you can also use without it:

- **On their own**: run the scripts in PowerShell. You don't need any other software. The [runbook](#runbook)
  below walks you through it. Reports are read-only. The fix scripts change nothing until you name exactly what to change.
- **With [Claude Code](https://claude.com/claude-code)**: two skills in `.claude/skills` let Claude run the
  reports and explain them in plain words. After you approve each list of changes, Claude applies the fixes.

## What's in here

| Tool | What it does | Changes your PC |
|---|---|---|
| `pc_attack_surface_scan.ps1` | Compromise and hardening scan, mapped to MITRE ATT&CK. Covers persistence, credential theft, remote access, defence evasion and more. Audits Windows hardening and checks known apps' settings. Looks up known vulnerabilities (CVEs) for your installed app versions in NIST NVD, CISA's exploited list and FIRST EPSS. Lists pending updates and apps unused for 90+ days. | No |
| `pc_beacon_monitor.ps1` | Watches outbound connections for hours or days and flags malware-style "phone home" traffic: regular timing, raw IP addresses, odd ports, tunnel domains, unsigned programs. | No |
| `.claude/skills/pc-security-scan` | Claude Code skill plus scripts. They summarise the scan, take a backup, apply hardening, and update or uninstall apps. | Only with `-Apply` |
| `.claude/skills/pc-space-speed` | Claude Code skill plus scripts. The reports cover disk space, boot and startup load, heat and throttling, disk health and unexpected shutdowns. The fixes clean caches, turn off startup items and move dev caches to another drive. | Only with `-Apply` |

## The TidyShield app

The app uses the same scripts as this repository, asks before it changes anything, and writes down every scan, fix, clean-up
and undo in History.

- **Fits the PC it runs on**: every scan looks up the Windows edition and language, laptop or desktop, work-managed or not, antivirus,
  browsers, installed apps, drives and BIOS, and builds the checks, buttons and steps from that. Nothing is preset for one PC.
- **Standard users**: if you start the app with another account's password, personal settings (startup apps, files to clean) are those
  of that account. The app says so.
- **Fix does the work**: click a fix and the app makes the change, checks that it stayed, and can undo it. Changes that affect how you use
  the PC, and uninstalling apps you no longer use, are never part of "Fix all" and always ask first. You get written steps only where an app can't do it (BIOS settings, a new
  account, your drive's recovery key), with the reason, or when a fix fails.
- **Flagged items are checked twice**: `app\SecondLook.ps1` drops an item only on evidence, such as an exact copy of an installed file or a
  Store app Windows verified, never because of its name. What it dropped stays listed with the reason.
- **Browser settings are set as policies**, so the browser then says it is "managed by your organisation". Undo removes that.
- **Your data** (reports, backups, undo records) is in `C:\ProgramData\TidyShield`. Only administrators can change it. The
  uninstaller asks before deleting it.
- **Can't be undone in the app**: app updates, uninstalled apps, cleaned files, moved folders, removed firewall rules and locked program
  folders. The app says so first.
- **Tests**: `app\Test-Engine.ps1` checks the commands on things it makes itself. `app\ui\demo.html`, opened through a
  local web server, shows every screen with made-up data (add `?new`, `?alarm` or `?fail`).

### NVD key (optional)

The app can look up known security flaws for your installed app versions in NVD, the US government's list. A free key makes that about
10 times faster. Set it up in the app under **Settings > NVD key for the online look-up**:

1. Open <https://nvd.nist.gov/developers/request-an-api-key> (the app has a button for it).
2. Fill in your email address. For the organisation name, your own name is fine. For the type, choose **Personal Use / Not Listed**.
3. Scroll to the end of the terms, tick **I agree to the Terms of Use**, then select **Submit**.
4. Open the email from NVD and select its link within 7 days. The link works only once.
5. Copy the key from that page straight away: NVD never shows it again.
6. Paste it in Settings and select **Save key**. The app checks it with NVD first.

Everyone needs their own key: NVD doesn't allow sharing one. The app stores yours encrypted for your Windows account. If you ask for another key
with the same email address, opening its link turns the old key off.

![Settings: steps to get an NVD key, and the box to paste it in](docs/screens/nvd-key.png)

This product uses the NVD API but is not endorsed or certified by the NVD.

## Privacy and network use

- **The scanner goes online only for the vulnerability lookup and the winget check.** The lookup sends product
  names and version numbers to `nvd.nist.gov` and `api.first.org`, and downloads CISA's Known Exploited
  Vulnerabilities list. The winget check may refresh winget's package list from Microsoft. Nothing else is
  uploaded. Use `-SkipCveLookup -SkipWinget` to run fully offline.
- **The beacon monitor sends nothing anywhere.** It only does reverse-DNS lookups of IPs your PC already talks
  to, and `-NoReverseDns` turns those off.
- **Your reports describe your PC's weak points.** Keep them private: don't post them, and don't save them in a
  synced folder (OneDrive Desktop, Dropbox). `output/` is git-ignored so they can't be committed by mistake.

## Requirements

- Windows 10 or 11, with Windows PowerShell 5.1 (built into Windows).
- An **elevated** PowerShell (Run as administrator) for full coverage. Event logs, Prefetch, drivers and boot
  times need admin. Without it the tools still run but skip those checks.
- Optional: [winget](https://learn.microsoft.com/windows/package-manager/winget/), from the "App Installer" app,
  for the pending-updates list and app updates.
- Optional: a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key). CVE lookups are about 10×
  faster with one.
- Optional: Sysmon, which adds exact connection and DNS records to the beacon monitor (for whatever its settings
  file logs). On recent Windows 11 builds it is built in: turn on the **Sysmon** optional feature, then run
  `sysmon -i <config.xml>`. Otherwise use the
  [Sysinternals download](https://learn.microsoft.com/sysinternals/downloads/sysmon).
- Optional: Claude Code, for the skills.

## Download the scripts

With git:

```powershell
git clone https://github.com/muntasirjoarder/tidyshield.git
cd tidyshield
```

Or click **Code > Download ZIP** on GitHub and extract it. Windows marks files from a ZIP as downloaded from
the internet. Once you've read the scripts, you can clear that mark:

```powershell
Get-ChildItem -Recurse -File | Unblock-File
```

## Runbook

Each run starts with the same setup. After that, run the tool you need:

| Run | Tool | Time | Main output |
|---|---|---|---|
| 1 | Security scan | 3-5 min with an NVD key, longer without | `AttackSurface-<PC>-<time>.html` |
| 2 | Beacon monitor | 24 h by default (include a night) | `Beacon-Report-<PC>-<time>.html` |
| 3 | Space and speed reports | a few minutes each | `space-<time>.txt`, `system-<time>.txt` |
| 4 | Fixes (optional) | depends on what you choose | logs and backups in `output\` |

All reports go to the `output\` folder in the repo, except where noted. Each tool also prints a short summary in
the PowerShell window. The two HTML reports open in your browser when they're ready.

### Setup (each time)

1. Open PowerShell as administrator: Start > type `PowerShell` > **Run as administrator**.
2. Go to the folder and allow scripts for this window only (your system setting doesn't change):

   ```powershell
   cd C:\path\to\tidyshield
   Set-ExecutionPolicy -Scope Process Bypass
   ```

3. **Once only, optional:** [get an NVD key](#nvd-key-optional) and save it as a user environment variable. Then open a new PowerShell window
   so it sees the variable.

   ```powershell
   [Environment]::SetEnvironmentVariable('NVD_API_KEY', (Read-Host 'NVD API key'), 'User')
   ```

   The scanner reads `NVD_API_KEY`. Never commit the key. If you keep a copy in a `.env` file in this folder, it is
   git-ignored, but the scripts don't read it: they read only the environment variable.

### Run 1: Security scan

```powershell
.\pc_attack_surface_scan.ps1
```

At the end, the window shows:
- the hardening score and its to-do counts (Must do, Should do, Optional), with each Must do item
- how many apps have not been used for 90+ days
- the number of High, Medium and Low items flagged for review, with the High and Medium counts for each attack stage
- the apps with known vulnerabilities

Then the HTML report opens.

**What it produces** (in `output\`):

| File | Contents |
|---|---|
| `AttackSurface-<PC>-<time>.html` | The main report (sections below) |
| `AttackSurface-<PC>-<time>-findings.csv` | Every finding: Severity, Tactic, Technique, Item, Detail, Action, Fingerprint |
| `AttackSurface-<PC>-<time>-excluded.csv` | Known false alarms that were excluded (only when there are any): Times, WouldBe, Technique, Item, Reason, Fingerprint |
| `AttackSurface-<PC>-<time>-apps.csv` | Settings checks for known apps (browsers, Office, Java, ...) and apps not used in 90+ days: App, Setting, Status, Current, Fix |
| `AttackSurface-<PC>-<time>-cves.csv` | Known vulnerabilities in your app versions: CVE, CVSS, Exploited (CISA), Ransomware, EPSS, FixedIn, vendor action, link |
| `AttackSurface-<PC>-<time>-todo.csv` | The to-do list: Priority, Area, Task, Now, How |
| `AttackSurface-<PC>-<time>-hardening.csv` | Every Windows check: Priority, Status, Control, Current, Fix, Counters, Task |
| `AttackSurface-<PC>-<time>-updates.csv` | Pending winget updates (only when there are any): Name, Id, Installed, Available |
| `AttackSurface-<PC>-<time>-baseline.csv` | Every setting in Microsoft's security baselines compared with this PC (only when a baseline is downloaded): Result, Set, Area, Setting, Baseline, Now, Product |
| `App-Hardening-Guide-<PC>-<time>.md` | A tick-box hardening checklist for the apps you actually have |

**What's in the HTML report:**

| Section | Shows |
|---|---|
| Summary | The **hardening score** (0-100, higher is better) and a strip with one block per Windows check: solid = done, striped = partly done, outlined = to do. Below it: how many to-do items are in each priority, and how many apps are unused. |
| To-do | Everything worth changing, grouped **Must do** (basic protection, do first), **Should do** (strong extra protection) and **Optional** (extra depth or visibility). Each item says what it is now and how to fix it. You can tick items off; ticks are kept in your browser only. |
| Unused apps | Apps with no recorded run in 90+ days, biggest first, marked when they also have an update or published flaws. |
| Windows checks | Every Windows check with its priority, marked Pass, Fail (to do), Warn (partly done) or Unknown, with how to fix it. Below them: Windows updates still waiting, and the settings that differ from Microsoft's security baselines. |
| App settings | Settings checks for known apps, and pending winget updates. |
| App flaws | CVEs matched to your exact versions. **Exploited = YES** means attackers use it now (CISA KEV). EPSS is the chance it will be exploited in the next 30 days. The table also shows the version that fixes each one. |
| Things to review | Activity the scan flagged, by attack stage (ATT&CK tactic): severity, technique, what was found (path, signer, time, SHA256) and what to check. Known false alarms are listed at the end, under "Excluded". |
| App guide | Hardening steps for the apps found on this PC. |
| Going further | Follow-up checks: Defender Offline scan, Autoruns, a second scanner, the beacon monitor. |
| Raw data | Everything collected, grouped by tactic. Password, cookie and secret files are only located: their contents are never in the report. |

**How to read it:**
- **Start with the to-do list, Must do first.** The score counts each Windows check by priority: Must do 3, Should do 2,
  Optional 1, and partly done counts half. The Microsoft baseline comparison is listed but not scored.
- **A flagged item is a lead to check, not proof of compromise.** For each High, then each Medium, ask:
  - Is the path software you installed?
  - Is it signed by the vendor you expect?
  - Does the time match something you did?
- **Your own activity gets flagged.** Developer and admin tools, your own scripts and PowerShell sessions
  (including this scan) can look like attacker activity.
- **Search a file's SHA256 on virustotal.com before deleting anything.**
- **Fix vulnerabilities with Exploited = YES and High severity first**, usually by updating the app.

**Known false alarms:**

Some findings come from normal software. The scan moves them to the "Excluded" list at the end of the findings, with
the reason and how many times each one matched. Nothing is deleted. A finding is excluded only when its exact
fingerprint (a SHA-256 hash of the whole item) is on a list:
- `known-false-alarms.csv` ships with the scanner. It holds the wrapper scripts Claude Code uses to run PowerShell
  commands. Windows marks those wrappers as suspicious. The commands they run are logged separately and still judged.
- Scripts in this repo are excluded when the logged script is exactly the file on disk.
- `known-false-alarms.local.csv` is your own list, in the same folder (git ignores it). Add a finding only after you
  have checked it. Copy its `Fingerprint` from the findings CSV and add a reason:

  ```
  Fingerprint,Reason
  <64-character fingerprint>,my password manager's browser extension
  ```

Text patterns aren't used, because malware can copy a pattern. If anything in an excluded item changes, it no
longer matches and is reported again. Findings whose text includes a time or a process ID get a new fingerprint
every run, so they can't be excluded this way.

Programs and Windows-flagged PowerShell scripts started by Claude Code (a `claude.exe` signed by Anthropic) are
not excluded. They are lowered to Low and labelled "started by Claude Code", because Claude Code can be led into
running a harmful command. For a script whose process has already exited, the scanner traces it through the Security
log's process-start events (4688). That needs an elevated scan with process auditing on, otherwise the script stays High.

**Compare with Microsoft's security baselines (optional):**

Microsoft publishes the settings it recommends for each Windows version, for Edge and for Microsoft 365 Apps. To
have the scan compare every one of them with your PC:
1. Check your version: Settings > System > About > Version (for example 25H2).
2. Open Microsoft's [Security Compliance Toolkit](https://www.microsoft.com/en-us/download/details.aspx?id=55319)
   and download `Windows 11 v<version> Security Baseline.zip`. If you want them too, download the newest
   `Microsoft Edge v<version> Security Baseline.zip` and `Microsoft 365 Apps for Enterprise <version>.zip`.
3. Extract each zip into its own folder inside a `baselines` folder next to the scanner (git ignores it). Then run
   the scan elevated.

The scan picks the Windows baseline that matches your version (or the newest one), the newest Edge baseline, and
the Microsoft 365 Apps baseline only when Office is installed. Each gets its own check and its own rows (column
Product) in the table and the CSV. The Microsoft 365 Apps baseline requires signed macros and blocks opening and
saving Word, Excel and PowerPoint 97-2003 files (`.doc`, `.xls`, `.ppt`): that can stop your own macros or old
files working.

The scan only reads the baseline's files; it never applies them. It skips the parts that can't apply to your PC:
Defender settings when another antivirus is active, Credential Guard on Pro and Home. It accepts the two settings
Microsoft relaxes for PCs that aren't in a company domain. Results:
- **Match**: same as the baseline.
- **Differs**: set to another value.
- **Not set**: no policy, so Windows' own default applies. That is often, but not always, the same value.

The baseline is written for managed business PCs. Some settings block things a home PC may need (for example
network access for local accounts, or remote help). Change only what suits how you use the PC, after a backup.
The scan reports Windows updates still waiting from Windows Update's own last check, so it doesn't go online for it.

**Compare with the previous scan:**

```powershell
.\.claude\skills\pc-security-scan\scripts\Get-ScanSummary.ps1
```

It prints severity counts, which techniques went up or down since the last run, the High and Medium details,
failing hardening checks and apps not used in 90+ days.

**Scanner options:**

| Option | Effect |
|---|---|
| `-RecentDays 90` | Look further back for new files and events (default 30) |
| `-SkipCveLookup` | No vulnerability lookup; faster. Add `-SkipWinget` to run fully offline |
| `-CveLookupAllApps` | Also try to match every other installed app to NVD (slow without a key) |
| `-SkipFileScan`, `-SkipEventLogs`, `-SkipWinget` | Skip the slower parts |
| `-OutDir <folder>` | Write the reports somewhere else |
| `-NvdApiKey <key>` | Use a key without the environment variable (it then shows in your shell history) |

### Run 2: Beacon monitor

```powershell
.\pc_beacon_monitor.ps1 -OutDir .\output
```

Always pass `-OutDir`: without it, the reports go to your Desktop, which may sync to OneDrive.

**While it runs:**
- Use the PC normally and leave it on overnight. Malware is easiest to spot when nobody is using the PC.
- It keeps the PC awake until it finishes. Use `-NoKeepAwake` to allow sleep; capture pauses while the PC sleeps.
- **Don't shut down, restart or sign out.** That closes the window before the report is written. The raw capture is
  saved every minute, so you can still make the report (see "If it was interrupted" below).
- Press **Ctrl+C** to stop early. It still writes the report from what it captured.

**What it produces** (in the `-OutDir` folder):

| File | Contents |
|---|---|
| `Beacon-Report-<PC>-<time>.html` | The report (sections below) |
| `Beacon-Findings-<PC>-<time>.csv` | One row per program and destination: severity, score, program, path, signer, destination, port, connections, check-in interval, timing variation (CV), share while idle, signals |
| `Beacon-Capture-<PC>-<time>.csv` | The raw capture: every connection seen, saved every minute. Keep it to re-analyse later. |

**What's in the HTML report:**

| Section | Shows |
|---|---|
| Summary | The verdict, a **Network risk** gauge, a **Capture quality** gauge and the counts of connections, programs and destinations. Capture quality is highest with Sysmon records, lower with sampling only, and lowest when not run as administrator. |
| Activity over time | Connections per time slice. Faded bars are times you were away. Malware keeps a steady flagged share even then. |
| Flagged traffic | Program/destination pairs that behave like a beacon, with the reasons and VirusTotal/AbuseIPDB lookup links |
| DNS beacons and tunnelling | Suspicious DNS lookup patterns. It needs Sysmon, and is empty without it. |
| How to check a flagged item | Step-by-step checks |
| Top talkers | Programs that made the most connections |
| All traffic | Every program/destination pair, flagged or not |

**How to read a flagged item:**
- **Most flagged items are legitimate.** Updaters, antivirus, sync clients, VPN and DNS-filter clients and
  telemetry all check in on a schedule. What matters is *which program* and *where to*.
- **Check the program first.** Is the path software you installed? Is it signed by the vendor you expect?
- **Then check the destination**, using the lookup links.
- **What the signals mean:**

  | Signal | Means |
  |---|---|
  | regular check-ins (CV) | Connects on a fixed schedule. A CV under 0.35 is machine-like timing. |
  | raw IP address | No DNS name was seen for the destination. |
  | % while you were idle | Share of its connections made while nobody used the PC. |
  | not validly signed | The program file has no valid signature. Store apps under `WindowsApps` show this too, because they're signed as a package. |
  | connection held open | One connection stayed open a long time. |
  | dynamic DNS / tunnel | The destination is a dynamic-DNS or tunnel domain (ngrok, DuckDNS, ...). |

**If it was interrupted** (shutdown, sign-out, window closed), build the report from the capture:

```powershell
.\pc_beacon_monitor.ps1 -AnalyzeCsv .\output\Beacon-Capture-<PC>-<time>.csv -OutDir .\output
```

A re-analysis uses the 5-second samples only: it doesn't add Sysmon's records, which are read only during a live run.

**Beacon monitor options:**

| Option | Effect |
|---|---|
| `-Hours 48` | How long to watch (default 24) |
| `-IntervalSeconds 3` | How often to sample (default 5) |
| `-NoKeepAwake` | Allow the PC to sleep |
| `-NoReverseDns` | Don't reverse-look-up IPs that had no DNS name |
| `-AnalyzeCsv <file>` | Re-analyse a saved capture instead of capturing |

### Run 3: Space and speed reports

```powershell
.\.claude\skills\pc-space-speed\scripts\Get-SpaceReport.ps1     # add -Deep for the Windows component store (5-15 min more)
.\.claude\skills\pc-space-speed\scripts\Get-SystemReport.ps1
```

**What they produce** (in `output\`):

| File | Contents |
|---|---|
| `space-<time>.txt` | What fills the disks: free space per drive (and the change since the last run), cleanable items with sizes, dev caches, page file, hibernation file, restore points, Windows.old, WSL and Docker disks, user folders, and the largest folders and files |
| `space-<time>.csv` | The same data as rows: Section, Name, Path, GB, Note |
| `system-<time>.txt` | What slows the PC: heat and throttling, boot times and slow-starting items, Fast Startup, startup apps, non-Microsoft services and scheduled tasks, what is busy now, memory and page file, disk health and TRIM, hardware, disk and shutdown problems, apps that hung or crashed, and driver and BIOS age |

The space report notes what each cleanable item is and what cleaning it costs (for example, "fetched again if
needed"). The system report lists each startup app, service and task with its publisher and command. The fixes are
in Run 4.

### Run 4: Fixes (optional)

Each fix script shows what it would do unless you add `-Apply`, and `-Apply` needs the exact items you choose. Read the
dry run before applying.

**Dashboard:** after a scan, this opens a window with everything left to fix, what is ongoing and what is done:

```powershell
.\.claude\skills\pc-security-scan\scripts\Show-Dashboard.ps1
```

- **Automatic fixes** (hardening items and winget updates): **Apply all**, or tick some and **Apply selected**. It shows
  the list and asks first, takes a backup, then runs them one at a time. "Your call" items change how you use the PC, so
  Apply all leaves them out: tick them yourself.
- **Manual fixes**: select one for steps written for your PC, and mark it Start or Mark done. Progress is kept until a
  newer scan. The same steps are saved as `Manual-Fix-Runbook-<PC>.md`.
- Uninstalling apps is not automated here: use `Uninstall-Apps.ps1`.

Or run the scripts yourself, in this order:

1. **Back up:** `Backup-State.ps1`. It makes a restore point (Windows allows one per 24 hours). It also exports the
   firewall, audit policy, SMB settings and security registry keys to `output\backup-<time>\`.
2. **Harden:** `Set-Hardening.ps1` (report), then `-Apply -Only <items>`.
3. **Update apps:** `Update-Apps.ps1 -Id <winget id>` (dry run), then add `-Apply`.
4. **Uninstall apps:** `Uninstall-Apps.ps1 -Name '<exact app name>'` (dry run), then add `-Apply`.
5. **Space and speed:** `Clear-Space.ps1`, `Set-Startup.ps1` and `Move-DevCache.ps1`, the same way.
6. **Check:** run Run 1 again, then `Get-ScanSummary.ps1` to see what changed.

Every change is logged in `output\`, with an undo command where one exists (see the [output reference](#everything-in-output)).
Script details are in [Script reference](#script-reference). Full help for any script: `Get-Help .\<script>.ps1 -Full`.

**Undo:**

| Change | Undo |
|---|---|
| Anything | System Restore: `rstrui.exe`, then pick the restore point |
| Firewall | `netsh advfirewall import output\backup-<time>\firewall.wfw` |
| Audit policy | `auditpol /restore /file:output\backup-<time>\auditpol.csv` |
| Registry settings | `reg import output\backup-<time>\<key>.reg`. This restores old values but doesn't delete values a fix added: remove those with `Remove-ItemProperty`. |
| Startup items | `.\Set-Startup.ps1 -Undo output\startup-changes-<time>.csv` |
| Moved dev caches | The undo command for each move is in `output\moves-<date>.log` |

### How often

- **Security scan:** monthly, after installing new software, or when something seems wrong.
- **Beacon monitor:** for 24-48 hours, including a night, when something seems wrong or after a scan finding you
  can't explain.
- **Space and speed reports:** when the disk is filling up or the PC feels slow.

## Everything in `output\`

| File or folder | Made by | Contents |
|---|---|---|
| `AttackSurface-<PC>-<time>.html` and `-findings.csv`, `-todo.csv`, `-hardening.csv`, `-updates.csv`, `-apps.csv`, `-cves.csv`, `-excluded.csv`, `-baseline.csv` | Security scan | Report, flagged items, to-do list, Windows checks, app checks, vulnerabilities, excluded false alarms, baseline comparison |
| `App-Hardening-Guide-<PC>-<time>.md` | Security scan | Hardening checklist for your apps |
| `Manual-Fix-Runbook-<PC>.md` | `Runbook.ps1`, `Show-Dashboard.ps1` | Steps for the fixes you make by hand |
| `dashboard-<date>.log`, `dashboard-state.json` | `Show-Dashboard.ps1` | What it ran, with full output; your progress |
| `last-run-console.txt` | `Invoke-Scan.ps1` | Console output of the last scan run through the skill |
| `Beacon-Report-*.html`, `Beacon-Findings-*.csv`, `Beacon-Capture-*.csv` | Beacon monitor | Report, findings, raw capture |
| `space-<time>.txt` / `.csv` | `Get-SpaceReport.ps1` | Disk space report |
| `system-<time>.txt` | `Get-SystemReport.ps1` | Speed and health report |
| `backup-<time>\` | `Backup-State.ps1` | `firewall.wfw`, `auditpol.csv`, `smb.txt`, `*.reg` (and folder permissions with `-AclPaths`) |
| `removed-fw-rules-<time>.csv` | `Set-Hardening.ps1 -Only StaleFirewall` | The firewall rules it removed |
| `updates-<date>.log` | `Update-Apps.ps1` | Each upgrade and its result |
| `uninstall-<date>.log` | `Uninstall-Apps.ps1` | Each uninstall, its method and leftovers removed |
| `cleanup-<date>.log` | `Clear-Space.ps1` | What was cleaned and how much space was freed |
| `startup-changes-<time>.csv` | `Set-Startup.ps1` | Startup changes, used by `-Undo` |
| `moves-<date>.log` | `Move-DevCache.ps1` | Each cache moved, with its undo command |

## Using the Claude Code skills

1. Install [Claude Code](https://claude.com/claude-code).
2. Start it in this folder from an elevated terminal, or from VS Code opened with **Run as administrator**. Skills in
   `.claude/skills` are picked up automatically.
3. Ask in plain words, or use the skill name:
   - "Scan this PC for security problems" or `/pc-security-scan`
   - "Free up space on C: and speed up boot" or `/pc-space-speed`

Claude runs the read-only reports first, explains what it found, and asks before each list of changes. Before
changing settings, the security skill takes a backup (restore point, registry and firewall exports). Both skills log
every change in `output\`, with an undo command where one exists.

Note: `pc-security-scan/TRIAGE.md` lists false positives seen on the author's PC, and some examples name the
author's tools. Claude still checks each finding on your PC before calling it false.

## Script reference

Run these from an elevated PowerShell after `Set-ExecutionPolicy -Scope Process Bypass`.

### Security (`.claude\skills\pc-security-scan\scripts`)

```powershell
.\Invoke-Scan.ps1                      # run the scanner with your NVD key; reports go to <repo>\output
.\Get-ScanSummary.ps1                  # severity counts, changes since the last scan, hardening gaps, unused apps
.\Set-Hardening.ps1                    # report which hardening items are OK / TODO (no changes)
.\Show-Dashboard.ps1                   # window: what to fix, ongoing, done; apply all or selected
.\Runbook.ps1                          # write the manual-fix steps for this PC
.\Backup-State.ps1                     # restore point + firewall, audit, SMB and registry exports
.\Set-Hardening.ps1 -Apply -Only SmbSigning,Llmnr,AutoRun
.\Update-Apps.ps1 -Id Google.Chrome    # dry run; add -Apply to upgrade with winget
.\Uninstall-Apps.ps1 -Name 'Exact App Name'   # dry run shows the method; add -Apply
```

Hardening items for `-Only`:

| Item | Change |
|---|---|
| `StaleFirewall` | Remove firewall rules for programs that no longer exist |
| `WritablePath` | Make folders in the system PATH writable by admins only (`-PathFolders` to limit) |
| `SmbSigning` | Require SMB signing |
| `Llmnr` | Turn off LLMNR name resolution |
| `AutoRun` | Turn off AutoRun for all drives |
| `ProcessAudit` | Log process creation with command lines (event 4688) |
| `ScriptBlockLogging` | Log PowerShell script blocks (event 4104) |
| `LogSizes` | Larger Security and PowerShell event logs |
| `RdpOff` | Turn off Remote Desktop and its firewall rules |
| `UacAlwaysNotify` | Set UAC to "Always notify" |
| `ScriptHostOff` | Turn off Windows Script Host (.vbs/.js files); check nothing you use needs it |

The last three change how you use the PC: read `TRIAGE.md` ("Needs the user's decision") first.

`Update-Apps.ps1` takes winget ids from the report's update list and upgrades one at a time. `Uninstall-Apps.ps1`
takes names exactly as they appear in the apps list. Its dry run shows each method: msi, inno, nsis, squirrel,
chromium, winget, steam-game, manual or interactive. If an uninstaller window stays open, click through it, then run
the same command again to clean up leftovers.

### Space and speed (`.claude\skills\pc-space-speed\scripts`)

```powershell
.\Get-SpaceReport.ps1                  # what fills the disks; -Deep adds the Windows component store (5-15 min)
.\Get-SystemReport.ps1                 # heat, boot times, startup apps, services, tasks, disk health, shutdowns
.\Clear-Space.ps1                      # dry run: every cleanable item, its size and how it is cleaned
.\Clear-Space.ps1 -Item UserTemp,ErrorReports,npm -Apply
.\Set-Startup.ps1 -Startup '<name from the system report>' -Task '\<task path>'   # dry run; add -Apply
.\Move-DevCache.ps1 -Name npm,pip -Target 'D:\Users\<you>\DevCache'                 # dry run; add -Apply
```

- **`Clear-Space` items:** `UserTemp`, `WindowsTemp`, `UpdateDownloads`, `DeliveryOptimization`, `ErrorReports`,
  `RecycleBin`, `ComponentStore`, and dev caches such as `npm`, `pip`, `uv`, `yarn`, `nuget`, `conda`,
  `playwright`. Emptying a folder never follows links, skips files in use and refuses system folders.
- **`Set-Startup`:** turns startup apps off with Task Manager's own switch, sets services to Manual (never
  Disabled), and refuses Windows' own services and tasks.
- **`Move-DevCache`:** moves each cache and sets the tool's own environment variable (`NPM_CONFIG_CACHE`,
  `PIP_CACHE_DIR`, ...). The default target is `E:\Users\<you>\DevCache`: use `-Target` if you have no E: drive.
  Restart terminals and editors afterwards.
- **Page file, hibernation and restore-point storage** are changed in Windows settings, not by a script. See
  `pc-space-speed/REFERENCE.md` for when it helps and how to undo it.

## Troubleshooting

| Problem | Fix |
|---|---|
| "running scripts is disabled on this system" | Run `Set-ExecutionPolicy -Scope Process Bypass` in that window first |
| Warnings that checks were skipped | Run PowerShell as administrator |
| CVE lookup slow or rate-limited | Add an NVD API key, or use `-SkipCveLookup` |
| No pending-updates list | Install "App Installer" from the Microsoft Store to get winget |
| Script blocked after a ZIP download | Read it, then `Unblock-File` (see Download the scripts) |
| Beacon monitor ended without a report | The PC was shut down, restarted or signed out. Rebuild the report with `-AnalyzeCsv` (Run 2). |
| Beacon report's DNS section is empty | That section needs Sysmon (see Requirements) |

## Repository layout

```
pc_attack_surface_scan.ps1        security scan (standalone)
known-false-alarms.csv            fingerprints of known false alarms the scan excludes
pc_beacon_monitor.ps1             network beacon monitor (standalone)
app/                              the TidyShield app: window, engine, screens, installer script, build.ps1
docs/screens/                     pictures for this page
.claude/skills/pc-security-scan/  SKILL.md, TRIAGE.md, scripts/
.claude/skills/pc-space-speed/    SKILL.md, REFERENCE.md, scripts/
output/                           your reports, backups and logs (git-ignored, created on first run)
baselines/                        Microsoft security baselines you download (optional, git-ignored)
```

## Disclaimer

Provided as is, without warranty. The reports are read-only. With `-Apply`, the fix scripts change Windows settings,
uninstall apps and delete cache files. Read what each dry run shows, and back up first. These tools don't replace
antivirus software or a professional incident response.

## License

[MIT](LICENSE): free to use, change and share, including commercially, as long as the copyright notice is kept.
