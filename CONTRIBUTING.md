# Contributing

Bug reports, false alarms, ideas and code are welcome. `main` only changes through pull requests.

## Report a problem

Open an issue with your Windows version and language, and what you expected. **Don't attach reports or logs**: they list your PC's weak points.
Copy only the lines that matter and remove names and paths. For a security hole in the app itself, don't write the details in a public issue:
ask for a private contact there.

## Change something

1. Fork the repository and make a branch.
2. Build and test in PowerShell as administrator. You need only Windows; the build downloads its tools once and checks their hashes.

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\app\build.ps1            # the program and its installer, in app\build
   .\app\Test-Engine.ps1      # must end with "All passed"
   ```

3. To see the screens without installing, serve `app\ui` with any local web server and open `demo.html` (add `?new`, `?alarm`, `?fail` or `?update`).
4. Open a pull request that says what changed and how you tested it.

## Where things are

| Part | File |
|---|---|
| Window; runs one engine command at a time | `app/TidyShield.cs` |
| Every command that reads or changes the PC | `app/Engine.ps1` |
| Second check for false alarms | `app/SecondLook.ps1` |
| Screens | `app/ui/` |
| Installer | `app/installer.iss` |
| Scanner | `pc_attack_surface_scan.ps1` |
| Fix, clean-up and speed scripts | `.claude/skills/*/scripts/` |

## Rules

- **It must work on any PC.** Detect things during the scan. Don't rely on English Windows (use SIDs, GUIDs and numbers), a drive letter, or an app being there.
- **Ask first, and undo where possible.** A new setting fix needs a way back. Changes to how someone uses the PC are `choice`, never part of "Fix all".
- **Clear a false alarm only on evidence** that a program without admin rights can't fake, never because of a name or path.
- **The app runs as administrator.** Never run or trust a file, folder or registry value that a normal program could have changed.
- **No firmware changes** from the app: give steps instead.
- PowerShell files must run on Windows PowerShell 5.1 and stay plain ASCII. The C# must compile with the compiler that comes with Windows (C# 5).

## Releases (maintainer)

Set the version in `app/build.ps1`, merge to `main`, build, then tag that commit `v<version>` and attach the installer with its SHA256.
**Keep the file name `TidyShield-Setup.exe`** and attach no other `.exe`. The README's download button and check always use the latest release that
isn't a pre-release, so `README.md` needs no change.

By contributing you agree that your work is under the [MIT license](LICENSE).
