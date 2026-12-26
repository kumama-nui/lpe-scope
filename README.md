# LPE-Scope

A compact Linux and Windows LPE reconnaissance helper for OSCP-style labs. Each candidate comes with **priority, evidence, and ready-to-copy next commands**.

## v1.2: broader pattern coverage, compact defaults

- **No display arguments needed:** ANSI colors, top 10 candidates and next commands are enabled by default, including remote shells.
- Linux follows root cron/run-parts, interpreter scripts, literal working directories, job-specific PATH and writable replacement parents. SUID/capability scans also cover eligible local mounts.
- Windows checks service-object configuration rights, stopped/manual services, registered ServiceDll paths and wrapper scripts. Task scripts use an explicit working directory when available.
- The terminal shows the **top 10 candidates** by default. Raw inventories stay in supporting evidence.
- **Red / orange:** check first. **Yellow:** a condition still needs checking. **Green:** next commands.
- Findings for the same Windows service/task or Linux job artifact are merged.
- Attribute-only ACLs, unresolved task paths, unrelated user cron/PATH entries, standard SUID binaries and inactive privilege bits do not become action candidates.
- HTML includes severity filters, copy buttons, and collapsed evidence.
- All candidates remain available in reports and with `--all-findings` / `-AllFindings`.
- Suggestions are displayed, never executed automatically.

## Quick start

Linux (Bash 4+):

```bash
bash linux/lpe-scope.sh
bash linux/lpe-scope.sh --full --html /tmp/lpe.html --report /tmp/lpe.txt
```

Windows (Windows PowerShell 5.1+):

```powershell
.\windows\lpe-scope.ps1

.\windows\lpe-scope.ps1 -Mode Full -HtmlReport .\lpe.html -JsonReport .\lpe.json
```

Color is on by default. `NO_COLOR=1`, `--no-color` or `-NoColor` can disable it. Reports are saved only when requested; text/JSON reports contain no ANSI sequences.

| Display | Linux | Windows |
|---|---|---|
| Top N candidates | `--top 5` | `-Top 5` |
| Every candidate | `--all-findings` | `-AllFindings` |
| Full supporting evidence | `--details` | `-Details` |
| Synthetic demo | `--demo` | `-Demo` |
| HTML report | `--html report.html` | `-HtmlReport report.html` |
| Text report | `--report report.txt` | `-TextReport report.txt` |
| JSON report | — | `-JsonReport report.json` |

## Example candidate

```text
[1][HIGH] Service candidate: DemoUpdater
  | Context=Account=LocalSystem
  | Object=C:\Program Files\Demo App\updater.exe
  | Allow=Sid=S-1-5-32-545 Type=Allow Rights=Modify
  Confirm: Check the account, consumed path, permissions and trigger.
  Next commands (PowerShell):
    sc.exe qc 'DemoUpdater'
    sc.exe sdshow 'DemoUpdater'
    Get-Acl -LiteralPath 'C:\Program Files\Demo App\updater.exe' | Format-List Owner,AccessToString
```

## Focus

The selection follows the Linux and Windows privilege-escalation topics in OffSec's [OSCP+ Body of knowledge](https://help.offsec.com/hc/en-us/articles/38543335188756-OSCP-Body-of-knowledge). It is a practical LPE focus, not a prediction of every possible exam machine.

**Linux:** sudo rules, critical file permissions, cron/systemd consumers, unusual or useful SUID binaries, capabilities, readable application configs and user trails, writable root-process executables. OS/kernel/build and local listeners remain supporting context.

**Windows:** current token privileges, services and referenced files/directories, unquoted service paths with a relevant ACL signal, scheduled tasks, installer policy, Winlogon and unattended-file clues, PowerShell history. OS/build and local listeners remain supporting context.

See the [coverage and limitations matrix / 日本語](docs/coverage-ja.md). Static evidence does not resolve arbitrary DLL loads, script imports, effective systemd drop-ins or exact kernel exploit applicability.

Removed from collection: broad driver/signature inventories, installed-software inventories, generic autorun/PATH ACL sweeps, storage/mount inventories, container/socket surveys, network routes/firewall inventories, and kernel-module/hardening dumps. These subjects are not declared universally irrelevant; they are outside this tool's focused scan.

## Interpreting candidates

`CRIT` and `HIGH` identify stronger observed conditions. `MED` means a prerequisite or privileged consumer still needs confirmation. Pure `LOW` information stays out of the action queue.

ACL matches are signals, not proof of effective access. Disabled/deny-only groups do not supply allow rights; applicable deny entries reduce confidence. Commands inspect the specific service, task, or path. They do not automatically replace binaries, alter policy, restart services, or execute exploits.

Windows JSON schema `lpe-scope-oscp-v2` adds `Commands` to each finding. Terminal limits never truncate report candidates.

## Local demos and tests

```bash
bash linux/lpe-scope.sh --demo --html linux-demo.html
bash tests/test-linux.sh
```

```powershell
.\windows\lpe-scope.ps1 -Demo -HtmlReport windows-demo.html
.\tests\Test-WindowsLpeScope.ps1
```

Tests use synthetic data: no live target scans. They cover positive and negative cron/PATH/wildcard cases, mount exclusions, service DACLs, exact data rights, task working directories, grouping, default colors, commands, complete reports, escaping and redaction. Windows tests include Windows PowerShell 5.1.

## Guides and references

- [Linux guide / 日本語](docs/linux-ja.md)
- [Windows guide / 日本語](docs/windows-ja.md)
- [Pattern coverage and manual checks / 日本語](docs/coverage-ja.md)
- [Changes](CHANGELOG.md)
- Microsoft: [Win32_Service](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service), [Get-ScheduledTask](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask), [AlwaysInstallElevated](https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated)

No network requests or automatic exploitation. Requested reports and private temporary buffers are the tool's file outputs. Suggested content-review commands may display credentials when you choose to run them; review those locally.

Unofficial and not affiliated with OffSec. Exam use is governed by the current [OSCP+ Exam Guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide).

[MIT License](LICENSE) · [Security policy](SECURITY.md)
