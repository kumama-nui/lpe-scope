# LPE-Scope

Readable, single-file Linux and Windows local privilege-escalation reconnaissance for OSCP-style practice labs.

LPE-Scope turns host metadata into a short `CRIT / HIGH / MED / LOW` action queue. Each candidate includes evidence and the next manual check, followed by a fuller evidence notebook. It does not exploit a finding or claim that an ACL signal is proof of effective access.

> [!IMPORTANT]
> This is an unofficial learning tool, not an OffSec product and not a statement that the tool is permitted in an exam. Rules change. Check the current [OSCP+ Exam Guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) and decide for yourself before exam use. The repository is intended primarily for systems you own and authorized labs.

## Tools

| Target | File | Runtime | Reports |
|---|---|---|---|
| Linux | `linux/lpe-scope.sh` | Bash 4+ and common GNU userland | terminal, text, standalone HTML |
| Windows | `windows/lpe-scope.ps1` | Windows PowerShell 5.1+ | terminal, text, JSON, standalone HTML |

Both tools default to a focused quick pass and offer a broader full pass. They make no network requests and execute no exploit. Apart from private temporary data and reports explicitly requested by the operator, they do not create test artifacts or modify target configuration, permissions, services, or tasks.

## Quick start

Linux:

```bash
chmod +x linux/lpe-scope.sh
./linux/lpe-scope.sh

./linux/lpe-scope.sh --full \
  --report /tmp/lpe-scope.txt \
  --html /tmp/lpe-scope.html
```

Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\windows\lpe-scope.ps1

powershell -NoProfile -ExecutionPolicy Bypass -File .\windows\lpe-scope.ps1 `
  -Mode Full `
  -TextReport .\lpe-scope.txt `
  -HtmlReport .\lpe-scope.html `
  -JsonReport .\lpe-scope.json
```

Offline Windows UI/report demo using synthetic data:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\windows\lpe-scope.ps1 `
  -Demo -HtmlReport .\demo.html -JsonReport .\demo.json
```

## What Windows checks

- OS/build, current identity, integrity level, group SIDs, and high-value token privileges
- UAC policy and both `AlwaysInstallElevated` policy locations
- privileged services, executable/directory ACL signals, service registry ACL signals, and unquoted paths
- privileged scheduled-task actions and referenced artifact/directory ACL signals
- machine `Run` / `RunOnce`, common Startup, and machine `PATH` trust boundaries
- unattended-file metadata, Winlogon value names, PowerShell-history metadata, Credential Manager references, and credential-like environment-variable names
- driver metadata and signatures in full mode
- loopback listeners and uninstall-registry software inventory

The Windows collector deliberately avoids `Win32_Product`, credential value collection, file-content searches, payload generation, write tests, service/task triggers, and remote requests.

## Reading results

- `CRIT`: several important conditions are visible, but manual confirmation is still required.
- `HIGH`: strong escalation candidate worth checking first.
- `MED`: plausible candidate with missing context or a required precondition.
- `LOW`: context that may become useful when correlated with another observation.

ACL matches are intentionally called **signals**. An allow ACE can be neutralized by deny ACEs, integrity levels, ownership, inheritance, path resolution, or a different runtime identity. Confirm the exact privileged consumer and effective access manually.

## Safety model

- no network requests
- no exploit or payload execution
- no service, task, installer, device, or IPC trigger
- no permission, registry, policy, or configuration changes
- no writable-test files placed in candidate directories
- credential values and candidate file contents excluded from Windows reports
- credential-like strings sanitized before Windows evidence is retained
- Linux secrets redacted by default; `--reveal-secrets` is an explicit operator choice

Requested report files are the only persistent Windows output. Read-only commands may still be logged by the target's auditing controls.

## Documentation

- [Windows guide (Japanese)](docs/windows-ja.md)
- [Linux guide (Japanese)](docs/linux-ja.md)
- [Security policy](SECURITY.md)

## Technical references

- Microsoft: [Win32_Service class](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-service)
- Microsoft: [Get-ScheduledTask](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask)
- Microsoft: [AlwaysInstallElevated policy](https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated)
- Microsoft: [Security descriptors](https://learn.microsoft.com/en-us/windows/desktop/SecAuthZ/security-descriptors)

## 日本語概要

Linux版とWindows版を同じ優先度・証跡・次の確認事項という形式に揃えた、OSCP形式の練習環境向けLPE偵察ツールです。自動exploitではなく、手作業で相関確認する対象を短く整理することに重点を置いています。試験での利用可否を保証するものではないため、受験時は必ずその時点のOffSec公式ルールを確認してください。

## License

[MIT](LICENSE)
