# Changelog

## 1.2.0

- Enable ANSI colors by default on both platforms, including remote/non-TTY shells. Keep top 10 candidates, next commands and `NO_COLOR` support without display arguments.
- Follow root cron/anacron/run-parts, interpreter scripts, literal working directories, per-job PATH and writable creation/replacement parents. Group repeated Linux job artifacts.
- Add bounded root-job wildcard checks; suppress quoted wildcards, option terminators and echoed commands.
- Filter unrelated/inert sudo rules and retain authentication, RunAs and loader-variable context.
- Include eligible local mounts in SUID/SGID/capability scans; filter nosuid/noexec and inheritable-only capability signals.
- Check Windows service-object configuration/ACL rights, stopped/manual services, wrapper scripts, registered ServiceDll paths and custom service identities.
- Resolve relative task scripts only with an explicit working directory; suppress own-identity tasks and unresolved-path-only alerts.
- Use numeric data/control rights; exclude attribute-only, delete-only and registry CreateSubKey-only signals. Preserve unquoted-path search order and conditional parent-directory signals.
- Add sysprep/web.config clues, PowerShell history fallback paths and saved Windows logon references.
- Add positive/negative coverage regressions and a Japanese coverage/limitations matrix. Fix service ACE flag parsing on Windows PowerShell 5.1.

## 1.1.0

- Default to a compact top-10 action queue; retain every candidate in reports.
- Add forced ANSI colors for remote shells, numbered priorities and green command blocks.
- Add concrete manual commands for each candidate, with quoted target names and paths.
- Add HTML priority filters, copy buttons and collapsed supporting evidence.
- Merge Windows service/task findings and filter unusable or inherit-only allow ACEs.
- Preserve deny-only group deny evidence and downgrade overlapping ACL signals.
- Remove generic PATH/group warnings and broad driver, software, storage, container and network inventories.
- Keep OS/kernel/build and local listeners as supporting LPE context.
- Recognize versioned SUID interpreters and paths containing spaces in capability output.
- Keep sudo NOPASSWD evidence visible during secret redaction.
- Add synthetic candidate, formatting, report, redaction and command-quoting regressions for both platforms.

## 1.0.0

- Initial Linux and Windows reconnaissance scripts, reports and Windows synthetic tests.
