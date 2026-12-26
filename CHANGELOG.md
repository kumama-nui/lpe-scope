# Changelog

## 1.4.0

- Keep no-argument, colored, compact credential hunting useful without Python or pdftotext; install and download nothing.
- Expand Linux's native reader to configuration/history patterns, connection URIs, credential tables, BOM UTF-16, Office/ZIP via existing unzip and gzip via existing gzip. Match the shared positive/negative credential fixtures.
- Add bounded simple PDF text readers: Python's standard library or optional existing Perl Inflate on Linux, built-in .NET on Windows, and uncompressed-stream awk support when neither Python nor Perl is available. Label extraction as partial and skip encrypted documents.
- Generate self-contained inspection commands that reuse the available reader and show a bounded excerpt without starting a scan. Keep credential values out of findings and reports.
- Add original PDF fixtures, missing-tool PATH tests, UTF-16 archive tests and executable confirmation-command checks; preserve Windows PowerShell 5.1 support.

## 1.3.0

- Enable bounded credential content hunting by default on Linux and Windows; Full mode only raises scan budgets.
- Match concrete configuration values, connection strings/URIs, history authentication arguments, credential tables, plaintext mail and private-key headers.
- Read DOCX/XLSX/PPTX/ODT/ODS, ZIP members and gzip text without filesystem extraction. Read the first 20 PDF pages when pdftotext is available.
- Add focused home/profile, application, document and backup paths, including Windows application directories referenced by services/tasks.
- Replace existence-only config/history alerts with content signals. Suppress blank/dynamic/placeholder values, sample files, dependency directories and repeated findings per file.
- Retain paths, line/member locations and match types, never file-hunt values. Attach exact quoted manual inspection commands and group relevant unsupported documents for review.
- Bound time, depth, file count, input sizes and archive expansion; reject XML declarations and skip links/reparse points. Isolate Python imports and avoid bytecode writes.
- Add shared positive/negative matcher fixtures and synthetic real-file tests for documents, archives, UTF-16, corrupt members, limits, metadata quoting and value withholding on both platforms.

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
