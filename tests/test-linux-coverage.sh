#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
test_dir=$(mktemp -d -t lpe-scope-coverage.XXXXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT
export TMPDIR="$test_dir"
# Import definitions only; never run a collector against the test machine.
source <(sed '/^banner$/,$d' "$repo/linux/lpe-scope.sh")
reset_findings() {
  FIND_SEV=(); FIND_CAT=(); FIND_TITLE=(); FIND_EVIDENCE=(); FIND_NEXT=(); FIND_COMMANDS=()
  FINDING_KEYS=(); FINDING_GROUPS=()
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_count() { [[ ${#FIND_SEV[@]} -eq $1 ]] || fail "$2: expected $1, got ${#FIND_SEV[@]}"; }
mock_uid=$(( $(command id -u) + 10000 ))
id() { case "$1" in -u) printf '%s\n' "$mock_uid" ;; -un) printf 'student\n' ;; *) return 1 ;; esac; }
declare -A writable=()
path_is_writable() { [[ ${writable[$1]:-0} == 1 ]]; }
path_is_searchable() { [[ -d $1 ]]; }
file_meta() { printf 'synthetic-root:root %s\n' "$1"; }

mkdir -p "$test_dir/parent" "$test_dir/sticky" "$test_dir/jobs" "$test_dir/early" "$test_dir/late" "$test_dir/fixed" "$test_dir/data"
printf 'fixed\n' >"$test_dir/parent/job"
writable["$test_dir/parent"]=1
signal=$(path_control_signal "$test_dir/parent/job")
[[ $signal == *'creation/replacement parent'* ]] || fail 'Read-only file with a writable parent was missed'
# Sticky directory and object belong to a different identity than the mocked uid.
printf 'fixed\n' >"$test_dir/sticky/job"
chmod 1777 "$test_dir/sticky"
writable["$test_dir/sticky"]=1
if path_control_signal "$test_dir/sticky/job" >/dev/null; then fail 'Sticky directory bypass was assumed'; fi

hostile="/opt/\$(touch $test_dir/SHOULD_NOT_EXIST); [quoted path].sh"
tokens=$(command_tokens "/bin/bash '$hostile'")
[[ $tokens == $'/bin/bash\n'"$hostile" && ! -e $test_dir/SHOULD_NOT_EXIST ]] || fail 'Lexer evaluated or split literal metadata'

cat >"$test_dir/crontab" <<'EOF'
# ordinary comments and variable declarations are not jobs
PATH=/usr/bin:/bin
* * * * * root /opt/root.sh
* * * * * student /opt/user.sh
@reboot root /opt/reboot.sh
@hourly student /opt/user-hourly.sh
EOF
[[ $(root_cron_commands "$test_dir/crontab") == $'/opt/root.sh\n/opt/reboot.sh' ]] || fail 'Cron identity or @schedule parsing'
printf 'PATH=/first\n* * * * * root backup\nPATH="/second"\n@hourly root backup\n' >"$test_dir/paths-cron"
[[ $(root_cron_commands "$test_dir/paths-cron" system 1) == $'/first\tbackup\n/second\tbackup' ]] || fail 'Cron PATH was not tied to its own job'
printf '1 5 daily /opt/daily.sh\n' >"$test_dir/anacron"
[[ $(root_cron_commands "$test_dir/anacron" anacron) == /opt/daily.sh ]] || fail 'Anacron parsing'
printf '@reboot /opt/start.sh\n' >"$test_dir/spool"
[[ $(root_cron_commands "$test_dir/spool" spool) == /opt/start.sh ]] || fail 'Root spool parsing'

for name in backup invalid.sh nonexec; do printf '#!/bin/sh\ntrue\n' >"$test_dir/jobs/$name"; done
chmod +x "$test_dir/jobs/backup" "$test_dir/jobs/invalid.sh"
writable["$test_dir/jobs"]=1
reset_findings
inspect_root_command "/usr/bin/nice run-parts '$test_dir/jobs'" root-test "$test_dir/crontab"
expect_count 1 'Run-parts executable/name filtering'
[[ ${FIND_TITLE[0]} == *'/backup' ]] || fail 'Valid run-parts job missed'
inspect_root_command "/usr/bin/run-parts '$test_dir/jobs'" second-definition "$test_dir/crontab"
expect_count 1 'Same artifact was duplicated'
[[ ${FIND_EVIDENCE[0]} == *second-definition* ]] || fail 'Grouped artifact lost context'

printf 'print(1)\n' >"$test_dir/parent/backup job.py"
reset_findings
inspect_root_command "/usr/bin/python3 '$test_dir/parent/backup job.py'" root-test "$test_dir/crontab"
expect_count 1 'Interpreter script with spaces'
reset_findings
inspect_root_command "/bin/bash '$test_dir/parent/job'" root-test "$test_dir/crontab"
expect_count 1 'Extensionless interpreter script'
reset_findings
inspect_root_command "/usr/bin/python3 -c '$test_dir/parent/job'" root-test "$test_dir/crontab"
expect_count 0 'Interpreter inline code was treated as a script path'
reset_findings
inspect_root_command "cd '$test_dir/parent' && ./job" root-test "$test_dir/crontab"
expect_count 1 'Literal working directory and relative script'

printf '#!/bin/sh\ntrue\n' >"$test_dir/fixed/backup"
chmod +x "$test_dir/fixed/backup"
writable["$test_dir/early"]=1; writable["$test_dir/late"]=1
reset_findings
inspect_root_command backup root-test "$test_dir/crontab" "$test_dir/early:$test_dir/fixed"
expect_count 1 'Earlier writable job PATH'
reset_findings
inspect_root_command backup root-test "$test_dir/crontab" "$test_dir/fixed:$test_dir/late"
expect_count 0 'Unreachable later PATH entry'
inspect_root_command "PATH=$test_dir/early:$test_dir/fixed backup" root-test "$test_dir/crontab" "$test_dir/fixed"
expect_count 1 'Inline job PATH assignment'

writable["$test_dir/data"]=1
printf '#!/bin/sh\ncd "%s"\ntar -cf /opt/archive.tar *\n' "$test_dir/data" >"$test_dir/wildcard.sh"
reset_findings
inspect_wildcard_script "$test_dir/wildcard.sh" root-test
expect_count 1 'Root job unguarded wildcard'
printf '#!/bin/sh\ncd "%s"\ntar -cf /opt/archive.tar "*"\n' "$test_dir/data" >"$test_dir/quoted.sh"
reset_findings
inspect_wildcard_script "$test_dir/quoted.sh" root-test
expect_count 0 'Quoted wildcard was treated as expansion'
for line in 'tar -cf /opt/archive.tar -- *' 'echo tar -cf /opt/archive.tar *'; do
  printf '#!/bin/sh\ncd "%s"\n%s\n' "$test_dir/data" "$line" >"$test_dir/guarded.sh"
  reset_findings
  inspect_wildcard_script "$test_dir/guarded.sh" root-test
  expect_count 0 'Guarded wildcard or echoed command'
done
printf '#!/bin/sh\ncd "%s"\n/usr/bin/tar -cf /opt/archive.tar *\n' "$test_dir/data" >"$test_dir/absolute.sh"
reset_findings
inspect_wildcard_script "$test_dir/absolute.sh" root-test
expect_count 1 'Qualified wildcard command'

for policy in '(student) NOPASSWD: /usr/bin/find' "(#$mock_uid) ALL" '(root) !/usr/bin/su' '(root) /usr/bin/id' 'Defaults env_keep+=LD_PRELOAD'; do
  reset_findings
  analyze_sudo_policy "$policy"
  expect_count 0 "Irrelevant sudo policy: $policy"
done
for policy in '(root) NOPASSWD: /usr/bin/find' '(ALL : ALL) ALL'; do
  reset_findings
  analyze_sudo_policy "$policy"
  expect_count 1 'Useful root sudo policy'
  [[ ${FIND_SEV[0]} == HIGH ]] || fail 'Useful sudo policy priority'
done
reset_findings
analyze_sudo_policy $'Defaults env_keep+=LD_PRELOAD\n(root) /usr/bin/id'
expect_count 1 'Preserved loader variable with an allowed root command'
[[ ${FIND_EVIDENCE[0]} == *env_keep* ]] || fail 'Loader variable context missing'
reset_findings
analyze_sudo_policy '(backup) /opt/custom-helper'
expect_count 1 'Different sudo RunAs identity'
[[ ${FIND_SEV[0]} == MED ]] || fail 'Custom RunAs assumed root'
reset_findings
analyze_sudo_policy 'sudo: a password is required'
expect_count 1 'Unavailable authenticated sudo policy'
[[ ${FIND_COMMANDS[0]} == 'sudo -l' ]] || fail 'Missing interactive policy next check'

have() { [[ $1 == findmnt ]]; }
path_is_executable() { [[ $1 != /synthetic/nonexec ]]; }
run_limited_quiet() { printf '%s\n' "$mount_options"; }
mount_options=rw,nosuid
if privilege_bits_active /synthetic/suid; then fail 'nosuid ignored'; fi
mount_options=rw,noexec
if privilege_bits_active /synthetic/suid; then fail 'noexec ignored'; fi
mount_options=rw
if privilege_bits_active /synthetic/nonexec; then fail 'Non-executable privileged file accepted'; fi
privilege_bits_active /synthetic/suid || fail 'Executable SUID candidate lost'
run_limited_quiet() {
  printf '%s\n' '/ ext4 rw' '/opt ext4 rw' '/home xfs rw,nosuid' '/share nfs rw' '/run tmpfs rw' '/var/data btrfs rw'
}
[[ $(privilege_scan_roots) == $'/\n/opt\n/var/data' ]] || fail 'Local separate mount coverage or network/nosuid exclusion'
printf 'Linux cron, run-parts, script, PATH, wildcard, sudo and mount regressions: PASS\n'
