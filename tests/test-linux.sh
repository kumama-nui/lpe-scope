#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
script="$root/linux/lpe-scope.sh"
test_dir=$(mktemp -d -t lpe-scope-test.XXXXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT
export TMPDIR="$test_dir"
bash -n "$script"
bash "$script" --demo --top 1 --color always --report "$test_dir/report.txt" --html "$test_dir/report.html" >"$test_dir/console"
grep -q 'Showing 1/3' "$test_dir/console"
grep -q $'\033\[' "$test_dir/console"
! grep -q '\[2\]\[HIGH\]' "$test_dir/console"
! grep -q 'Synthetic context' "$test_dir/console"
! grep -qE 'DemoSecretValue|Ordinary inventory noise' "$test_dir/report.txt" "$test_dir/report.html"
grep -q '<redacted>' "$test_dir/report.txt"
grep -q 'NOPASSWD: /usr/bin/find' "$test_dir/report.txt"
grep -q 'Readable application config' "$test_dir/report.txt"
grep -q 'data-filter="HIGH"' "$test_dir/report.html"
grep -q 'NEXT COMMANDS / Bash' "$test_dir/report.html"
bash "$script" --demo --no-color --all-findings >"$test_dir/plain"
! grep -q $'\033' "$test_dir/plain"
grep -q '\[3\]\[MED\]' "$test_dir/plain"

# Load definitions without evaluating the live entry point.
source <(sed '/^banner$/,$d' "$script")
hostile_path=$'/opt/O\x27Brien $(printf injected); [x]/file'
quoted=$(shell_quote "$hostile_path")
roundtrip=$(bash -c "printf '%s' $quoted")
[[ $roundtrip == "$hostile_path" ]]
[[ $(html_escape '<script>') == '&lt;script&gt;' ]]

# Fake collection results; no target filesystem or host enumeration is used.
have() { [[ $1 == getcap ]]; }
run_limited_quiet() {
  if [[ $1 == find ]]; then
    printf '%s\n' $'-rwsr-xr-x\troot:root\t/usr/bin/passwd' $'-rwsr-xr-x\troot:root\t/opt/python3.11'
  else
    printf '%s\n' '/usr/bin/ping cap_net_raw=ep' '/opt/Lab Python/python3.11 cap_setuid=ep'
  fi
}
file_meta() { printf 'root:root %s\n' "$1"; }
collect_suid_and_capabilities
[[ ${#FIND_SEV[@]} -eq 2 ]]
[[ ${FIND_TITLE[0]} == 'High-leverage SUID binary: python3.11' ]]
[[ ${FIND_COMMANDS[1]} == *'getcap -v /opt/Lab\ Python/python3.11'* ]]
[[ ${FIND_TITLE[*]} != *passwd* && ${FIND_TITLE[*]} != *ping* ]]
printf 'Linux compact view, reports, color, quoting, redaction and candidate tests: PASS\n'
