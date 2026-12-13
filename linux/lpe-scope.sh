#!/usr/bin/env bash
# LPE-Scope - read-only Linux local privilege escalation reconnaissance.
# Use only on systems you own or are explicitly authorized to assess.

set -uo pipefail
umask 077
export LC_ALL=C

VERSION="1.0.0"
MODE="quick"
MAX_ITEMS=80
COMMAND_TIMEOUT=6
TIMEOUT_EXPLICIT=0
USE_COLOR=1
QUIET=0
REVEAL_SECRETS=0
TEXT_REPORT=""
HTML_REPORT=""

START_EPOCH=$(date +%s 2>/dev/null || printf '0')
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || printf 'unknown-time')
RUN_LOG=""

declare -a SECTION_TITLES=()
declare -a SECTION_BODIES=()
declare -a FIND_SEV=()
declare -a FIND_CAT=()
declare -a FIND_TITLE=()
declare -a FIND_EVIDENCE=()
declare -a FIND_NEXT=()
declare -a PHASE_TIMINGS=()
declare -A FINDING_KEYS=()

usage() {
  cat <<'EOF'
LPE-Scope - OSCP-oriented Linux privilege-escalation reconnaissance

Usage:
  ./lpe-scope.sh [options]

Options:
  --quick               Fast, focused scan (default)
  --full                Broader filesystem and credential-path scan
  --report FILE         Save a plain-text report
  --html FILE           Save a standalone HTML report
  --max-items N         Maximum lines shown per evidence block (default: 80)
  --timeout SEC         Per-command timeout (quick: 6s, full: 20s)
  --reveal-secrets      Include matched secret values; default shows names/paths only
  --no-color            Disable ANSI colors
  --quiet               Show findings only; reports still contain evidence
  -h, --help            Show help
  -V, --version         Show version

Safety properties:
  - Read-only checks; no exploitation or file-permission changes
  - No network requests
  - sudo is queried with -n, so the tool never asks for a password

Examples:
  ./lpe-scope.sh
  ./lpe-scope.sh --full --report /tmp/lpe.txt --html /tmp/lpe.html
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 2
}

is_uint() {
  [[ ${1:-} =~ ^[0-9]+$ ]]
}

while (($#)); do
  case "$1" in
    --quick) MODE="quick" ;;
    --full) MODE="full" ;;
    --report)
      shift
      (($#)) || die "--report requires a file path"
      TEXT_REPORT=$1
      ;;
    --html)
      shift
      (($#)) || die "--html requires a file path"
      HTML_REPORT=$1
      ;;
    --max-items)
      shift
      (($#)) || die "--max-items requires a number"
      is_uint "$1" || die "--max-items must be a positive integer"
      ((10#$1 > 0)) || die "--max-items must be greater than zero"
      MAX_ITEMS=$((10#$1))
      ;;
    --timeout)
      shift
      (($#)) || die "--timeout requires seconds"
      is_uint "$1" || die "--timeout must be a positive integer"
      ((10#$1 > 0)) || die "--timeout must be greater than zero"
      COMMAND_TIMEOUT=$((10#$1))
      TIMEOUT_EXPLICIT=1
      ;;
    --reveal-secrets) REVEAL_SECRETS=1 ;;
    --no-color) USE_COLOR=0 ;;
    --quiet) QUIET=1 ;;
    -h|--help) usage; exit 0 ;;
    -V|--version) printf 'LPE-Scope %s\n' "$VERSION"; exit 0 ;;
    --) shift; break ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

if [[ $MODE == full && $TIMEOUT_EXPLICIT == 0 ]]; then
  COMMAND_TIMEOUT=20
fi

if [[ ! -t 1 || -n ${NO_COLOR:-} || ${TERM:-dumb} == "dumb" ]]; then
  USE_COLOR=0
fi

if ((USE_COLOR)); then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_BLUE=$'\033[38;5;39m'
  C_CYAN=$'\033[38;5;45m'
  C_RED=$'\033[38;5;196m'
  C_ORANGE=$'\033[38;5;208m'
  C_YELLOW=$'\033[38;5;220m'
  C_GREEN=$'\033[38;5;82m'
  C_GRAY=$'\033[38;5;244m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_BLUE="" C_CYAN=""
  C_RED="" C_ORANGE="" C_YELLOW="" C_GREEN="" C_GRAY=""
fi

RUN_LOG=$(mktemp "${TMPDIR:-/tmp}/lpe-scope.XXXXXX") || die "cannot create temporary report buffer"

have() {
  command -v "$1" >/dev/null 2>&1
}

run_limited() {
  if have timeout; then
    timeout --signal=TERM "${COMMAND_TIMEOUT}s" "$@" 2>&1
  else
    "$@" 2>&1
  fi
}

run_limited_quiet() {
  if have timeout; then
    timeout --signal=TERM "${COMMAND_TIMEOUT}s" "$@" 2>/dev/null
  else
    "$@" 2>/dev/null
  fi
}

run_shell_limited() {
  local code=$1
  if have timeout; then
    timeout --signal=TERM "${COMMAND_TIMEOUT}s" sh -c "$code" 2>&1
  else
    sh -c "$code" 2>&1
  fi
}

limit_text() {
  local text=${1:-}
  printf '%s\n' "$text" | awk -v max="$MAX_ITEMS" '
    NR <= max { lines[NR] = $0 }
    END {
      shown = NR < max ? NR : max
      for (i = 1; i <= shown; i++) print lines[i]
      if (NR > max) printf "... [%d additional lines omitted]\n", NR - max
    }
  '
}

redact_text() {
  local text=${1:-}
  if ((REVEAL_SECRETS)); then
    printf '%s' "$text"
    return
  fi
  printf '%s' "$text" | sed -E \
    -e 's/(([Pp][Aa][Ss][Ss]([Ww][Oo][Rr][Dd])?|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn])[[:space:]]*[:=][[:space:]]*)[^ ,;]+/\1<redacted>/g' \
    -e 's/((--?)([Pp][Aa][Ss][Ss]([Ww][Oo][Rr][Dd])?|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy])[[:space:]]+)[^ ,;]+/\1<redacted>/g' \
    -e 's#(://[^:/[:space:]]+:)[^@/[:space:]]+@#\1<redacted>@#g'
}

plain_emit() {
  printf '%s\n' "$*" >>"$RUN_LOG"
}

banner() {
  local user host uid
  user=$(id -un 2>/dev/null || printf 'unknown')
  uid=$(id -u 2>/dev/null || printf '?')
  host=$(hostname 2>/dev/null || printf 'unknown')
  printf '%s\n' "${C_BLUE}+------------------------------------------------------------------+${C_RESET}"
  printf '%s\n' "${C_BLUE}|${C_RESET} ${C_BOLD}LPE-SCOPE ${VERSION}${C_RESET}  Linux Privilege Escalation Recon              ${C_BLUE}|${C_RESET}"
  printf '%s\n' "${C_BLUE}+------------------------------------------------------------------+${C_RESET}"
  printf '  Target : %s%s%s\n' "$C_CYAN" "$host" "$C_RESET"
  printf '  Context: %s%s%s (uid=%s) | mode=%s | network=off | read-only\n' "$C_CYAN" "$user" "$C_RESET" "$uid" "$MODE"
  printf '  Run ID : %s\n\n' "$RUN_ID"
  plain_emit "+------------------------------------------------------------------+"
  plain_emit "| LPE-SCOPE $VERSION  Linux Privilege Escalation Recon"
  plain_emit "+------------------------------------------------------------------+"
  plain_emit "Target: $host"
  plain_emit "Context: $user (uid=$uid) | mode=$MODE | network=off | read-only"
  plain_emit "Run ID: $RUN_ID"
  plain_emit ""
}

add_section() {
  local title=$1 body=${2:-}
  body=$(limit_text "$body")
  SECTION_TITLES+=("$title")
  SECTION_BODIES+=("$body")
  plain_emit ""
  plain_emit "## $title"
  plain_emit "$body"
  if ((QUIET == 0)); then
    printf '\n%s[%02d] %s%s\n' "$C_BLUE" "${#SECTION_TITLES[@]}" "$title" "$C_RESET"
    printf '%s\n' "$body" | sed 's/^/  /'
  fi
}

run_phase() {
  local label=$1 function_name=$2 before elapsed
  before=$SECONDS
  "$function_name"
  elapsed=$((SECONDS - before))
  PHASE_TIMINGS+=("$label: ${elapsed}s")
  if [[ ${LPE_SCOPE_TIMING:-0} == 1 ]]; then
    printf '[timing] %-28s %ss\n' "$label" "$elapsed" >&2
  fi
}

severity_color() {
  case "$1" in
    CRIT) printf '%s' "$C_RED" ;;
    HIGH) printf '%s' "$C_ORANGE" ;;
    MED) printf '%s' "$C_YELLOW" ;;
    LOW) printf '%s' "$C_GREEN" ;;
    *) printf '%s' "$C_GRAY" ;;
  esac
}

add_finding() {
  local sev=$1 cat=$2 title=$3 evidence=$4 next=$5 key
  key="$sev|$cat|$title|$evidence"
  [[ -n ${FINDING_KEYS[$key]+x} ]] && return
  FINDING_KEYS[$key]=1
  FIND_SEV+=("$sev")
  FIND_CAT+=("$cat")
  FIND_TITLE+=("$title")
  FIND_EVIDENCE+=("$evidence")
  FIND_NEXT+=("$next")
}

in_word_list() {
  local needle=$1 list=$2 item
  for item in $list; do
    [[ $item == "$needle" ]] && return 0
  done
  return 1
}

file_meta() {
  local path=$1
  if have stat; then
    stat -Lc '%A (%a) %U:%G %n' -- "$path" 2>/dev/null || ls -ld -- "$path" 2>/dev/null
  else
    ls -ld -- "$path" 2>/dev/null
  fi
}

is_world_writable() {
  local mode
  mode=$(stat -Lc '%a' -- "$1" 2>/dev/null) || return 1
  mode=${mode: -3}
  [[ $mode =~ ^[0-7]{3}$ ]] || return 1
  (( (8#$mode & 2) != 0 ))
}

gtfo_url_for() {
  local name=$1
  printf 'https://gtfobins.github.io/gtfobins/%s/' "$name"
}

collect_identity() {
  local body os user groups shell home sudo_out group risk path_body entry idx mode
  user=$(id -un 2>/dev/null || printf 'unknown')
  groups=$(id -nG 2>/dev/null || true)
  shell=${SHELL:-$(getent passwd "$(id -u)" 2>/dev/null | awk -F: '{print $7}')}
  home=${HOME:-$(getent passwd "$(id -u)" 2>/dev/null | awk -F: '{print $6}')}
  os=$(awk -F= '/^(PRETTY_NAME|NAME|VERSION|ID|ID_LIKE)=/{print}' /etc/os-release 2>/dev/null || true)
  body="$(id 2>&1)
hostname: $(hostname 2>/dev/null || printf 'unknown')
shell: ${shell:-unknown}
home: ${home:-unknown}
$os"
  add_section "Identity and operating system" "$body"

  if [[ $(id -u 2>/dev/null || printf '1') == 0 ]]; then
    add_finding LOW context "Scan is running as root" \
      "uid=0 makes writable-file checks reflect root access, not an unprivileged foothold." \
      "Re-run from the intended low-privilege shell for meaningful LPE results."
  fi

  for group in $groups; do
    case "$group" in
      docker|lxd|lxc|disk)
        add_finding HIGH groups "Privileged group membership: $group" \
          "Current groups: $groups" \
          "Confirm access to the associated socket/device and document the exact privilege boundary."
        ;;
      shadow)
        add_finding HIGH groups "Sensitive group membership: shadow" \
          "Current groups: $groups" \
          "Check whether /etc/shadow or equivalent credential stores are readable."
        ;;
      sudo|wheel|admin)
        add_finding MED groups "Administrative group membership: $group" \
          "Current groups: $groups" \
          "Run sudo -l with an authorized credential and review allowed commands and SETENV rules."
        ;;
      adm|systemd-journal)
        add_finding LOW groups "Log-reading group membership: $group" \
          "Current groups: $groups" \
          "Review service, cron, and authentication logs for paths, arguments, and credential exposure."
        ;;
    esac
  done

  if have sudo; then
    sudo_out=$(run_limited sudo -n -l || true)
    [[ -n $sudo_out ]] || sudo_out="sudo -n -l returned no policy output (password may be required)."
    add_section "Non-interactive sudo policy" "$(redact_text "$sudo_out")"
    if grep -qi 'NOPASSWD' <<<"$sudo_out"; then
      add_finding HIGH sudo "NOPASSWD sudo rule is visible" \
        "$(limit_text "$(grep -i 'NOPASSWD' <<<"$sudo_out")")" \
        "Map each permitted binary and argument restriction to its documented behavior; check GTFOBins manually."
    fi
    if grep -Eqi '(^|[/[:space:]])(apt|apt-get|awk|bash|busybox|cp|docker|env|find|less|man|more|mount|nmap|perl|python3?|ruby|rsync|tar|tee|vi|vim|wget)([[:space:],:*]|$)' <<<"$sudo_out"; then
      add_finding HIGH sudo "Sudo policy contains a commonly abusable utility" \
        "$(limit_text "$(grep -Ei '(apt|apt-get|awk|bash|busybox|cp|docker|env|find|less|man|more|mount|nmap|perl|python3?|ruby|rsync|tar|tee|vi|vim|wget)' <<<"$sudo_out")")" \
        "Verify the exact command, wildcard, environment, and argument constraints against GTFOBins."
    fi
  else
    add_section "Non-interactive sudo policy" "sudo is not installed or not present in PATH."
  fi

  path_body="PATH=${PATH:-<unset>}"
  idx=0
  IFS=':' read -r -a _path_entries <<<"${PATH:-}"
  for entry in "${_path_entries[@]}"; do
    idx=$((idx + 1))
    [[ -n $entry ]] || entry="."
    mode=$(file_meta "$entry" 2>/dev/null || printf 'missing')
    path_body+=$'\n'"[$idx] $mode"
    if [[ $entry == "." ]]; then
      add_finding HIGH path "Current directory is present in PATH" \
        "PATH=${PATH:-<unset>}" \
        "Identify privileged scripts or sudo rules that resolve commands without absolute paths."
    elif [[ -d $entry && -w $entry ]]; then
      risk=MED
      is_world_writable "$entry" && risk=HIGH
      add_finding "$risk" path "Writable PATH directory: $entry" \
        "$(file_meta "$entry")" \
        "Check whether a privileged process inherits this PATH and invokes a command by basename."
    fi
  done
  add_section "PATH trust chain" "$path_body"
}

collect_kernel() {
  local body knobs name value modules tools=""
  body="uname: $(uname -a 2>/dev/null || true)
kernel release: $(uname -r 2>/dev/null || true)
architecture: $(uname -m 2>/dev/null || true)
compiler architecture: $(getconf LONG_BIT 2>/dev/null || true) bit"
  for name in \
    kernel.unprivileged_userns_clone \
    kernel.unprivileged_bpf_disabled \
    kernel.yama.ptrace_scope \
    kernel.dmesg_restrict \
    kernel.kptr_restrict \
    fs.protected_hardlinks \
    fs.protected_symlinks; do
    value=$(sysctl -n "$name" 2>/dev/null || true)
    [[ -n $value ]] && body+=$'\n'"$name=$value"
  done
  add_section "Kernel and hardening context" "$body"

  for name in gcc cc clang make python python3 perl ruby go; do
    if have "$name"; then
      value=$(command -v "$name")
      tools+="${tools:+$'\n'}$name: $value"
    fi
  done
  [[ -n $tools ]] || tools="No common compiler/interpreter found in PATH."
  add_section "Available build and scripting tools" "$tools"

  if have lsmod; then
    modules=$(run_limited lsmod || true)
    add_section "Loaded kernel modules" "$modules"
  fi
}

collect_critical_permissions() {
  local paths path body="" meta writable_roots="" depth root world_dirs=""
  local writable_tmp="${RUN_LOG}.writable" world_tmp="${RUN_LOG}.world" writable_pid world_pid
  local -a scan_roots=() world_roots=()
  paths="/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/crontab /etc/ld.so.preload /etc/exports"
  for path in $paths; do
    [[ -e $path ]] || continue
    meta=$(file_meta "$path")
    body+="${body:+$'\n'}$meta"
    if [[ -w $path && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
      add_finding CRIT permissions "Critical system file is writable: $path" \
        "$meta" \
        "Confirm why the current user can write it; preserve evidence before any authorized validation."
    fi
  done
  if [[ -r /etc/shadow && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
    add_finding HIGH permissions "/etc/shadow is readable" \
      "$(file_meta /etc/shadow)" \
      "Assess password-hash exposure and credential reuse without modifying the file."
  fi
  add_section "Critical file permissions" "${body:-No listed critical files were accessible.}"

  [[ $MODE == full ]] && depth=8 || depth=4
  for root in /etc /usr/local /opt /var/www /var/backups; do
    [[ -d $root ]] && scan_roots+=("$root")
  done
  for root in /etc /usr/local /opt /var/www /var/tmp /tmp; do
    [[ -d $root ]] && world_roots+=("$root")
  done

  if ((${#scan_roots[@]})); then
    run_limited_quiet find "${scan_roots[@]}" -xdev -maxdepth "$depth" -user root -writable \( -type f -o -type d \) -printf '%M %u:%g %p\n' >"$writable_tmp" &
    writable_pid=$!
  fi
  if ((${#world_roots[@]})); then
    run_limited_quiet find "${world_roots[@]}" -xdev -maxdepth 5 -type d -perm -0002 ! -perm -1000 -printf '%M %u:%g %p\n' >"$world_tmp" &
    world_pid=$!
  fi
  [[ -n ${writable_pid:-} ]] && wait "$writable_pid" 2>/dev/null || true
  [[ -n ${world_pid:-} ]] && wait "$world_pid" 2>/dev/null || true
  if ((${#scan_roots[@]})); then
    writable_roots=$(<"$writable_tmp")
  fi
  if ((${#world_roots[@]})); then
    world_dirs=$(<"$world_tmp")
  fi
  rm -f -- "$writable_tmp" "$world_tmp"

  writable_roots=$(printf '%s\n' "$writable_roots" | sed '/^[[:space:]]*$/d' | sort -u)
  add_section "Root-owned objects writable by current user" "${writable_roots:-None found in focused paths.}"
  if [[ -n $writable_roots && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
    add_finding HIGH permissions "Root-owned files or directories are user-writable" \
      "$(limit_text "$writable_roots")" \
      "Prioritize objects referenced by root services, cron jobs, PATH entries, imports, or backup scripts."
  fi

  world_dirs=$(printf '%s\n' "$world_dirs" | sed '/^[[:space:]]*$/d' | sort -u)
  add_section "World-writable directories without sticky bit" "${world_dirs:-None found in focused paths.}"
  if [[ -n $world_dirs ]]; then
    add_finding MED permissions "Non-sticky world-writable directories found" \
      "$(limit_text "$world_dirs")" \
      "Check whether a privileged job consumes predictable files, follows links, or executes content there."
  fi

  if [[ $MODE == full ]]; then
    local full_writable
    full_writable=$(run_shell_limited "find / -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /run \\) -prune -o -writable \\( -type f -o -type d \\) -printf '%M %u:%g %p\\n' 2>/dev/null" || true)
    add_section "Full root-filesystem writable inventory" "${full_writable:-No results, or the scan timed out.}"
  fi
}

collect_scheduled_tasks() {
  local cron_body="" cron_files="" file path cron_writable="" referenced="" timers="" units="" unit_exec="" unit_line=""
  local canonical
  local -a systemd_roots=()
  declare -A seen_systemd_roots=()
  for file in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/*; do
    [[ -f $file ]] || continue
    cron_files+="${cron_files:+$'\n'}$file"
    if [[ -r $file ]]; then
      cron_body+="${cron_body:+$'\n\n'}--- $file ---"$'\n'
      cron_body+=$(grep -Ev '^[[:space:]]*(#|$)' -- "$file" 2>/dev/null || true)
    fi
    if [[ -w $file && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
      cron_writable+="${cron_writable:+$'\n'}$(file_meta "$file")"
    fi
  done
  add_section "Cron jobs" "${cron_body:-No readable system cron entries found.}"
  if [[ -n $cron_writable ]]; then
    add_finding CRIT cron "System cron definition is writable" \
      "$cron_writable" \
      "Confirm execution user and schedule; preserve the original content before authorized validation."
  fi

  if [[ -n $cron_files ]]; then
    while IFS= read -r path; do
      path=${path%%[\"\'\;\,\)]*}
      [[ -e $path ]] || continue
      if [[ -w $path && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
        referenced+="${referenced:+$'\n'}$(file_meta "$path")"
      fi
    done < <(grep -hEo '/[^[:space:]|&]+' $cron_files 2>/dev/null | sort -u)
  fi
  if [[ -n $referenced ]]; then
    add_finding CRIT cron "Cron-referenced path is writable" \
      "$(limit_text "$referenced")" \
      "Confirm the entry runs as root and whether the writable object is the executed program or sourced data."
  fi

  if have systemctl; then
    timers=$(run_limited systemctl list-timers --all --no-pager 2>&1 || true)
    add_section "Systemd timers" "${timers:-systemctl returned no timer data.}"
  fi

  for path in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    [[ -d $path ]] || continue
    canonical=$(readlink -f "$path" 2>/dev/null || printf '%s' "$path")
    [[ -n ${seen_systemd_roots[$canonical]+x} ]] && continue
    seen_systemd_roots[$canonical]=1
    systemd_roots+=("$canonical")
  done
  if ((${#systemd_roots[@]})); then
    units=$(run_limited_quiet find "${systemd_roots[@]}" -xdev -type f -writable -printf '%M %u:%g %p\n' || true)
    while IFS= read -r unit_line; do
      file=${unit_line%%:*}
      unit_exec=${unit_line#*:}
      unit_exec=${unit_exec#*=}
      unit_exec=${unit_exec#-}
      unit_exec=${unit_exec#@}
      unit_exec=${unit_exec#\!}
      unit_exec=${unit_exec#\!}
      unit_exec=${unit_exec%%[[:space:]]*}
      [[ $unit_exec == /* && -e $unit_exec ]] || continue
      if [[ -w $unit_exec && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
        add_finding CRIT systemd "Systemd Exec path is writable: $unit_exec" \
          "unit: $file"$'\n'"$(file_meta "$unit_exec")" \
          "Confirm the unit's user, activation path, and whether this executable is actually reached."
      fi
    done < <(run_limited_quiet grep -RHE --include='*.service' --include='*.timer' '^Exec(Start|StartPre|StartPost)=' "${systemd_roots[@]}" || true)
  fi
  units=$(printf '%s\n' "$units" | sed '/^[[:space:]]*$/d' | sort -u)
  add_section "Writable systemd unit files" "${units:-None found.}"
  if [[ -n $units && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
    add_finding HIGH systemd "System unit file is writable" \
      "$(limit_text "$units")" \
      "Determine whether the unit can be started or will run at boot/timer activation under a privileged user."
  fi

  local cron_log=""
  for file in /var/log/syslog /var/log/cron /var/log/cron.log; do
    [[ -r $file ]] || continue
    cron_log+=$(grep -Ei 'CRON|CMD \(' "$file" 2>/dev/null | tail -n 30 || true)
    cron_log+=$'\n'
  done
  [[ -n ${cron_log//[[:space:]]/} ]] && add_section "Recent cron log evidence" "$cron_log"
}

collect_suid_and_capabilities() {
  local suid_data path base odd="" high_bins="" cap_data="" cap_line="" perms owner
  local suid_tmp="${RUN_LOG}.suid" cap_tmp="${RUN_LOG}.cap" suid_pid cap_pid
  local dangerous_suid="ash awk bash busybox cp dash env find less lua more nano nmap node perl php python python3 ruby sed sh tar tee vi vim"
  local standard_suid="chfn chsh fusermount fusermount3 gpasswd mount newgrp passwd pkexec polkit-agent-helper-1 pppd su sudo umount unix_chkpwd ssh-keysign dbus-daemon-launch-helper"

  if have getcap; then
    run_limited_quiet find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%M\t%u:%g\t%p\n' >"$suid_tmp" &
    suid_pid=$!
    run_limited_quiet getcap -r / >"$cap_tmp" &
    cap_pid=$!
    wait "$suid_pid" 2>/dev/null || true
    wait "$cap_pid" 2>/dev/null || true
    suid_data=$(<"$suid_tmp")
    cap_data=$(<"$cap_tmp")
    rm -f -- "$suid_tmp" "$cap_tmp"
  else
    suid_data=$(run_limited_quiet find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%M\t%u:%g\t%p\n' || true)
  fi
  suid_data=$(printf '%s\n' "$suid_data" | sort)
  add_section "SUID and SGID inventory" "${suid_data:-No entries found, or the scan timed out.}"

  while IFS=$'\t' read -r perms owner path; do
    [[ -n $path && $owner == root:* && ${perms:3:1} =~ [sS] ]] || continue
    base=${path##*/}
    if [[ $path == /home/* || $path == /tmp/* || $path == /var/tmp/* || $path == /dev/shm/* || $path == /opt/* ]]; then
      odd+="${odd:+$'\n'}$(file_meta "$path")"
    elif in_word_list "$base" "$dangerous_suid"; then
      high_bins+="${high_bins:+$'\n'}$(file_meta "$path")"
      add_finding HIGH suid "High-leverage SUID binary: $base" \
        "$(file_meta "$path")" \
        "Review $(gtfo_url_for "$base") and verify ownership, version, effective UID handling, and argument constraints."
    elif ! in_word_list "$base" "$standard_suid"; then
      odd+="${odd:+$'\n'}$(file_meta "$path")"
    fi
  done <<<"$suid_data"
  if [[ -n $odd ]]; then
    add_finding MED suid "Nonstandard or unusually placed root SUID files" \
      "$(limit_text "$odd")" \
      "Identify package provenance and compare behavior with GTFOBins or vendor documentation."
  fi

  if have getcap; then
    add_section "File capabilities" "${cap_data:-No file capabilities found, or getcap could not scan.}"
    while IFS= read -r cap_line; do
      [[ -n $cap_line ]] || continue
      if grep -Eqi 'cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_module|sys_ptrace|chown|fowner)' <<<"$cap_line"; then
        base=${cap_line%%[[:space:]]*}
        base=${base##*/}
        add_finding HIGH capabilities "Dangerous Linux capability on $base" \
          "$cap_line" \
          "Check the binary's intended capability use and its GTFOBins entry; confirm effective/permitted flags."
      elif grep -Eqi 'cap_net_admin' <<<"$cap_line"; then
        add_finding MED capabilities "Network-administration capability present" \
          "$cap_line" \
          "Assess whether packet capture, namespace, routing, or local-service access broadens the attack surface."
      fi
    done <<<"$cap_data"
  else
    add_section "File capabilities" "getcap is unavailable."
  fi
}

collect_secrets_and_user_trails() {
  local env_matches="" env_names="" candidates="" depth root content_hits="" history_hits="" key_hits="" private_keys="" path
  local -a secret_roots=() content_roots=()
  env_matches=$(env 2>/dev/null | grep -Ei '(^|_)(pass(word)?|passwd|secret|token|api_?key|credential|auth)=' || true)
  if [[ -n $env_matches ]]; then
    if ((REVEAL_SECRETS)); then
      env_names=$env_matches
    else
      env_names=$(cut -d= -f1 <<<"$env_matches" | sort -u | sed 's/$/=<redacted>/')
    fi
    add_finding MED credentials "Credential-like environment variables" \
      "$env_names" \
      "Trace where each variable is defined (.profile, service unit, script) and whether it is reusable by a higher-privilege account."
  else
    env_names="No credential-like variable names found."
  fi
  add_section "Credential-like environment variables" "$env_names"

  depth=4
  [[ $MODE == full ]] && depth=7
  for root in /home /root /var/www /opt /srv; do
    [[ -d $root ]] && secret_roots+=("$root")
  done
  if ((${#secret_roots[@]})); then
    candidates=$(run_limited_quiet find "${secret_roots[@]}" -xdev -maxdepth "$depth" -type f -readable \( -name '.*history' -o -name '.netrc' -o -name '.pgpass' -o -name 'credentials' -o -name 'config.json' -o -name '.env' -o -name '.htpasswd' -o -name 'wp-config.php' -o -name 'config.php' -o -name 'settings.py' -o -name 'application.properties' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' -o -name '*.kdbx' -o -name '*.bak' -o -name '*.old' -o -name '*.save' \) -printf '%M\t%u:%g\t%p\n' || true)
  fi
  candidates=$(printf '%s\n' "$candidates" | sed '/^[[:space:]]*$/d' | sort -u)
  while IFS=$'\t' read -r _ _ path; do
    [[ -r $path ]] || continue
    if grep -qE -- '-----BEGIN ((RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----' "$path" 2>/dev/null; then
      private_keys+="${private_keys:+$'\n'}$path"
    fi
  done <<<"$candidates"
  add_section "Readable credential and user-trail candidates" "${candidates:-None found in focused paths.}"
  if grep -Eqi 'history|\.netrc|\.pgpass' <<<"$candidates"; then
    history_hits=$(grep -Ei 'history|\.netrc|\.pgpass' <<<"$candidates" || true)
    add_finding MED credentials "Readable history or authentication helper files" \
      "$(limit_text "$history_hits")" \
      "Review only the relevant entries; look for sudo, su, database, backup, and remote-login command trails."
  fi
  while IFS= read -r path; do
    [[ -f $path ]] || continue
    key_hits+="${key_hits:+$'\n'}$(file_meta "$path")"
  done <<<"$private_keys"
  if [[ -n $key_hits ]]; then
    add_finding HIGH credentials "Readable private-key candidate" \
      "$(limit_text "$key_hits")" \
      "Validate file type, owner, passphrase protection, authorized destinations, and credential reuse."
  fi

  if [[ $MODE == full ]]; then
    for root in /var/www /opt /srv; do
      [[ -d $root ]] && content_roots+=("$root")
    done
    [[ -d /etc ]] && content_roots+=(/etc)
    [[ -d /home ]] && content_roots+=(/home)
  fi
  if ((${#content_roots[@]})); then
    content_hits=$(run_limited_quiet find "${content_roots[@]}" -xdev -maxdepth "$((depth + 2))" -type f -readable -size -2M -exec grep -IlE '(pass(word)?|passwd|secret|token|api[_-]?key|credentials)[[:space:]]*[:=]' '{}' + || true)
  fi
  content_hits=$(printf '%s\n' "$content_hits" | sed '/^[[:space:]]*$/d' | sort -u)
  if [[ $MODE == quick ]]; then
    add_section "Files containing credential-like assignments (paths only)" "Content search is skipped in quick mode. Known credential/config filenames were still enumerated; use --full for content matching."
  else
    add_section "Files containing credential-like assignments (paths only)" "${content_hits:-None found in scanned paths.}"
  fi
  if [[ -n $content_hits ]]; then
    add_finding MED credentials "Readable files contain credential-like assignments" \
      "$(limit_text "$content_hits")" \
      "Inspect relevant application configs and test credential scope; values remain redacted from this report by default."
  fi
}

collect_processes_and_network() {
  local root_ps proc_secrets="" raw_secrets="" root_writable="" user pid exe listeners routes interfaces loopback=""
  root_ps=$(ps -eo user:18,pid,ppid,lstart,args --sort=user 2>/dev/null | awk 'NR==1 || $1=="root"' || true)
  add_section "Root process snapshot" "${root_ps:-Process information unavailable.}"

  while read -r user pid; do
    [[ $user == root && $pid =~ ^[0-9]+$ ]] || continue
    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
    [[ -n $exe && -f $exe ]] || continue
    if [[ -w $exe && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
      root_writable+="${root_writable:+$'\n'}pid=$pid $(file_meta "$exe")"
    fi
  done < <(ps -eo user=,pid= 2>/dev/null || true)
  if [[ -n $root_writable ]]; then
    add_finding CRIT processes "Executable of a running root process is writable" \
      "$(limit_text "$root_writable")" \
      "Confirm executable replacement behavior and service restart conditions; preserve the original binary."
  fi

  raw_secrets=$(ps -eo user=,pid=,args= 2>/dev/null | grep -Ei '((pass(word)?|passwd|secret|token|api[_-]?key)[[:space:]]*[:=]|--?(password|passwd|secret|token|api[_-]?key)[[:space:]]+)' | grep -v '[g]rep -E' || true)
  if [[ -n $raw_secrets ]]; then
    proc_secrets=$(redact_text "$raw_secrets")
    if grep -q '^root[[:space:]]' <<<"$raw_secrets"; then
      add_finding HIGH credentials "Credential-like value in root process arguments/environment" \
        "$(limit_text "$proc_secrets")" \
        "Observe the process lifecycle and identify the source configuration without exposing values unnecessarily."
    else
      add_finding MED credentials "Credential-like value in process arguments/environment" \
        "$(limit_text "$proc_secrets")" \
        "Determine whether the value belongs to another account or privileged local service."
    fi
    add_section "Credential-like process data" "$proc_secrets"
  fi

  if have ss; then
    listeners=$(run_limited ss -lntup || true)
  elif have netstat; then
    listeners=$(run_limited netstat -lntup || true)
  else
    listeners="Neither ss nor netstat is available."
  fi
  add_section "Listening sockets" "$listeners"
  loopback=$(grep -E '127\.0\.0\.1:|\[?::1\]?:' <<<"$listeners" || true)
  if [[ -n $loopback ]]; then
    add_finding MED network "Loopback-only services expand the local attack surface" \
      "$(limit_text "$loopback")" \
      "Fingerprint each service locally and correlate it with its process owner and package version."
  fi

  if have ip; then
    interfaces=$(run_limited ip -brief address || true)
    routes=$(run_limited ip route show || true)
  else
    interfaces=$(ifconfig -a 2>/dev/null || true)
    routes=$(route -n 2>/dev/null || true)
  fi
  add_section "Interfaces and routes" "$interfaces

$routes"

  local fw=""
  for exe in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/nftables.conf; do
    [[ -r $exe ]] || continue
    fw+="${fw:+$'\n\n'}--- $exe ---"$'\n'
    fw+=$(sed -n '1,120p' "$exe" 2>/dev/null || true)
  done
  [[ -n $fw ]] && add_section "Readable firewall configuration" "$fw"
}

collect_storage_and_containers() {
  local mounts="" fstab="" disks="" sock meta container="" exports="" canonical
  declare -A seen_sockets=()
  if have findmnt; then
    mounts=$(run_limited findmnt -rno TARGET,SOURCE,FSTYPE,OPTIONS || true)
  else
    mounts=$(mount 2>/dev/null || true)
  fi
  [[ -r /etc/fstab ]] && fstab=$(redact_text "$(sed -n '1,160p' /etc/fstab 2>/dev/null)")
  have lsblk && disks=$(run_limited lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,RO || true)
  add_section "Filesystems and block devices" "$mounts

--- /etc/fstab (redacted) ---
${fstab:-unavailable}

--- block devices ---
${disks:-lsblk unavailable}"

  if [[ -r /etc/exports ]]; then
    exports=$(sed -n '1,120p' /etc/exports 2>/dev/null || true)
    if grep -Eq '(^|[,([:space:]])no_root_squash([,)[:space:]]|$)' <<<"$exports"; then
      add_finding HIGH nfs "NFS export uses no_root_squash" \
        "$exports" \
        "Confirm which client networks can mount the export and whether a privileged file can cross the trust boundary."
    fi
  fi

  for sock in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock /var/lib/lxd/unix.socket; do
    [[ -e $sock ]] || continue
    canonical=$(readlink -f "$sock" 2>/dev/null || printf '%s' "$sock")
    [[ -n ${seen_sockets[$canonical]+x} ]] && continue
    seen_sockets[$canonical]=1
    meta=$(file_meta "$sock")
    container+="${container:+$'\n'}$meta"
    if [[ -w $sock && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
      add_finding HIGH containers "Writable container-management socket: $sock" \
        "$meta" \
        "Identify the daemon privilege level and whether authorized container operations expose the host filesystem."
    fi
  done
  container+="${container:+$'\n'}systemd-detect-virt: $(systemd-detect-virt 2>/dev/null || printf 'unknown')"
  if [[ -r /proc/1/cgroup ]]; then
    container+=$'\n'"PID 1 cgroup: $(tr '\n' ' ' </proc/1/cgroup 2>/dev/null)"
  fi
  add_section "Container and virtualization context" "${container:-No common container sockets found.}"
}

collect_packages() {
  local packages="" pm="" name version modules=""
  if have dpkg-query; then
    pm="dpkg"
    for name in sudo policykit-1 polkitd snapd docker.io lxd lxc screen tmux exim4 apache2 nginx nfs-kernel-server mysql-server postgresql; do
      version=$(dpkg-query -W -f='${Status} ${Version}' "$name" 2>/dev/null || true)
      [[ $version == install\ ok\ installed* ]] && packages+="${packages:+$'\n'}$name ${version#install ok installed }"
    done
  elif have rpm; then
    pm="rpm"
    for name in sudo polkit snapd docker lxd lxc screen tmux exim httpd nginx nfs-utils mysql-server postgresql-server; do
      version=$(rpm -q "$name" 2>/dev/null || true)
      [[ -n $version ]] && packages+="${packages:+$'\n'}$version"
    done
  elif have apk; then
    pm="apk"
    packages=$(apk info -v 2>/dev/null | grep -E '^(sudo|polkit|docker|lxd|lxc|screen|tmux|exim|apache2|nginx|nfs|mysql|postgresql)-' || true)
  else
    pm="unknown"
  fi
  add_section "Privilege-relevant package versions" "package manager: $pm
${packages:-No selected packages identified.}"
}

print_findings() {
  local sev i color count=0 total=${#FIND_SEV[@]}
  printf '\n%s====================================================================%s\n' "$C_BLUE" "$C_RESET"
  printf '%sACTION QUEUE%s  %d prioritized findings\n' "$C_BOLD" "$C_RESET" "$total"
  printf '%s====================================================================%s\n' "$C_BLUE" "$C_RESET"
  plain_emit ""
  plain_emit "===================================================================="
  plain_emit "ACTION QUEUE - $total prioritized findings"
  plain_emit "===================================================================="

  if ((total == 0)); then
    printf '%sNo high-signal findings. Manual review is still required.%s\n' "$C_GREEN" "$C_RESET"
    plain_emit "No high-signal findings. Manual review is still required."
    return
  fi

  for sev in CRIT HIGH MED LOW; do
    for ((i=0; i<total; i++)); do
      [[ ${FIND_SEV[$i]} == "$sev" ]] || continue
      count=$((count + 1))
      color=$(severity_color "$sev")
      printf '\n%s[%s]%s %s%s%s  %s(%s)%s\n' "$color" "$sev" "$C_RESET" "$C_BOLD" "${FIND_TITLE[$i]}" "$C_RESET" "$C_DIM" "${FIND_CAT[$i]}" "$C_RESET"
      printf '  %sEvidence:%s %s\n' "$C_GRAY" "$C_RESET" "${FIND_EVIDENCE[$i]}"
      printf '  %sNext:%s     %s\n' "$C_CYAN" "$C_RESET" "${FIND_NEXT[$i]}"
      plain_emit ""
      plain_emit "[$sev] ${FIND_TITLE[$i]} (${FIND_CAT[$i]})"
      plain_emit "Evidence: ${FIND_EVIDENCE[$i]}"
      plain_emit "Next: ${FIND_NEXT[$i]}"
    done
  done
}

html_escape() {
  printf '%s' "${1:-}" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&#39;/g"
}

count_severity() {
  local wanted=$1 value count=0
  for value in "${FIND_SEV[@]}"; do
    [[ $value == "$wanted" ]] && count=$((count + 1))
  done
  printf '%d' "$count"
}

write_html_report() {
  local target=$1 dir host user os elapsed i sev klass total
  dir=$(dirname -- "$target")
  mkdir -p -- "$dir" 2>/dev/null || die "cannot create HTML report directory: $dir"
  host=$(hostname 2>/dev/null || printf 'unknown')
  user=$(id -un 2>/dev/null || printf 'unknown')
  os=$(awk -F= '$1=="PRETTY_NAME"{gsub(/^"|"$/, "", $2); print $2}' /etc/os-release 2>/dev/null || printf 'Linux')
  elapsed=$(($(date +%s 2>/dev/null || printf '%s' "$START_EPOCH") - START_EPOCH))
  total=${#FIND_SEV[@]}
  {
    cat <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LPE-Scope report</title>
<style>
:root{--bg:#09111f;--panel:#111c2e;--panel2:#16243a;--text:#e8eef7;--muted:#9fb0c7;--blue:#4db6ff;--crit:#ff4d6d;--high:#ff9f43;--med:#ffd166;--low:#70e1a1;--line:#263a57}*{box-sizing:border-box}body{margin:0;background:linear-gradient(145deg,#07101d,#0d1930 60%,#10223d);color:var(--text);font:15px/1.55 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace}main{max-width:1180px;margin:auto;padding:34px 22px 70px}header{border:1px solid var(--line);border-radius:18px;padding:26px;background:rgba(17,28,46,.94);box-shadow:0 20px 55px #0007}h1{margin:0 0 6px;font-size:30px;letter-spacing:.04em}.accent{color:var(--blue)}.subtitle,.meta{color:var(--muted)}.meta{margin-top:16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:7px}.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0}.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:15px}.stat b{display:block;font-size:25px}.crit b,.badge.crit{color:var(--crit)}.high b,.badge.high{color:var(--high)}.med b,.badge.med{color:var(--med)}.low b,.badge.low{color:var(--low)}section{margin-top:28px}h2{font-size:19px;margin:0 0 12px}.finding{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--line);border-radius:12px;padding:16px 18px;margin:11px 0}.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.med{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}.badge{font-weight:800;margin-right:9px}.cat{color:var(--muted);font-size:12px}h3{display:inline;font-size:15px}dl{margin:10px 0 0;display:grid;grid-template-columns:88px 1fr;gap:5px 12px}dt{color:var(--muted)}dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:10px 0;overflow:hidden}summary{cursor:pointer;padding:14px 17px;background:var(--panel2);font-weight:700}pre{margin:0;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere;color:#d5dfed;font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}footer{color:var(--muted);margin-top:28px;font-size:12px}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}dl{grid-template-columns:1fr}main{padding:18px 12px 45px}}
</style></head><body><main>
HTML
    printf '<header><h1>LPE-<span class="accent">SCOPE</span></h1><div class="subtitle">Linux privilege-escalation reconnaissance - prioritized, read-only, evidence-first</div>'
    printf '<div class="meta"><div>Target: <b>%s</b></div><div>Context: <b>%s (uid=%s)</b></div><div>OS: <b>%s</b></div><div>Mode: <b>%s</b></div><div>Elapsed: <b>%ss</b></div><div>Run: <b>%s</b></div></div></header>' \
      "$(html_escape "$host")" "$(html_escape "$user")" "$(id -u 2>/dev/null || printf '?')" "$(html_escape "$os")" "$MODE" "$elapsed" "$RUN_ID"
    printf '<div class="stats"><div class="stat"><b>%d</b>Total</div><div class="stat crit"><b>%s</b>Critical</div><div class="stat high"><b>%s</b>High</div><div class="stat med"><b>%s</b>Medium</div><div class="stat low"><b>%s</b>Low</div></div>' \
      "$total" "$(count_severity CRIT)" "$(count_severity HIGH)" "$(count_severity MED)" "$(count_severity LOW)"
    printf '<section><h2>Action queue</h2>'
    if ((total == 0)); then
      printf '<div class="finding low">No high-signal findings. Manual review is still required.</div>'
    else
      for sev in CRIT HIGH MED LOW; do
        for ((i=0; i<total; i++)); do
          [[ ${FIND_SEV[$i]} == "$sev" ]] || continue
          klass=${sev,,}
          printf '<article class="finding %s"><span class="badge %s">[%s]</span><h3>%s</h3> <span class="cat">%s</span><dl><dt>Evidence</dt><dd>%s</dd><dt>Next check</dt><dd>%s</dd></dl></article>' \
            "$klass" "$klass" "$sev" "$(html_escape "${FIND_TITLE[$i]}")" "$(html_escape "${FIND_CAT[$i]}")" \
            "$(html_escape "${FIND_EVIDENCE[$i]}")" "$(html_escape "${FIND_NEXT[$i]}")"
        done
      done
    fi
    printf '</section><section><h2>Evidence notebook</h2>'
    for ((i=0; i<${#SECTION_TITLES[@]}; i++)); do
      printf '<details><summary>%02d - %s</summary><pre>%s</pre></details>' "$((i + 1))" \
        "$(html_escape "${SECTION_TITLES[$i]}")" "$(html_escape "${SECTION_BODIES[$i]}")"
    done
    printf '</section><footer>Generated locally by LPE-Scope %s. No network requests or exploitation actions were performed. Secret values are %s.</footer></main></body></html>\n' \
      "$VERSION" "$([[ $REVEAL_SECRETS == 1 ]] && printf 'included by operator request' || printf 'redacted by default')"
  } >"$target" || die "failed to write HTML report: $target"
}

write_text_report() {
  local target=$1 dir
  dir=$(dirname -- "$target")
  mkdir -p -- "$dir" 2>/dev/null || die "cannot create report directory: $dir"
  cp -- "$RUN_LOG" "$target" || die "failed to write text report: $target"
}

banner
run_phase "identity and sudo" collect_identity
run_phase "kernel context" collect_kernel
run_phase "file permissions" collect_critical_permissions
run_phase "scheduled tasks" collect_scheduled_tasks
run_phase "SUID and capabilities" collect_suid_and_capabilities
run_phase "credentials and trails" collect_secrets_and_user_trails
run_phase "processes and network" collect_processes_and_network
run_phase "storage and containers" collect_storage_and_containers
run_phase "package versions" collect_packages
TIMING_BODY=$(printf '%s\n' "${PHASE_TIMINGS[@]}")
add_section "Scan phase timings" "$TIMING_BODY"
print_findings

END_EPOCH=$(date +%s 2>/dev/null || printf '%s' "$START_EPOCH")
ELAPSED=$((END_EPOCH - START_EPOCH))
plain_emit ""
plain_emit "Completed in ${ELAPSED}s. Read-only checks; no network requests."

[[ -n $TEXT_REPORT ]] && write_text_report "$TEXT_REPORT"
[[ -n $HTML_REPORT ]] && write_html_report "$HTML_REPORT"

printf '\n%sCompleted in %ss.%s' "$C_DIM" "$ELAPSED" "$C_RESET"
[[ -n $TEXT_REPORT ]] && printf ' Text: %s' "$TEXT_REPORT"
[[ -n $HTML_REPORT ]] && printf ' HTML: %s' "$HTML_REPORT"
printf '\n'
rm -f -- "$RUN_LOG"
