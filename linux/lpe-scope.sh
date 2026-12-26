#!/usr/bin/env bash
# LPE-Scope - read-only Linux local privilege escalation reconnaissance.
# Use only on systems you own or are explicitly authorized to assess.

set -uo pipefail
umask 077
export LC_ALL=C

VERSION="1.4.0"
SELF_PATH=${BASH_SOURCE[0]}
[[ $SELF_PATH == /* ]] || SELF_PATH="$PWD/$SELF_PATH"
INSPECT_FILE=""
INSPECT_MEMBER=text
INSPECT_LINE=1
MODE="quick"
MAX_ITEMS=80
COMMAND_TIMEOUT=6
TIMEOUT_EXPLICIT=0
USE_COLOR=1
QUIET=1
DETAILS=0
TOP=10
ALL_FINDINGS=0
COLOR_MODE=always
[[ -n ${NO_COLOR:-} ]] && COLOR_MODE=never
DEMO=0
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
declare -a FIND_COMMANDS=()
declare -a PHASE_TIMINGS=()
declare -A FINDING_KEYS=()
declare -A FINDING_GROUPS=()

usage() {
  cat <<'EOF'
LPE-Scope - OSCP-oriented Linux privilege-escalation reconnaissance

Usage:
  ./lpe-scope.sh [options]

Options:
  --quick               Fast, focused scan (default)
  --full                Raise filesystem and credential scan budgets (hunt is on by default)
  --report FILE         Save a plain-text report
  --html FILE           Save a standalone HTML report
  --max-items N         Maximum lines shown per evidence block (default: 80)
  --timeout SEC         Per-command timeout (quick: 6s, full: 20s)
  --reveal-secrets      Reveal legacy process-text matches; file-hunt values stay withheld
  --no-color            Disable ANSI colors
  --quiet               Show findings only; reports still contain evidence
  --details             Print supporting evidence (default: compact candidates)
  --top N               Show the first N candidates (default: 10)
  --all-findings         Show every candidate in the terminal
  --color auto|always|never  ANSI color is enabled by default, including remote shells
  --demo                Synthetic output only; no host enumeration
  --inspect-file FILE   Display one bounded excerpt; no scan (used by next commands)
  --member NAME         Text/document member selected by the next command
  --line N              Extracted text line for the excerpt (default: 1)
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
    --inspect-file|--member|--line)
      inspect_option=$1; shift; (($#)) || die "$inspect_option requires a value"
      case "$inspect_option" in
        --inspect-file) INSPECT_FILE=$1 ;;
        --member) INSPECT_MEMBER=$1 ;;
        --line) is_uint "$1" && ((10#$1 > 0 && 10#$1 <= 20000)) || die '--line must be 1..20000'; INSPECT_LINE=$((10#$1)) ;;
      esac ;;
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
    --color)
      shift
      case "${1:-}" in auto|always|never) COLOR_MODE=$1 ;; *) die '--color requires auto, always, or never' ;; esac
      ;;
    --top)
      shift
      is_uint "${1:-}" || die '--top requires a positive integer'
      ((10#$1 > 0)) || die '--top must be greater than zero'
      TOP=$((10#$1))
      ;;
    --no-color) COLOR_MODE=never ;;
    --quiet) QUIET=1 ;;
    --details) DETAILS=1; QUIET=0 ;;
    --all-findings) ALL_FINDINGS=1 ;;
    --demo) DEMO=1 ;;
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

if [[ $COLOR_MODE == never ]] || { [[ $COLOR_MODE == auto ]] && [[ ! -t 1 || -n ${NO_COLOR:-} || ${TERM:-dumb} == "dumb" ]]; }; then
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
  printf '%s' "$text" | tr -d '\000-\010\013\014\016-\037\177' | sed -E \
    -e 's/((^|[^[:alnum:]_])([Pp][Aa][Ss][Ss]([Ww][Oo][Rr][Dd])?|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn])[[:space:]]*[:=][[:space:]]*)[^ ,;]+/\1<redacted>/g' \
    -e 's/((--?)([Pp][Aa][Ss][Ss]([Ww][Oo][Rr][Dd])?|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy])[[:space:]]+)[^ ,;]+/\1<redacted>/g' \
    -e 's#(://[^:/[:space:]]+:)[^@/[:space:]]+@#\1<redacted>@#g'
}

plain_emit() {
  printf '%s\n' "$*" >>"$RUN_LOG"
}

banner() {
  local user host uid
  if ((DEMO)); then
    user=student; uid=1000; host=demo-linux
  else
    user=$(id -un 2>/dev/null || printf 'unknown')
    uid=$(id -u 2>/dev/null || printf '?')
    host=$(hostname 2>/dev/null || printf 'unknown')
  fi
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
  body=$(limit_text "$(redact_text "$body")")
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

shell_quote() { printf '%q' "$1"; }

path_check_commands() {
  local path=$1 quoted
  quoted=$(shell_quote "$path")
  printf 'ls -ld -- %s\nnamei -l -- %s' "$quoted" "$quoted"
}

add_finding() {
  local sev=$1 cat=$2 title=$3 evidence=$4 next=$5 commands=${6:-} group_key=${7:-} key index
  # Informational inventories never enter the action queue.
  [[ $sev == LOW || -z $commands ]] && return 0
  evidence=$(redact_text "$evidence")
  title=$(redact_text "$title")
  next=$(redact_text "$next")
  key="$sev|$cat|$title|$evidence"
  [[ -n ${FINDING_KEYS[$key]+x} ]] && return
  FINDING_KEYS[$key]=1
  if [[ -n $group_key && -n ${FINDING_GROUPS[$group_key]+x} ]]; then
    index=${FINDING_GROUPS[$group_key]}
    FIND_EVIDENCE[$index]+=$'\n'"$evidence"
    FIND_COMMANDS[$index]=$(printf '%s\n%s\n' "${FIND_COMMANDS[$index]}" "$commands" | awk '!seen[$0]++')
    return 0
  fi
  [[ -n $group_key ]] && FINDING_GROUPS[$group_key]=${#FIND_SEV[@]}
  FIND_SEV+=("$sev")
  FIND_CAT+=("$cat")
  FIND_TITLE+=("$title")
  FIND_EVIDENCE+=("$evidence")
  FIND_NEXT+=("$next")
  FIND_COMMANDS+=("$commands")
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

analyze_sudo_policy() {
  local output=$1 rules rule current caller_uid runas commands='' evidence='' severity=MED root_rule=0
  current=$(id -un 2>/dev/null || printf unknown)
  caller_uid=$(id -u)
  while IFS= read -r rule; do
    [[ $rule =~ ^[[:space:]]*\(([^\)]*)\)(.*)$ ]] || continue
    runas=${BASH_REMATCH[1]}; commands=${BASH_REMATCH[2]}
    runas=${runas%%:*}; runas=${runas//[[:space:]]/}
    [[ $runas == "$current" || $runas == "#$caller_uid" ]] && continue
    [[ $commands =~ ^[[:space:]]*! && $commands != *,* ]] && continue
    if grep -Eq '^[[:space:]]*(NOPASSWD:|PASSWD:)?[[:space:]]*/(usr/)?bin/(true|false|id|whoami|uptime)[[:space:]]*$' <<<"$commands" && ! grep -Eq 'env_keep.*LD_(PRELOAD|LIBRARY_PATH)|SETENV:' <<<"$output"; then continue; fi
    evidence+="${evidence:+$'\n'}$rule"
    if [[ ,$runas, == *,root,* || ,$runas, == *,ALL,* || ,$runas, == *,\#0,* ]]; then
      root_rule=1
      if grep -Eq '(^|[[:space:]:,])ALL([[:space:],]|$)|/(ash|awk|bash|busybox|cp|dash|env|find|less|nano|node|perl|php|python[0-9.]*|ruby[0-9.]*|sed|sh|tar|tee|vi|vim)([[:space:],]|$)' <<<"$commands"; then severity=HIGH; fi
    fi
  done < <(grep -E '^[[:space:]]*\(' <<<"$output")
  if [[ -n $evidence ]]; then
    if ((root_rule)) && grep -Eq 'env_keep.*LD_(PRELOAD|LIBRARY_PATH)|SETENV:' <<<"$output"; then
      evidence+=$'\n'"$(grep -E 'env_keep.*LD_(PRELOAD|LIBRARY_PATH)|SETENV:' <<<"$output")"
    fi
    add_finding "$severity" sudo 'Sudo rules worth checking' "$evidence" \
      'Check the RunAs identity, argument restrictions, SETENV and preserved loader variables.' \
      $'sudo -n -ll\nsudo --version' sudo:policy
  elif grep -qi 'password.*required' <<<"$output"; then
    add_finding MED sudo 'Sudo policy requires authentication' \
      'The non-interactive query could not determine allowed commands.' \
      'If you have the current user password, inspect the policy interactively.' 'sudo -l' sudo:policy
  fi
}

collect_identity() {
  local body os user groups shell user_home sudo_out path_body entry idx=0 mode
  user=$(id -un 2>/dev/null || printf unknown)
  groups=$(id -nG 2>/dev/null || true)
  shell=${SHELL:-unknown}
  user_home=${HOME:-unknown}
  os=$(awk -F= '/^(PRETTY_NAME|NAME|VERSION|ID|ID_LIKE)=/{print}' /etc/os-release 2>/dev/null || true)
  body="$(id 2>&1)
hostname: $(hostname 2>/dev/null || printf unknown)
shell: $shell
home: $user_home
$os"
  add_section 'Identity and operating system' "$body"
  if have sudo; then
    sudo_out=$(run_limited sudo -n -l || true)
    add_section 'Non-interactive sudo policy' "${sudo_out:-No policy output returned.}"
    analyze_sudo_policy "$sudo_out"
  fi
  path_body="PATH=${PATH:-<unset>}"
  IFS=: read -r -a _path_entries <<<"${PATH:-}"
  for entry in "${_path_entries[@]}"; do
    idx=$((idx + 1)); [[ -n $entry ]] || entry=.
    mode=$(file_meta "$entry" 2>/dev/null || printf missing)
    path_body+=$'\n'"[$idx] $mode"
  done
  add_section 'User PATH context (not a privileged-consumer claim)' "$path_body"
}

collect_kernel() {
  local body knobs name value modules tools=""
  body="uname: $(uname -a 2>/dev/null || true)
kernel release: $(uname -r 2>/dev/null || true)
architecture: $(uname -m 2>/dev/null || true)
compiler architecture: $(getconf LONG_BIT 2>/dev/null || true) bit"
  add_section "Kernel/build context for manual matching" "$body"

  for name in gcc cc clang make python python3 perl ruby go; do
    if have "$name"; then
      value=$(command -v "$name")
      tools+="${tools:+$'\n'}$name: $value"
    fi
  done
  [[ -n $tools ]] || tools="No common compiler/interpreter found in PATH."
  add_section "Available build and scripting tools" "$tools"

}

collect_critical_permissions() {
  local paths path body="" meta signal writable_roots="" depth root world_dirs="" commands="" perms owner shown=0
  local writable_tmp="${RUN_LOG}.writable" world_tmp="${RUN_LOG}.world" writable_pid world_pid
  local -a scan_roots=() world_roots=()
  paths="/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/crontab /etc/ld.so.preload"
  for path in $paths; do
    [[ -e $path ]] || continue
    meta=$(file_meta "$path")
    body+="${body:+$'\n'}$meta"
    signal=$(path_control_signal "$path") || signal=''
    if [[ -n $signal ]]; then
      add_finding CRIT permissions "Critical system file is writable: $path" \
        "$signal" \
        "Confirm file and ancestor permissions, ownership, and the privileged consumer." \
        "$(path_check_commands "$path")"
    fi
  done
  if [[ -r /etc/shadow && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
    add_finding HIGH permissions "/etc/shadow is readable" \
      "$(file_meta /etc/shadow)" \
      "Check which group or ACL grants read access to this protected file." \
      $'ls -l -- /etc/shadow\nid\ngetfacl -p -- /etc/shadow'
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
    while read -r perms owner path; do
      [[ -n $path ]] || continue
      commands+="${commands:+$'\n'}$(path_check_commands "$path")"
      shown=$((shown + 1)); ((shown >= 3)) && break
    done <<<"$writable_roots"
    add_finding MED permissions "Root-owned writable objects; privileged consumer unconfirmed" \
      "$(limit_text "$writable_roots")" \
      "Correlate these paths with cron or a root service. Commands below cover the first three objects." \
      "$commands"
  fi

  world_dirs=$(printf '%s\n' "$world_dirs" | sed '/^[[:space:]]*$/d' | sort -u)
  add_section "World-writable directories without sticky bit" "${world_dirs:-None found in focused paths.}"

}

path_is_writable() { [[ -w $1 ]]; }
path_is_searchable() { [[ -x $1 ]]; }

path_control_signal() {
  local path=$1 parent direct_parent uid owner dir_owner
  uid=$(id -u)
  [[ $uid != 0 && $path == /* ]] || return 1
  if [[ -f $path ]] && path_is_writable "$path"; then
    printf 'Writable artifact: %s\n' "$(file_meta "$path")"
    return 0
  fi
  direct_parent=$(dirname -- "$path")
  parent=$direct_parent
  while [[ ! -d $parent && $parent != / ]]; do parent=$(dirname -- "$parent"); done
  path_is_writable "$parent" && path_is_searchable "$parent" || return 1
  if [[ -k $parent && ( -e $path || -L $path ) ]]; then
    owner=$(stat -c %u -- "$path" 2>/dev/null || true)
    dir_owner=$(stat -c %u -- "$parent" 2>/dev/null || true)
    [[ $uid == "$owner" || $uid == "$dir_owner" ]] || return 1
  fi
  printf 'Artifact=%s\nWritable creation/replacement parent: %s\n' "$path" "$(file_meta "$parent")"
}

command_tokens() {
  # A small lexer, not an evaluator: quotes and backslashes are data only.
  printf '%s\n' "$1" | awk '
    function emit() { if(length(token)) print token; token="" }
    { token=""; quote=""; escaped=0
      for(i=1;i<=length($0);i++) {
        c=substr($0,i,1)
        if(escaped) { token=token c; escaped=0; continue }
        if(c=="\\" && quote!="\047") { escaped=1; continue }
        if(quote!="") { if(c==quote) quote=""; else token=token c; continue }
        if(c=="\042" || c=="\047") { quote=c; continue }
        if(c=="#" && token=="") break
        if(c ~ /[ \t]/) { emit(); continue }
        if(c ~ /[;|&]/) { emit(); print ";"; continue }
        token=token c
      }
      emit()
    }'
}

add_root_artifact() {
  local path=$1 context=$2 definition=$3 signal commands
  [[ $path == /* ]] || return 0
  signal=$(path_control_signal "$path") || return 0
  commands="$(path_check_commands "$path")"$'\n'"sed -n '1,120p' -- $(shell_quote "$definition")"
  if [[ $definition == *.service ]]; then
    commands+=$'\n'"systemctl cat -- $(shell_quote "${definition##*/}")"$'\n'"systemctl show --property=User,Group,DynamicUser,FragmentPath,DropInPaths,ExecStart,ActiveState,UnitFileState -- $(shell_quote "${definition##*/}")"
  fi
  add_finding HIGH scheduled "Privileged job artifact can be changed: $path" \
    "$context"$'\n'"$signal" \
    'Confirm the effective job user, consumed path, parent permissions and trigger.' "$commands" "artifact:$path"
}

inspect_wildcard_script() {
  local path=$1 context=$2 body line cwd='' token previous='' hit size
  [[ -f $path && -r $path ]] || return 0
  size=$(stat -Lc %s -- "$path" 2>/dev/null || printf 0)
  ((size > 0 && size <= 131072)) || return 0
  [[ $path =~ \.(sh|bash)$ || $(head -c 2 -- "$path") == '#!' ]] || return 0
  body=$(sed -n '1,160p' -- "$path")
  while IFS= read -r line; do
    [[ $line =~ ^[[:space:]]*# ]] && continue
    while IFS= read -r token; do
      if [[ $previous == cd && $token == /* ]]; then cwd=$token; fi
      previous=$token
    done < <(command_tokens "$line")
    [[ -d $cwd ]] && path_is_writable "$cwd" && path_is_searchable "$cwd" || continue
    if grep -Eq '(^[[:space:]]*|[;&|][[:space:]]*)(/(usr/)?bin/)?(tar|chown|chmod)[[:space:]].*[[:space:]]\*([[:space:]]|$)' <<<"$line" && ! grep -Eq '[[:space:]]--[[:space:]].*\*' <<<"$line"; then
      add_finding MED scheduled "Root job uses an unguarded wildcard in a writable directory" \
        "$context"$'\n'"Script=$path; WorkingDirectory=$cwd"$'\n'"$(redact_text "$line")" \
        'Check the exact command, literal working directory, option parsing and schedule.' \
        "sed -n '1,160p' -- $(shell_quote "$path")"$'\n'"$(path_check_commands "$cwd")" "wildcard:$path"
      return
    fi
  done <<<"$body"
}

inspect_root_command() {
  local command=$1 context=$2 definition=$3 job_path=${4:-/usr/bin:/bin}
  local token program='' first=1 entry candidate item signal cwd='' expects_script=0
  local -a entries=()
  while IFS= read -r token; do
    if [[ $token == ';' ]]; then first=1; program=''; expects_script=0; continue; fi
    if ((first)); then
      if [[ $token =~ ^PATH=(/.*)$ ]]; then job_path=${BASH_REMATCH[1]}; continue; fi
      [[ $token =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && continue
      first=0; program=${token##*/}
      case "$program" in cd|test|'['|echo|printf|export|read|true|false) continue ;; esac
      case "$program" in sh|bash|dash|python*|perl*|ruby*|php) expects_script=1 ;; esac
      if [[ $token == ./* && -n $cwd ]]; then token="$cwd/${token#./}"; fi
      if [[ $token == /* ]]; then
        add_root_artifact "$token" "$context" "$definition"
        inspect_wildcard_script "$token" "$context"
      elif [[ $token =~ ^[A-Za-z0-9_.-]+$ ]]; then
        IFS=: read -r -a entries <<<"$job_path"
        for entry in "${entries[@]}"; do
          [[ $entry == /* ]] || continue
          candidate="$entry/$token"
          signal=$(path_control_signal "$candidate") || signal=''
          if [[ -n $signal ]]; then
            add_finding MED scheduled "Root job resolves a command through a controllable PATH entry" \
              "$context"$'\n'"Command=$token; JobPATH=$job_path"$'\n'"$signal" \
              'Check the cron PATH and whether this candidate is reached before a protected executable.' \
              "sed -n '1,120p' -- $(shell_quote "$definition")"$'\n'"$(path_check_commands "$candidate")" "job-path:$definition:$token"
            break
          fi
          [[ -f $candidate && -x $candidate ]] && break
        done
      fi
      continue
    fi
    if [[ $program == cd && $token == /* ]]; then cwd=$token; continue; fi
    if ((expects_script)) && [[ $token == -c || $token == -m || $token == -e || $token == --eval || $token == --command ]]; then expects_script=0; continue; fi
    if ((expects_script)) && [[ $token == /* || ( $token == ./* && -n $cwd ) ]]; then
      [[ $token == ./* ]] && token="$cwd/${token#./}"
      add_root_artifact "$token" "$context" "$definition"
      inspect_wildcard_script "$token" "$context"
      expects_script=0
      continue
    fi
    if ((expects_script)) && [[ $token != -* ]]; then expects_script=0; fi
    if [[ $program =~ ^(nice|ionice|env)$ && $token == run-parts ]]; then program=run-parts; continue; fi
    if [[ $program == run-parts && -d $token && $token == /* ]]; then
      # Only executable, valid run-parts names in a root-referenced directory.
      for item in "$token"/*; do
        [[ -f $item && -x $item && ${item##*/} =~ ^[A-Za-z0-9_-]+$ ]] || continue
        add_root_artifact "$item" "$context; run-parts=$token" "$definition"
        inspect_wildcard_script "$item" "$context"
      done
    elif [[ $token == /* ]]; then
      case "$program" in
        env|nice|ionice|flock)
          [[ $token =~ \.(sh|bash|py|pl|rb|php)$ ]] || continue
          add_root_artifact "$token" "$context" "$definition"
          inspect_wildcard_script "$token" "$context"
          ;;
      esac
    fi
  done < <(command_tokens "$command")
}

root_cron_commands() {
  local file=$1 kind=${2:-system} with_path=${3:-0}
  awk -v kind="$kind" -v with_path="$with_path" '
    BEGIN { path="/usr/bin:/bin" }
    /^[ \t]*PATH[ \t]*=/ {
      path=$0; sub(/^[ \t]*PATH[ \t]*=[ \t]*/,"",path)
      sub(/^[\042\047]/,"",path); sub(/[\042\047][ \t]*$/,"",path)
      next
    }
    /^[ \t]*(#|$)/ || /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/ { next }
    {
      if(kind=="anacron") n=3
      else if(kind=="spool") n=($1 ~ /^@/ ? 1 : 5)
      else { n=($1 ~ /^@/ ? 2 : 6); if($n!="root") next }
      line=$0
      for(i=0;i<n;i++) sub(/^[ \t]*[^ \t]+[ \t]+/,"",line)
      if(with_path) printf "%s\t%s\n",path,line; else print line
    }' "$file" 2>/dev/null
}

collect_scheduled_tasks() {
  local file path command job_path kind context body='' canonical unit_user exec_line
  local -a systemd_roots=()
  declare -A seen_systemd_roots=()
  for file in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/root /var/spool/cron/root; do
    [[ -f $file && -r $file ]] || continue
    [[ $file == /etc/cron.d/* && ! ${file##*/} =~ ^[A-Za-z0-9_-]+$ ]] && continue
    kind=system
    [[ $file == /etc/anacrontab ]] && kind=anacron
    [[ $file == /var/spool/cron/* ]] && kind=spool
    body+="${body:+$'\n'}--- $file ---"$'\n'"$(grep -Ev '^[[:space:]]*(#|$)' -- "$file")"
    add_root_artifact "$file" "System cron definition=$file" "$file"
    while IFS=$'\t' read -r job_path command; do
      [[ -n $command ]] || continue
      inspect_root_command "$command" "Root cron=$file" "$file" "${job_path:-/usr/bin:/bin}"
    done < <(root_cron_commands "$file" "$kind" 1)
  done
  add_section 'Root cron consumers' "${body:-No readable root cron entries.}"
  if have systemctl; then
    add_section 'Systemd timers' "$(run_limited systemctl list-timers --all --no-pager || true)"
  fi
  for path in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    [[ -d $path ]] || continue
    canonical=$(readlink -f "$path" 2>/dev/null || printf '%s' "$path")
    [[ -n ${seen_systemd_roots[$canonical]+x} ]] && continue
    seen_systemd_roots[$canonical]=1; systemd_roots+=("$canonical")
  done
  ((${#systemd_roots[@]})) || return 0
  while IFS= read -r -d '' file; do
    [[ -r $file ]] || continue
    add_root_artifact "$file" "System service unit=$file" "$file"
    unit_user=$(sed -nE 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*//p' "$file" | tail -n 1)
    [[ -z $unit_user || $unit_user == root || $unit_user == 0 ]] || continue
    grep -Eqi '^[[:space:]]*DynamicUser[[:space:]]*=[[:space:]]*(yes|true|1)' "$file" && continue
    while IFS= read -r exec_line; do
      command=${exec_line#*=}
      command=${command#-}; command=${command#@}; command=${command#+}; command=${command#\!}; command=${command#\!}
      inspect_root_command "$command" "Configured root systemd unit=$file; confirm effective drop-ins with systemctl cat" "$file"
    done < <(grep -E '^[[:space:]]*Exec(Start|StartPre|StartPost)[[:space:]]*=' -- "$file")
  done < <(run_limited_quiet find "${systemd_roots[@]}" -xdev -type f -name '*.service' -print0 || true)
}

path_is_executable() { [[ -x $1 ]]; }

privilege_scan_roots() {
  local target fs options
  printf '/\n'
  have findmnt || return 0
  while read -r target fs options; do
    [[ $target == /* && $target != / ]] || continue
    case "$target" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*) continue ;; esac
    case "$fs" in ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|overlay|tmpfs) ;; *) continue ;; esac
    [[ ,$options, == *,nosuid,* || ,$options, == *,noexec,* ]] && continue
    # findmnt escapes whitespace; decode it as data, never as shell syntax.
    printf '%b\n' "$target"
  done < <(run_limited_quiet findmnt -rn -o TARGET,FSTYPE,OPTIONS || true)
}

privilege_bits_active() {
  local path=$1 options
  path_is_executable "$path" || return 1
  if have findmnt; then
    options=$(run_limited_quiet findmnt -T "$path" -no OPTIONS || true)
    [[ ,$options, == *,nosuid,* || ,$options, == *,noexec,* ]] && return 1
  fi
  return 0
}

collect_suid_and_capabilities() {
  local suid_data path base odd="" high_bins="" cap_data="" cap_line="" perms owner lookup odd_commands="" count=0
  local suid_tmp="${RUN_LOG}.suid" cap_tmp="${RUN_LOG}.cap" suid_pid cap_pid
  local -a scan_roots=()
  mapfile -t scan_roots < <(privilege_scan_roots | sort -u)
  local dangerous_suid="ash awk bash busybox cp dash env find less lua more nano nmap node perl php python python3 ruby sed sh tar tee vi vim"
  local standard_suid="chfn chsh fusermount fusermount3 gpasswd mount newgrp passwd pkexec polkit-agent-helper-1 pppd su sudo umount unix_chkpwd ssh-keysign dbus-daemon-launch-helper"

  if have getcap; then
    run_limited_quiet find "${scan_roots[@]}" -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%M\t%u:%g\t%p\n' >"$suid_tmp" &
    suid_pid=$!
    run_limited_quiet find "${scan_roots[@]}" -xdev -type f -exec getcap '{}' + >"$cap_tmp" &
    cap_pid=$!
    wait "$suid_pid" 2>/dev/null || true
    wait "$cap_pid" 2>/dev/null || true
    suid_data=$(<"$suid_tmp")
    cap_data=$(<"$cap_tmp")
    rm -f -- "$suid_tmp" "$cap_tmp"
  else
    suid_data=$(run_limited_quiet find "${scan_roots[@]}" -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%M\t%u:%g\t%p\n' || true)
  fi
  suid_data=$(printf '%s\n' "$suid_data" | sort)
  add_section "SUID and SGID inventory" "${suid_data:-No entries found, or the scan timed out.}"

  while IFS=$'\t' read -r perms owner path; do
    [[ -n $path ]] || continue
    privilege_bits_active "$path" || continue
    if [[ ! ( $owner == root:* && ${perms:3:1} =~ [sS] ) ]]; then
      if [[ ${perms:6:1} =~ [sS] && $owner =~ :(shadow|disk|sudo)$ && ${path##*/} != unix_chkpwd ]]; then
        add_finding MED sgid "Unusual executable grants a sensitive group: $path" "$(file_meta "$path")" \
          'Check the effective group and the executable behavior; SGID alone does not grant root.' \
          "$(path_check_commands "$path")"$'\n''id'
      fi
      continue
    fi
    base=${path##*/}
    lookup=$base
    case "$base" in python[0-9]*) lookup=python ;; perl[0-9]*) lookup=perl ;; ruby[0-9]*) lookup=ruby ;; esac
    if in_word_list "$lookup" "$dangerous_suid"; then
      high_bins+="${high_bins:+$'\n'}$(file_meta "$path")"
      add_finding HIGH suid "High-leverage SUID binary: $base" \
        "$(file_meta "$path")" \
        "Check owner, mount nosuid, and $(gtfo_url_for "$lookup") for the SUID behavior." \
        "$(path_check_commands "$path")"$'\n'"findmnt -T $(shell_quote "$path") -no TARGET,OPTIONS"
    elif ! in_word_list "$base" "$standard_suid" || [[ $path == /opt/* || $path == /home/* || $path == /tmp/* || $path == /var/tmp/* ]]; then
      odd+="${odd:+$'\n'}$(file_meta "$path")"
      if ((count < 3)); then odd_commands+="${odd_commands:+$'\n'}$(path_check_commands "$path")"$'\n'"file -- $(shell_quote "$path")"; fi
      count=$((count + 1))
    fi
  done <<<"$suid_data"
  if [[ -n $odd ]]; then
    add_finding MED suid "Nonstandard or unusually placed root SUID files" \
      "$(limit_text "$odd")" \
      "Identify provenance and behavior. Commands below cover the first three candidates." \
      "$odd_commands"
  fi

  if have getcap; then
    add_section "File capabilities" "${cap_data:-No file capabilities found, or getcap could not scan.}"
    while IFS= read -r cap_line; do
      [[ -n $cap_line ]] || continue
      if grep -Eqi '(^|[[:space:]])(cap_[a-z0-9_]+,)*cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_module|sys_ptrace|chown|fowner)(,cap_[a-z0-9_]+)*[=+][eip]*[ep][eip]*([[:space:]]|$)' <<<"$cap_line"; then
        path=${cap_line%% cap_*}
        path=${path% =}
        privilege_bits_active "$path" || continue
        base=${path##*/}
        add_finding HIGH capabilities "Dangerous Linux capability on $base" \
          "$cap_line" \
          "Check effective/permitted capability flags and the binary's supported behavior." \
          "getcap -v $(shell_quote "$path")"$'\n'"$(path_check_commands "$path")"
      fi
    done <<<"$cap_data"
  else
    add_section "File capabilities" "getcap is unavailable."
  fi
}

credential_check_commands() {
  local path=$1 source=$2 line=$3
  if [[ $source == file ]]; then
    printf 'ls -l -- %s' "$(shell_quote "$path")"
    have file && printf '\nfile -- %s' "$(shell_quote "$path")"
  else
    printf 'bash %s --inspect-file %s --member %s --line %s' "$(shell_quote "$SELF_PATH")" "$(shell_quote "$path")" "$(shell_quote "$source")" "$line"
  fi
}

credential_inspect_file() {
  local path=$INSPECT_FILE source=$INSPECT_MEMBER size MODE=inspect
  [[ -f $path && ! -L $path && -r $path ]] || die 'inspection requires a readable regular file'
  size=$(stat -Lc %s -- "$path") || return 1
  ((size <= 8388608)) || die 'inspection file limit is 8 MiB'
  if have python3; then
    credential_python_scan "$path" "$source" "$INSPECT_LINE"
  else
    case "${path,,}" in *.zip|*.docx|*.xlsx|*.pptx|*.odt|*.ods) credential_zip_index "$path" >/dev/null || die 'archive reader unavailable or unsupported archive' ;; esac
    credential_native_part "$path" "$source" | awk -v n="$INSPECT_LINE" 'NR>=n-2 && NR<=n+4 { gsub(/[\001-\010\013\014\016-\037\177]/,"?"); print substr($0,1,16384) }'
  fi
}

credential_match_stream() {
  awk -v name="${1:-text}" 'function trim(v) { sub(/^[ \t\r\n]+/,"",v); sub(/[ \t\r\n]+$/,"",v); return v }
function value_at(v, q,p) {
    v=trim(v); q=substr(v,1,1)
    if(q=="\042" || q=="\047") { v=substr(v,2); p=index(v,q); if(!p) return ""; return substr(v,1,p-1) }
    sub(/[ \t\r\n;,<>\042\047\])}].*$/, "",v); return v
}
function literal(v, low) {
    v=trim(v); low=tolower(v)
    if(v=="" || low ~ /^(null|none|true|false|undefined|changeme|change_me|changeit|example|dummy|redacted|required|optional|disabled|enabled|string|this|that|the|not|must|should|never|please|not.set|your[_-].*|insert[_-].*|replace[_-].*|sample[_-].*|\*+|\?+|xxx+|\.\.\.+|!vault|!env)$/) return 0
    if(v ~ /^\$[A-Za-z_][A-Za-z0-9_]*$|\$\{|\$\(|%[A-Za-z_][A-Za-z0-9_]*%|\{\{|\}\}|^<|^\[|^\(|^@[({]|^\//) return 0
    return low !~ /process\.env|os\.environ|os\.getenv|getenv\(|getpass\(|read-host|convertto-|^enc\(/
}
function after_pattern(line, pattern, low,tail) {
    low=tolower(line)
    while(match(low,pattern)) {
        tail=substr(line,RSTART+RLENGTH)
        if(literal(value_at(tail))) return 1
        line=tail; low=tolower(line)
    }
    return 0
}
function csv(line, a, i,c,q,n,v) {
    n=1; q=0; v=""
    for(i=1;i<=length(line);i++) {
        c=substr(line,i,1)
        if(c=="\042") { if(q && substr(line,i+1,1)=="\042") { v=v c; i++ } else q=!q }
        else if(c=="," && !q) { a[n++]=trim(v); v="" }
        else v=v c
    }
    a[n]=trim(v); return n
}
BEGIN {
    hits=0; column=0; pending=0
    key="([a-z0-9_.-]*(password|passwd|secret|token)|([a-z0-9]+[_-])?(pass|pwd|api[_-]?key))"
}
NR>20000 || length($0)>16384 || /^[ \t]*(#|\/\/|;|<!--)/ { next }
{
    line=$0; low=tolower(line); reason=""
    if(pending) {
        nextvalue=line; sub(/^[ \t]*<[Vv]alue>[ \t]*/,"",nextvalue)
        v=value_at(nextvalue); remaining=nextvalue; sub(/^[ \t]*/,"",remaining)
        if(literal(v) && (remaining==v || remaining ~ /<\/[Vv]alue>[ \t]*$/ || remaining ~ /^[\042\047]/)) reason="labelled password value"
        pending=0
    }
    if(line ~ /-----BEGIN ((RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----/) reason="private-key material (contents withheld)"
    if(after_pattern(line, "(^|[^a-z0-9_])" key "[\042\047]?[ \t]*\\]?[ \t]*[:=][ \t]*")) reason="literal credential assignment"
    if(!reason && match(low, /[a-z][a-z0-9+.-]*:\/\/[^ \t\/:@]+:/)) {
        uri=substr(line,RSTART+RLENGTH); p=index(uri,"@"); if(p>1 && literal(substr(uri,1,p-1))) reason="credential in connection URI"
    }
    if(!reason && after_pattern(line,"(--password|--passwd|/pass(word)?)[=:\t ]+")) reason="literal password argument"
    if(!reason && after_pattern(line,"define[ \t]*\\([ \t]*[\042\047]" key "[\042\047][ \t]*,[ \t]*")) reason="literal password definition"
    if(!reason && after_pattern(line,"<(password|passwd|pwd|secret|token)>[ \t]*(<value>)?[ \t]*")) reason="XML credential value"
    if(!reason && after_pattern(line,"(key|name)[ \t]*=[ \t]*[\042\047]" key "[\042\047][^>]*value[ \t]*=[ \t]*")) reason="XML credential setting"
    if(!reason && low ~ /convertto-securestring/ && low ~ /-asplaintext/ && after_pattern(line,"convertto-securestring[ \t]+")) reason="plaintext SecureString input"
    if(!reason && low ~ /(^|[ \t])(mysql|mysqldump|sshpass)([ \t]|$)/ && match(line,/(^|[ \t])-p[ \t]*/)) {
        v=value_at(substr(line,RSTART+RLENGTH)); if(literal(v) && v !~ /^-/) reason="literal password in client history"
    }
    if(!reason && low ~ /(^|[ \t])(curl|wget)([ \t]|$)/ && match(line,/(^|[ \t])(-u|--user)[ \t]+[\042\047]?[^ \t:\042\047]+:/)) {
        if(literal(value_at(substr(line,RSTART+RLENGTH)))) reason="literal user/password client argument"
    }
    if(!reason && low ~ /net(\.exe)?[ \t]+use[ \t]/ && low ~ /\/user:/ && match(low,/use[ \t]+\\\\[^ \t]+[ \t]+/)) {
        if(literal(value_at(substr(line,RSTART+RLENGTH)))) reason="literal network-logon history argument"
    }
    if(!reason && name ~ /\.netrc$/ && after_pattern(line,"password[ \t]+")) reason="netrc password entry"
    if(!reason && name ~ /\.pgpass$/) { count=split(line,fields,":"); if(count==5 && literal(fields[5])) reason="pgpass authentication entry" }
    n=csv(line,cells); user=0; pass=0
    for(i=1;i<=n;i++) { cell=tolower(cells[i]); if(cell=="password") pass=i; if(cell ~ /^(user|username|account|login)$/) user=1 }
    if(user && pass) column=pass
    else if(column>0 && n>=column && literal(cells[column])) reason="credential table row"
    if(reason!="" && hits<3) { printf "%d\t%s\n",NR,reason; hits++ }
    if(low ~ /(password[ \t]*:|<password>)[ \t]*$/) pending=1
}'
}

credential_xml_text() {
  awk 'function hex(v, i,n,d) { n=0; v=tolower(v); for(i=1;i<=length(v);i++) { d=index("0123456789abcdef",substr(v,i,1))-1; if(d<0)return -1; n=n*16+d } return n }
function utf8(n) {
    if(n<0 || n>1114111)return "?"
    if(n<128)return sprintf("%c",n)
    if(n<2048)return sprintf("%c%c",192+int(n/64),128+n%64)
    if(n<65536)return sprintf("%c%c%c",224+int(n/4096),128+int(n/64)%64,128+n%64)
    return sprintf("%c%c%c%c",240+int(n/262144),128+int(n/4096)%64,128+int(n/64)%64,128+n%64)
}
function decode(v, p,entity,n) {
    while(match(v,/&#(x[0-9a-fA-F]+|[0-9]+);/)) { entity=substr(v,RSTART+2,RLENGTH-3); n=(substr(entity,1,1)=="x" ? hex(substr(entity,2)) : entity+0); v=substr(v,1,RSTART-1) utf8(n) substr(v,RSTART+RLENGTH) }
    gsub(/&lt;/,"<",v); gsub(/&gt;/,">",v); gsub(/&quot;/,"\042",v); gsub(/&apos;/,"\047",v); gsub(/&amp;/,"\\&",v); return v
}
function attr(tag,key, v,q,p) { if(!match(tag,key "[ \t]*=[ \t]*[\042\047]"))return ""; q=substr(tag,RSTART+RLENGTH-1,1); v=substr(tag,RSTART+RLENGTH); p=index(v,q); return p ? substr(v,1,p-1) : "" }
function quote(v) { gsub(/\042/,"\042\042",v); return "\042" v "\042" }
BEGIN { RS="<"; part="doc"; sharedCount=0; column=0; maxcol=0; collecting=0; out="" }
{
    if(NR>50000)exit 65
    p=index($0,">"); if(!p)next
    tag=substr($0,1,p-1); text=substr($0,p+1)
    if(tag ~ /^!(DOCTYPE|ENTITY)/)exit 65
    if(tag=="LPE_SHARED") { part="shared"; next }
    if(tag=="LPE_SHEET") { part="sheet"; next }
    local=tag; sub(/^[^ \t:]*:/,"",local); sub(/[ \t\/].*$/,"",local)
    closing=(substr(tag,1,1)=="/"); stripped=tag; sub(/^\//,"",stripped); sub(/^[^ \t:]*:/,"",stripped); sub(/[ \t\/].*$/,"",stripped)
    if(part=="sheet") {
        if(!closing && stripped=="row") { delete cells; maxcol=0; column=0 }
        if(!closing && stripped=="c") {
            reference=attr(tag,"r"); letters=reference; gsub(/[0-9]/,"",letters); column=0
            for(i=1;i<=length(letters);i++)column=column*26+index("ABCDEFGHIJKLMNOPQRSTUVWXYZ",toupper(substr(letters,i,1)))
            if(column<1)column=maxcol+1
            type=attr(tag,"t"); celltext=""
        }
        if(!closing && (stripped=="t" || stripped=="v"))celltext=celltext decode(text)
        if(closing && stripped=="c" && column<=256) { cells[column]=(type=="s" ? shared[celltext+0] : celltext); if(column>maxcol)maxcol=column }
        if(closing && stripped=="row") { for(i=1;i<=maxcol;i++)printf "%s%s",(i>1 ? "," : ""),quote(cells[i]); printf "\n" }
        next
    }
    if(!closing && stripped=="si") { value=""; collecting=1 }
    if(!closing && stripped=="t" && collecting)value=value decode(text)
    if(closing && stripped=="si") { if(part=="shared")shared[sharedCount++]=value; else print value; collecting=0 }
    if(part=="shared")next
    if(!closing && (stripped=="t" || stripped=="p" || stripped=="span"))printf "%s",decode(text)
    if(closing && (stripped=="p" || stripped=="table-row"))printf "\n"
}'
}

credential_utf16_text() {
  # od + awk keep UTF-16 usable even when iconv is not installed.
  od -An -v -tu1 | awk '
    function emit(n) {
      if(n<128)printf "%c",n
      else if(n<2048)printf "%c%c",192+int(n/64),128+n%64
      else if(n<65536)printf "%c%c%c",224+int(n/4096),128+int(n/64)%64,128+n%64
      else printf "%c%c%c%c",240+int(n/262144),128+int(n/4096)%64,128+int(n/64)%64,128+n%64
    }
    { for(i=1;i<=NF;i++) {
        if(!have) { first=$i; have=1; continue }
        if(!bom) { if(first==255 && $i==254)little=1; else if(first!=254 || $i!=255)exit 65; bom=1; have=0; continue }
        n=(little ? first+256*$i : 256*first+$i); have=0
        if(n>=55296 && n<=56319) { high=n; continue }
        if(n>=56320 && n<=57343) { if(!high)exit 65; n=65536+(high-55296)*1024+n-56320; high=0 }
        else if(high)exit 65
        emit(n)
    }}
    END { if(have || high)exit 65 }'
}

credential_text_file() {
  local path=$1 bom
  bom=$(od -An -tx1 -N2 -- "$path" 2>/dev/null | tr -d ' \n')
  if [[ $bom == fffe || $bom == feff ]]; then
    head -c 1048576 -- "$path" | credential_utf16_text
  else
    # Binary files do not supply plain-text credential signals.
    if od -An -tu1 -N256 -- "$path" | awk '{for(i=1;i<=NF;i++)if($i==0)exit 1}'; then
      head -c 1048576 -- "$path"
    else return 65; fi
  fi
}

credential_fallback_matches() {
  credential_text_file "$1" | credential_match_stream "${1##*/}"
}

credential_pdf_streams() {
  local path=$1
  LC_ALL=C grep -aq '/Encrypt' -- "$path" && return 65
  if have perl; then
    env -u PERL5OPT -u PERL5LIB -u PERLLIB perl -T - "$path" <<'LPE_PDF_PERL'
use strict;
use warnings;
BEGIN { @INC = grep { defined($_) && $_ ne '.' } @INC; }
alarm 4;
open my $f, '<:raw', $ARGV[0] or exit 65;
my $pdf=''; read($f,$pdf,8388609); close $f;
exit 65 if length($pdf)>8388608 || $pdf !~ /^%PDF-/ || $pdf =~ /\/Encrypt\b/;
my $has_inflate = eval { require IO::Uncompress::Inflate; 1 };
my ($count,$total)=(0,0);
while ($pdf =~ /(?:\r?\n|\r)stream(?:\r\n|\n|\r)(.*?)endstream/sg) {
    last if ++$count>32;
    my $data=$1; my $begin=$-[0]; my $head=substr($pdf,0,$begin);
    my $object=rindex($head,'obj'); $head=substr($head,$object+3);
    next if $head =~ /\/Subtype\s*\/Image/;
    if ($head =~ /\/Length\s+(\d+)(?!\d)/ && $' !~ /^\s+\d+\s+R/) {
        $data=substr($data,0,$1) if $1<=length($data);
    }
    if ($head =~ /\/Filter\b/) {
        next unless $has_inflate && $head =~ /\/Filter\s*(?:\/FlateDecode\b|\[\s*\/FlateDecode\s*\])/;
        my $z=IO::Uncompress::Inflate->new(\$data); next unless $z;
        my $plain=''; my $chunk='';
        while(length($plain)<=1048576) { my $n=$z->read($chunk,4096); last if !defined($n) || $n<=0; $plain.=$chunk; }
        $z->close(); $data=$plain;
    }
    next if length($data)>1048576;
    $total+=length($data); last if $total>4194304;
    print $data,"\034";
}
LPE_PDF_PERL
  else
    # Minimal reader: unfiltered PDF streams only; no decompression is guessed.
    head -c 8388608 -- "$path" | awk 'BEGIN { RS="endstream"; count=0; total=0 }
      { if(++count>32)exit
        if(!match($0,/(\r?\n|\r)stream(\r\n|\n|\r)/))next
        header=substr($0,1,RSTART-1); data=substr($0,RSTART+RLENGTH)
        sub(/^.*obj/,"",header)
        if(header ~ /\/Filter|\/Subtype[ \t]*\/Image/ || length(data)>1048576)next
        total+=length(data); if(total>4194304)exit
        printf "%s\034",data
      }'
  fi
}

credential_pdf_native_text() {
  credential_pdf_streams "$1" | awk 'function hex(v, i,n,d) { n=0; v=tolower(v); for(i=1;i<=length(v);i++) { d=index("0123456789abcdef",substr(v,i,1))-1; if(d<0)return -1; n=n*16+d }return n }
function string_value(s, i,c,n,q,depth,v) {
    v=""; depth=1
    for(i=2;i<=length(s);i++) {
        c=substr(s,i,1)
        if(c=="\\") {
            c=substr(s,++i,1)
            if(c ~ /[0-7]/) { n=c; for(q=0;q<2 && substr(s,i+1,1) ~ /[0-7]/;q++)n=n substr(s,++i,1); c=sprintf("%c",oct(n)) }
            else if(c=="n")c="\n"; else if(c=="r")c="\r"; else if(c=="t")c="\t"; else if(c=="b")c=""; else if(c=="f")c="\n"
            else if(c=="\n")continue
            else if(c=="\r") { if(substr(s,i+1,1)=="\n")i++; continue }
            v=v c; continue
        }
        if(c=="(")depth++
        if(c==")") { depth--; if(!depth) { consumed=i; return v } }
        v=v c
    }
    consumed=length(s); return ""
}
function oct(v,i,n) { n=0; for(i=1;i<=length(v);i++)n=n*8+substr(v,i,1); return n }
function decode(s, i,n,v) {
    # ASCII and BOM-prefixed ASCII UTF-16 are supported by the minimal awk reader.
    if(substr(s,1,2)==sprintf("%c%c",254,255)) { v=""; for(i=3;i<length(s);i+=2) { if(substr(s,i,1)!=sprintf("%c",0))return ""; v=v substr(s,i+1,1) }return v }
    if(index(s,sprintf("%c",0)))return ""
    return s
}
function text_stream(s, i,c,j,word,pending,v,active,arr) {
    pending=""; active=0; arr=0
    for(i=1;i<=length(s);) {
        c=substr(s,i,1)
        if(c=="%") { j=index(substr(s,i),"\n"); if(!j)break; i+=j; continue }
        if(c=="/") { i++; while(i<=length(s) && substr(s,i,1) !~ /[ \t\r\n()<>\[\]{}\/%]/)i++; continue }
        if(c=="(") { v=string_value(substr(s,i)); i+=consumed; if(active)pending=pending decode(v); continue }
        if(c=="<" && substr(s,i+1,1)!="<") {
            j=index(substr(s,i+1),">"); if(!j)break
            v=substr(s,i+1,j-1); gsub(/[ \t\r\n]/,"",v); out=""
            if(v !~ /[^0-9a-fA-F]/) { if(length(v)%2)v=v "0"; for(k=1;k<=length(v);k+=2)out=out sprintf("%c",hex(substr(v,k,2))) }
            if(active)pending=pending decode(out); i+=j+1; continue
        }
        if(c=="[") { arr=1; i++; continue }; if(c=="]") { arr=0; i++; continue }
        if(c ~ /[ \t\r\n<>\/]/) { i++; continue }
        word=substr(s,i); sub(/[ \t\r\n()[\]<>\/].*$/,"",word); if(word=="") { i++; continue }; i+=length(word)
        if(word=="BT") { active=1; pending=""; continue }
        if(word=="ET") { if(active)printf "\n"; active=0; pending=""; continue }
        if(!active)continue
        if(word=="Tj" || word=="TJ" || word=="\047" || word=="\042") { if(word=="\047" || word=="\042")printf "\n"; printf "%s",pending; pending="" }
        else if(word=="Td" || word=="TD" || word=="T*" || word=="Tm") { printf "\n"; pending="" }
        else if(arr && word ~ /^-[0-9.]+$/ && word+0<=-120)pending=pending " "
    }
}
BEGIN { RS="\034" }
{ if(length($0)<=1048576)text_stream($0) }'
}

credential_zip_index() {
  local path=$1 info count
  have unzip || return 65
  info=$(run_limited_quiet unzip -Z -v "$path" </dev/null | head -c 2097152) || return 65
  # Refuse encrypted archives before invoking any member reader.
  grep -Eqi 'security status:[[:space:]]*encrypted' <<<"$info" && return 65
  count=$(grep -c '^Central directory entry #' <<<"$info" || true)
  ((count > 0 && count <= 1024)) || return 65
  run_limited_quiet unzip -l "$path" </dev/null | head -c 1048576 | awk '
    $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9-]+$/ && $3 ~ /^[0-9:]+$/ {
      size=$1; name=$0; sub(/^[ \t]*[0-9]+[ \t]+[0-9-]+[ \t]+[0-9:]+[ \t]+/,"",name)
      if(name !~ /[\t\r]/)printf "%s\t%s\n",size,name
    }'
}

credential_zip_member() {
  local path=$1 member=$2
  [[ $member != -* && $member != /* && $member != *'..'* && $member != *'['* && $member != *']'* && $member != *'?'* && $member != *'*'* && $member != *$'\n'* && $member != *$'\r'* && $member != *$'\t'* ]] || return 65
  run_limited_quiet unzip -p "$path" "$member" </dev/null | head -c 1048576
}

credential_decode_stream() {
  # Bounded archive/gzip input, including BOM UTF-16; reject binary NULs before emitting.
  od -An -v -tu1 | awk '
    function emit(n) {
      if(n==0) { binary=1; return }
      if(n<128)out=out sprintf("%c",n)
      else if(n<2048)out=out sprintf("%c%c",192+int(n/64),128+n%64)
      else if(n<65536)out=out sprintf("%c%c%c",224+int(n/4096),128+int(n/64)%64,128+n%64)
      else out=out sprintf("%c%c%c%c",240+int(n/262144),128+int(n/4096)%64,128+int(n/64)%64,128+n%64)
    }
    function byte(n) {
      if(!wide) { if(n==0)binary=1; else out=out sprintf("%c",n); return }
      if(!half) { first=n; half=1; return }
      code=little ? first+256*n : 256*first+n; half=0
      if(high) { if(code>=56320 && code<=57343)emit(65536+(high-55296)*1024+code-56320); else binary=1; high=0 }
      else if(code>=55296 && code<=56319)high=code
      else if(code>=56320 && code<=57343)binary=1
      else emit(code)
    }
    { for(i=1;i<=NF;i++) {
        n=$i; count++
        if(count==1) { initial=n; continue }
        if(count==2) { if(initial==255 && n==254) { wide=1; little=1; continue }; if(initial==254 && n==255) { wide=1; continue }; byte(initial) }
        byte(n)
        if(count>1048576 || length(out)>2097152) { binary=1; exit }
    } }
    END { if(count==1)byte(initial); if(binary || half || high)exit 65; printf "%s",out }'
}

credential_native_part() {
  local path=$1 source=$2
  case "$source" in
    text) credential_text_file "$path" ;;
    'gzip text') have gzip || return 65; run_limited_quiet gzip -cd -- "$path" | head -c 1048576 | credential_decode_stream ;;
    'PDF simple text (partial)') credential_pdf_native_text "$path" ;;
    'PDF text (pages 1-20)') run_limited_quiet pdftotext -f 1 -l 20 -layout -nopgbrk "$path" - | head -c 1048576 ;;
    xl/worksheets/*)
      { printf '<LPE_SHARED>'; credential_zip_member "$path" xl/sharedStrings.xml || true; printf '<LPE_SHEET>'; credential_zip_member "$path" "$source"; } | credential_xml_text ;;
    *) case "${path,,}" in
         *.docx|*.xlsx|*.pptx|*.odt|*.ods) credential_zip_member "$path" "$source" | credential_xml_text ;;
         *) credential_zip_member "$path" "$source" | credential_decode_stream ;;
       esac ;;
  esac
}

credential_native_sources() {
  local path=$1 index size member count=0 total=0
  case "${path,,}" in
    *.pdf) LC_ALL=C grep -aq '/Encrypt' -- "$path" && return 65
           if have pdftotext; then printf 'PDF text (pages 1-20)\n'; else printf 'PDF simple text (partial)\n'; fi ;;
    *.gz) have gzip || return 65; printf 'gzip text\n' ;;
    *.doc|*.xls|*.kdbx) return 65 ;;
    *.zip|*.docx|*.xlsx|*.pptx|*.odt|*.ods)
      index=$(credential_zip_index "$path") || return 65
      while IFS=$'\t' read -r size member; do
        [[ $size =~ ^[0-9]+$ && $size -le 1048576 && $member != */ && $member != *'..'* && $member != /* && $member != -* ]] || continue
        [[ ${member##*/} =~ (^|[._-])(example|sample|template|test|spec)([._-]|$) || ${member##*/} == lpe-scope* ]] && continue
        case "${path,,}" in
          *.zip) [[ ${member,,} =~ \.(txt|md|csv|ini|conf|cfg|config|cnf|env|json|yml|yaml|xml|properties|php|py|sh|ps1|bat|cmd|sql|eml|bak|old|save|backup|pem|key)$ || ${member##*/} == .env || ${member##*/} == .netrc || ${member##*/} == .pgpass ]] || continue ;;
          *) [[ $member =~ ^(word/(document|header[0-9]+|footer[0-9]+)\.xml|ppt/slides/slide[0-9]+\.xml|xl/worksheets/sheet[0-9]+\.xml|content\.xml)$ ]] || continue ;;
        esac
        count=$((count + 1)); total=$((total + size)); ((count <= 24 && total <= 4194304)) || break
        printf '%s\n' "$member"
      done <<<"$index"
      ;;
    *) printf 'text\n' ;;
  esac
}

credential_fallback_scan() {
  local path name size source sources records line reason checked=0 matched=0 had bad unavailable=0 bounded=0 start=$SECONDS budget=20 limit=600 bytes=0 maxbytes=33554432 depth=6
  declare -A seen=()
  [[ $MODE == full ]] && { budget=60; limit=2000; maxbytes=134217728; depth=9; }
  while IFS= read -r -d '' path; do
    if ((SECONDS - start >= budget || checked >= limit || bytes >= maxbytes)); then bounded=1; break; fi
    [[ $path != *$'\t'* && $path != *$'\n'* && $path != *$'\r'* && ! -L $path && -z ${seen[$path]+x} ]] || continue
    seen[$path]=1; name=${path##*/}
    [[ ${name,,} == lpe-scope* || ${name,,} =~ (^|[._-])(example|sample|template|test|spec)([._-]|$) ]] && continue
    case "${name,,}" in
      *history|.env*|.netrc|.pgpass|.my.cnf|.git-credentials|credentials|id_rsa|id_ed25519|id_ecdsa|*.txt|*.md|*.csv|*.ini|*.conf|*.cfg|*.config|*.cnf|*.env|*.json|*.yaml|*.yml|*.xml|*.properties|*.toml|*.php|*.py|*.pl|*.rb|*.sh|*.bash|*.zsh|*.ps1|*.bat|*.cmd|*.vbs|*.sql|*.eml|*.mbox|*.bak|*.old|*.save|*.backup|*.orig|*.pem|*.key|*.pdf|*.docx|*.xlsx|*.pptx|*.odt|*.ods|*.zip|*.gz|*.doc|*.xls|*.kdbx) ;;
      *) [[ ${name,,} =~ credential|password|passwd|onboard|new.employee|handover|account.access|login.detail|access.detail|vault ]] || continue ;;
    esac
    size=$(stat -Lc %s -- "$path" 2>/dev/null) || continue
    ((size > 0)) || continue
    if ((size > 8388608)); then bounded=$((bounded + 1)); continue; fi
    checked=$((checked + 1)); bytes=$((bytes + (size < 1048576 ? size : 1048576))); had=0; bad=0
    sources=$(credential_native_sources "$path") || { sources=''; bad=1; }
    [[ -n $sources ]] || bad=1
    while IFS= read -r source; do
      [[ -n $source ]] || continue
      if ((SECONDS - start >= budget)); then bounded=1; break; fi
      local match_name=${source##*/}
      [[ $source == text ]] && match_name=$name
      records=$(credential_native_part "$path" "$source" | credential_match_stream "$match_name") || bad=1
      # A partial PDF reader cannot establish that an unmatched document is clean.
      [[ $source == 'PDF simple text (partial)' && -z $records ]] && bad=1
      while IFS=$'\t' read -r line reason; do
        [[ $line =~ ^[0-9]+$ && $had -lt 3 ]] || continue
        printf 'MATCH\t%s\t%s\t%s\t%s\n' "$path" "$source" "$line" "$reason"
        had=$((had + 1))
      done <<<"$records"
      ((had >= 3)) && break
    done <<<"$sources"
    if ((had)); then matched=$((matched + 1)); fi
    if ((bad)); then
      unavailable=$((unavailable + 1))
      if ((had == 0)) && [[ ${name,,} =~ credential|password|passwd|onboard|new.employee|handover|account.access|login.detail|access.detail|vault|\.kdbx$ ]]; then
        printf 'MANUAL\t%s\tfile\t0\tNative reader incomplete, unavailable or unsupported format; content unconfirmed\n' "$path"
      fi
    fi
  done < <(run_limited_quiet find "$@" -xdev -maxdepth "$depth" \( -name .git -o -name .cache -o -name .npm -o -name node_modules -o -name vendor -o -name .venv -o -name venv -o -name __pycache__ -o -name site-packages -o -name dist -o -name build \) -prune -o -type f -readable -print0 || true)
  printf 'STATS\tchecked=%s; matched=%s; unavailable=%s; bounded=%s; reader=native; bytes=%s\n' "$checked" "$matched" "$unavailable" "$bounded" "$bytes"
}

credential_python_scan() {
  python3 -I -B - "$MODE" "$@" <<'LPE_CREDENTIAL_PY'
import csv
import gzip
import io
import itertools
import os
import re
import stat
import subprocess
import sys
import threading
import time
import zipfile
import xml.etree.ElementTree as ET

# Embedded in the Bash distribution. Only locations and match types leave this process.
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='backslashreplace')
mode, *roots = sys.argv[1:]
full = mode == 'full'
deadline = time.monotonic() + (60 if full else 20)
file_limit, byte_limit, depth_limit = (2000, 128 << 20, 9) if full else (600, 32 << 20, 6)
text_limit, archive_limit = 1 << 20, 8 << 20
stats = dict(checked=0, matched=0, unreadable=0, unsupported=0, bounded=0, bytes=0)
seen = set()
extensions = set('.txt .md .csv .ini .conf .cfg .config .cnf .env .json .yml .yaml .xml .properties .toml .php .py .pl .rb .sh .bash .zsh .ps1 .bat .cmd .vbs .sql .eml .mbox .bak .old .save .backup .orig .pem .key .docx .xlsx .pptx .odt .ods .pdf .zip .gz .doc .xls .kdbx'.split())
special = {'.netrc', '.pgpass', '.my.cnf', '.git-credentials', 'credentials', 'id_rsa', 'id_ed25519', 'id_ecdsa'}
prune = {'.git', '.cache', '.npm', '.cargo', '.rustup', '.local', 'node_modules', 'vendor', 'venv', '.venv', '__pycache__', 'site-packages', 'dist', 'build'}
theme = re.compile(r'(?i)(credential|password|passwd|onboard|new.employee|handover|account.access|login.detail|access.detail|vault)')
key = r'(?:[a-z0-9_.-]*(?:password|passwd|secret|token)|(?:[a-z0-9]+[_-])?(?:pass|pwd|api[_-]?key))'
value = r'''(?P<value>"[^"\r\n]{1,512}"|'[^'\r\n]{1,512}'|[^\s;,<>"'\]\)}]{1,512})'''
assignment = re.compile(r'''(?i)(?<![\w])(?P<key>''' + key + r''')["']?(?:\s*\])?\s*[:=]\s*''' + value)
patterns = [
    ('literal credential assignment', assignment),
    ('credential in connection URI', re.compile(r'(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?P<value>[^\s/@]+)@')),
    ('literal password argument', re.compile(r'''(?i)(?:--password|--passwd|/pass(?:word)?)[=:\s]+''' + value)),
    ('literal password definition', re.compile(r'''(?i)define\s*\(\s*["']''' + key + r'''["']\s*,\s*''' + value)),
    ('XML credential value', re.compile(r'''(?i)<(?:password|passwd|pwd|secret|token)>\s*(?:<value>)?\s*''' + value)),
    ('XML credential setting', re.compile(r'''(?i)(?:key|name)\s*=\s*["']''' + key + r'''["'][^>\r\n]{0,160}?\bvalue\s*=\s*''' + value)),
    ('plaintext SecureString input', re.compile(r'''(?i)ConvertTo-SecureString\s+''' + value + r'''\s+-AsPlainText\b''')),
]
placeholder = re.compile(r'(?i)^(?:null|none|true|false|undefined|changeme|change_me|changeit|example|dummy|redacted|required|optional|disabled|enabled|string|this|that|the|not|must|should|never|please|not.set|your[_-].*|insert[_-].*|replace[_-].*|sample[_-].*|\*+|\?+|x{3,}|\.{3,}|!vault|!env)$')

def literal(raw):
    raw = raw.strip().strip('"\'')
    if not raw or placeholder.fullmatch(raw):
        return False
    if re.search(r'^\$[A-Za-z_][\w]*$|\$\{|\$\(|%[A-Za-z_][\w]*%|\{\{|\}\}|^<|^\[|^\(|^@[({]|^/|(?i:process\.env|os\.environ|os\.getenv|getenv\(|getpass\(|Read-Host|ConvertTo-|^ENC\()', raw):
        return False
    return True

def matches(text, name):
    hits = []
    password_column = None
    pending = False
    for number, line in enumerate(text.splitlines(), 1):
        if number % 64 == 0 and time.monotonic() > deadline:
            stats['bounded'] += 1
            break
        if number > 20000 or len(line) > 16384:
            continue
        if re.match(r'^\s*(?:#|//|;|<!--)', line):
            continue
        reason = None
        if pending:
            m = re.fullmatch(r'\s*(?:<Value>)?\s*' + value + r'\s*(?:</Value>)?\s*', line, re.I)
            if m and literal(m.group('value')):
                reason = 'labelled password value'
            pending = False
        if re.search(r'-----BEGIN (?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----', line):
            reason = 'private-key material (contents withheld)'
        for label, pattern in patterns:
            if any(literal(m.group('value')) for m in pattern.finditer(line)):
                reason = label
                break
        if reason is None and re.search(r'(?i)\b(?:mysql|mysqldump|sshpass)\b', line):
            for m in re.finditer(r'(?:^|\s)-p\s*' + value, line):
                if literal(m.group('value')) and not m.group('value').startswith('-'):
                    reason = 'literal password in client history'
        if reason is None and re.search(r'(?i)\b(?:curl|wget)\b', line):
            m = re.search(r'''(?:^|\s)(?:-u|--user)\s+["']?[^\s:'"]+:(?P<value>[^\s'";]+)''', line)
            if m and literal(m.group('value')):
                reason = 'literal user/password client argument'
        if reason is None and re.search(r'(?i)\bnet(?:\.exe)?\s+use\b', line) and re.search(r'(?i)/user:', line):
            m = re.search(r'''(?i)\buse\s+\\\\\S+\s+''' + value, line)
            if m and literal(m.group('value')):
                reason = 'literal network-logon history argument'
        if reason is None and name.lower().endswith('.netrc'):
            m = re.search(r'(?i)\bpassword\s+' + value, line)
            if m and literal(m.group('value')):
                reason = 'netrc password entry'
        if reason is None and name.lower().endswith('.pgpass'):
            fields = re.split(r'(?<!\\):', line)
            if len(fields) == 5 and literal(fields[4]):
                reason = 'pgpass authentication entry'
        try:
            cells = next(csv.reader([line]))
            lower = [c.strip().lower() for c in cells]
            if 'password' in lower and any(c in lower for c in ('user', 'username', 'account', 'login')):
                password_column = lower.index('password')
            elif password_column is not None and len(cells) > password_column and literal(cells[password_column]):
                reason = 'credential table row'
        except (csv.Error, StopIteration):
            pass
        if reason and (number, reason) not in hits:
            hits.append((number, reason))
        if re.search(r'(?i)(?:\bpassword\s*:|<Password>)\s*$', line):
            pending = True
        if len(hits) >= 3:
            break
    return hits

def decode(data):
    if data.startswith(b'\xff\xfe') or data.startswith(b'\xfe\xff'):
        return data.decode('utf-16', errors='replace')
    if b'\0' in data[:4096]:
        raise ValueError('binary')
    return data.decode('utf-8-sig', errors='replace')

def xml_root(data):
    if re.search(br'<!\s*(?:DOCTYPE|ENTITY)', data, re.I):
        raise ValueError('XML declarations refused')
    return ET.fromstring(data)

def xml_text(data):
    root = xml_root(data)
    rows = []
    for element in root.iter():
        local = element.tag.rsplit('}', 1)[-1]
        if local in ('p', 'si'):
            rows.append(''.join(element.itertext()))
    return '\n'.join(rows) if rows else ''.join(root.itertext())

def zip_parts(path, office):
    total = 0
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if len(infos) > 1024:
            raise ValueError('archive entry limit')
        shared = []
        if path.lower().endswith('.xlsx') and 'xl/sharedStrings.xml' in z.namelist():
            info = z.getinfo('xl/sharedStrings.xml')
            if info.flag_bits & 1 or info.file_size > text_limit:
                raise ValueError('unsupported shared strings')
            with z.open(info) as stream:
                data = stream.read(text_limit + 1)
            if len(data) > text_limit:
                raise ValueError('shared strings limit')
            shared = [''.join(e.itertext()) for e in xml_root(data) if e.tag.endswith('}si') or e.tag == 'si']
            total += len(data)
        selected = 0
        produced = 0
        failed = 0
        for info in sorted(infos, key=lambda i: (not bool(theme.search(i.filename)), i.filename)):
            name = info.filename
            if info.flag_bits & 1:
                failed += 1
                continue
            if info.is_dir() or any(c in name for c in '\t\r\n') or '..' in name.replace('\\', '/').split('/'):
                continue
            if office:
                if not re.fullmatch(r'(?:word/(?:document|header\d+|footer\d+)\.xml|ppt/slides/slide\d+\.xml|xl/worksheets/sheet\d+\.xml|content\.xml)', name):
                    continue
            elif os.path.splitext(name)[1].lower() not in extensions - {'.zip', '.gz', '.docx', '.xlsx', '.pptx', '.odt', '.ods', '.pdf', '.doc', '.xls', '.kdbx'} and os.path.basename(name) not in special:
                continue
            selected += 1
            if info.file_size > text_limit:
                stats['bounded'] += 1
                continue
            if selected > 24 or total + info.file_size > 4 * text_limit:
                stats['bounded'] += 1
                break
            if time.monotonic() > deadline:
                break
            try:
                with z.open(info) as stream:
                    data = stream.read(text_limit + 1)
                if len(data) > text_limit:
                    stats['bounded'] += 1
                    continue
                total += len(data)
                if name.startswith('xl/worksheets/'):
                    lines = []
                    for row in xml_root(data).iter():
                        if row.tag.rsplit('}', 1)[-1] != 'row':
                            continue
                        cells = []
                        for cell in row:
                            cell_text = ''.join(cell.itertext())
                            if cell.get('t') == 's':
                                cell_text = shared[int(cell_text)] if cell_text.isdigit() and int(cell_text) < len(shared) else ''
                            letters = re.match(r'[A-Za-z]+', cell.get('r', ''))
                            column = 0
                            if letters:
                                for letter in letters.group().upper():
                                    column = column * 26 + ord(letter) - 64
                            else:
                                column = len(cells) + 1
                            if column > 256:
                                continue
                            while len(cells) < column:
                                cells.append('')
                            cells[column - 1] = cell_text
                        line = io.StringIO()
                        csv.writer(line).writerow(cells)
                        lines.append(line.getvalue().strip('\r\n'))
                    text = '\n'.join(lines)
                else:
                    text = xml_text(data) if office else decode(data)
                produced += 1
                yield name, text
            except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile, RuntimeError, EOFError, NotImplementedError):
                failed += 1
        if failed and not produced:
            raise ValueError('archive members could not be read')
        stats['unsupported'] += failed

def pdf_text_tokens(data, stop):
    # Only text-showing operators in unencrypted content streams; no font/CMap interpreter.
    data = data.decode('latin1')
    i, active, array = 0, False, False
    pending, output = [], []
    delimiters = ' \t\r\n\f\x00()<>[]{}/%'
    def decoded(value):
        raw = value.encode('latin1')
        if raw.startswith((b'\xfe\xff', b'\xff\xfe')):
            return raw.decode('utf-16', 'replace')
        return '' if b'\x00' in raw else raw.decode('latin1')
    while i < len(data):
        if i % 4096 == 0 and time.monotonic() > stop:
            raise ValueError('PDF time limit')
        c = data[i]
        if c in ' \t\r\n\f\x00':
            i += 1
            continue
        if c == '%':
            end = data.find('\n', i)
            i = len(data) if end < 0 else end + 1
            continue
        if c == '/':
            i += 1
            while i < len(data) and data[i] not in delimiters: i += 1
            continue
        if c == '(':
            i += 1
            depth, value = 1, []
            while i < len(data) and depth:
                c = data[i]; i += 1
                if c == '\\' and i < len(data):
                    c = data[i]; i += 1
                    if c in '01234567':
                        octal = c
                        while len(octal) < 3 and i < len(data) and data[i] in '01234567':
                            octal += data[i]; i += 1
                        c = chr(int(octal, 8) & 255)
                    elif c in '\r\n':
                        if c == '\r' and i < len(data) and data[i] == '\n': i += 1
                        continue
                    else: c = {'n':'\n','r':'\r','t':'\t','b':'\b','f':'\f'}.get(c,c)
                    value.append(c)
                elif c == '(':
                    depth += 1; value.append(c)
                elif c == ')':
                    depth -= 1
                    if depth: value.append(c)
                else: value.append(c)
            if active and depth == 0: pending.append(decoded(''.join(value)))
            continue
        if c == '<' and data[i:i+2] != '<<':
            end = data.find('>', i+1)
            if end < 0: break
            value = re.sub(r'\s+', '', data[i+1:end])
            if active and re.fullmatch('[0-9a-fA-F]*', value):
                if len(value) % 2: value += '0'
                pending.append(decoded(bytes.fromhex(value).decode('latin1')))
            i = end+1
            continue
        if c in '[]':
            array = c == '['; i += 1; continue
        if c in delimiters:
            i += 1; continue
        start = i
        while i < len(data) and data[i] not in delimiters: i += 1
        word = data[start:i]
        if word == 'BT': active = True; pending = []
        elif word == 'ET':
            if active: output.append('\n')
            active = False; pending = []
        elif active:
            if word in ('Tj', 'TJ', "'", '"'):
                if word in ("'", '"'): output.append('\n')
                output.extend(pending); pending = []
            elif word in ('Td', 'TD', 'Tm', 'T*'):
                output.append('\n'); pending = []
            elif array and re.fullmatch(r'-[\d.]+', word):
                try:
                    if float(word) <= -120: pending.append(' ')
                except ValueError: pass
    return ''.join(output)

def read_simple_pdf(path):
    import zlib
    stop = min(deadline, time.monotonic()+4)
    with open(path, 'rb') as stream: pdf = stream.read(archive_limit+1)
    if len(pdf) > archive_limit or not pdf.startswith(b'%PDF-') or re.search(rb'/Encrypt\b', pdf):
        raise ValueError('Unsupported or protected PDF')
    output, total = [], 0
    for count, match in enumerate(re.finditer(rb'(?:\r?\n|\r)stream(?:\r\n|\n|\r)(.*?)endstream', pdf, re.S),1):
        if count > 32 or time.monotonic() > stop:
            stats['bounded'] += 1; break
        head = pdf[pdf.rfind(b'obj',0,match.start())+3:match.start()]
        if re.search(rb'/Subtype\s*/Image\b', head): continue
        data = match.group(1)
        length = re.search(rb'/Length\s+(\d+)(?!\d)(?!\s+\d+\s+R)',head)
        if length: data = data[:int(length.group(1))]
        if re.search(rb'/Filter\b',head):
            if not re.search(rb'/Filter\s*(?:/FlateDecode\b|\[\s*/FlateDecode\s*\])',head): continue
            if re.search(rb'/Predictor\s+(?!1\b)\d+',head): continue
            try:
                inflater = zlib.decompressobj()
                data = inflater.decompress(data,text_limit+1)
                if len(data)>text_limit or not inflater.eof:
                    stats['bounded'] += 1; continue
            except zlib.error: continue
        if len(data)>text_limit:
            stats['bounded'] += 1; continue
        total += len(data)
        if total>4*text_limit:
            stats['bounded'] += 1; break
        output.append(pdf_text_tokens(data,stop))
    return '\n'.join(output)[:text_limit]

def read_parts(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in ('.docx', '.xlsx', '.pptx', '.odt', '.ods', '.zip'):
        yield from zip_parts(path, ext != '.zip')
    elif ext == '.gz':
        with gzip.open(path, 'rb') as stream:
            data = stream.read(text_limit + 1)
        if len(data) > text_limit:
            stats['bounded'] += 1
        yield 'gzip text', decode(data[:text_limit])
    elif ext == '.pdf':
        import shutil
        with open(path,'rb') as pdf_file:
            if re.search(rb'/Encrypt\b',pdf_file.read(archive_limit+1)):
                raise ValueError('Protected PDF; content unconfirmed')
        converter = shutil.which('pdftotext')
        if not converter:
            yield 'PDF simple text (partial)', read_simple_pdf(path)
            return
        # - limits output to stdout; no extracted files or passwords are supplied.
        with subprocess.Popen([converter, '-f', '1', '-l', '20', '-layout', '-nopgbrk', path, '-'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            def stop_reader():
                try:
                    process.kill()
                except OSError:
                    pass
            timer = threading.Timer(min(4, max(.1, deadline - time.monotonic())), stop_reader)
            timer.start()
            try:
                data = process.stdout.read(text_limit + 1)
                limited = len(data) > text_limit
                if limited:
                    stop_reader()
                process.wait(timeout=1)
            finally:
                timer.cancel()
            if (process.returncode != 0 and not limited) or not data.strip():
                raise ValueError('PDF text unavailable')
        if len(data) > text_limit:
            stats['bounded'] += 1
        yield 'PDF text (pages 1-20)', decode(data[:text_limit])
    elif ext in ('.doc', '.xls', '.kdbx'):
        raise ValueError('opaque document or vault')
    else:
        with open(path, 'rb') as stream:
            data = stream.read(text_limit + 1)
        if len(data) > text_limit:
            stats['bounded'] += 1
        yield 'text', decode(data[:text_limit])

def emit(kind, path, source, line, reason):
    if not any(c in path + source for c in '\r\n\t'):
        print('\t'.join((kind, path, source, str(line), reason)), flush=True)

def inspect(path):
    try:
        meta = os.stat(path, follow_symlinks=False)
        identity = (meta.st_dev, meta.st_ino)
        if identity in seen or not stat.S_ISREG(meta.st_mode):
            return
        seen.add(identity)
        if meta.st_size == 0:
            return
        if meta.st_size > archive_limit:
            stats['bounded'] += 1
            if theme.search(os.path.basename(path)):
                emit('MANUAL', path, 'file', 0, 'size limit; content not checked')
            return
        stats['checked'] += 1
        stats['bytes'] += min(meta.st_size, text_limit)
        found = 0
        for source, text in read_parts(path):
            for line, reason in matches(text, os.path.basename(path) if source == 'text' else source):
                emit('MATCH', path, source, line, reason)
                found += 1
                if found >= 3:
                    break
            if found >= 3:
                break
            if source == 'PDF simple text (partial)' and not found:
                raise ValueError('Partial PDF text; content unconfirmed')
        if found:
            stats['matched'] += 1
    except PermissionError:
        stats['unreadable'] += 1
    except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile, RuntimeError, EOFError, NotImplementedError, subprocess.TimeoutExpired):
        stats['unsupported'] += 1
        if theme.search(os.path.basename(path)) or path.lower().endswith('.kdbx'):
            emit('MANUAL', path, 'file', 0, 'reader unavailable, unsupported, protected or unreadable format; content unconfirmed')

def eligible(name):
    low = name.lower()
    if re.search(r'(?i)(?:^|[._-])(?:example|sample|template|test|spec)(?:[._-]|$)', low) or low.startswith('lpe-scope'):
        return False
    return low in special or low.endswith('history') or low.startswith('.env') or os.path.splitext(low)[1] in extensions or theme.search(low)

def priority(entry):
    name = entry.name.lower()
    return (0 if name in special or name.endswith('history') or name.startswith('.env') else 1 if theme.search(name) else 2, name)

if mode == 'inspect':
    path, wanted, at = roots
    at = int(at)
    try:
        parts = [(wanted,read_simple_pdf(path))] if wanted == 'PDF simple text (partial)' else read_parts(path)
        for source, text in parts:
            if source == wanted:
                for row in text.splitlines()[max(0,at-3):at+4]:
                    print(re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '?',row[:16384]))
                sys.exit(0)
        raise ValueError('requested member unavailable')
    except Exception:
        print('Requested member could not be read with the available reader.',file=sys.stderr)
        sys.exit(1)

for root in roots:
    if time.monotonic() > deadline or stats['checked'] >= file_limit or stats['bytes'] >= byte_limit:
        stats['bounded'] += 1
        break
    try:
        if os.path.islink(root):
            continue
        if os.path.isfile(root):
            inspect(root)
            continue
        device = os.stat(root).st_dev
        queue = [(root, 0)]
        directories = 0
        while queue:
            directory, depth = queue.pop(0)
            directories += 1
            if time.monotonic() > deadline or stats['checked'] >= file_limit or stats['bytes'] >= byte_limit or directories > 1500:
                stats['bounded'] += 1
                break
            try:
                with os.scandir(directory) as scan:
                    entries = list(itertools.islice(scan, 4097))
                if len(entries) > 4096:
                    stats['bounded'] += 1
                    entries = entries[:4096]
                for entry in sorted(entries, key=priority):
                    if time.monotonic() > deadline or stats['checked'] >= file_limit or stats['bytes'] >= byte_limit:
                        stats['bounded'] += 1
                        break
                    try:
                        if entry.is_symlink() or entry.stat(follow_symlinks=False).st_dev != device:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if depth < depth_limit and entry.name.lower() not in prune:
                                queue.append((entry.path, depth + 1))
                        elif entry.is_file(follow_symlinks=False) and eligible(entry.name):
                            inspect(entry.path)
                    except OSError:
                        stats['unreadable'] += 1
            except OSError:
                stats['unreadable'] += 1
    except OSError:
        stats['unreadable'] += 1
print('STATS\t' + '; '.join('%s=%s' % item for item in stats.items()), flush=True)
LPE_CREDENTIAL_PY
}

collect_credentials_from_roots() {
  local kind path source line reason commands location summary='' manual=0
  while IFS=$'\t' read -r kind path source line reason; do
    case "$kind" in
      MATCH)
        [[ $line =~ ^[0-9]+$ && -n $path ]] || continue
        commands=$(credential_check_commands "$path" "$source" "$line")
        if [[ $source == text ]]; then location="text:$line"; else location="$source; ExtractedTextLine=$line"; fi
        add_finding MED credentials "Credential content: ${path##*/}" \
          "Path=$path"$'\n'"Location=$location; Match=$reason; Value=<redacted>" \
          'Review the indicated location locally; identify the account, privileged consumer and whether the credential is current.' \
          "$commands" "credential-file:$path"
        ;;
      MANUAL)
        manual=$((manual + 1))
        if ((manual <= 3)); then
          add_finding MED credentials 'Credential-themed documents need manual review' \
            "Path=$path; $reason" \
            'Inspect this document or vault with an appropriate local reader; no credential content was confirmed.' \
            "$(credential_check_commands "$path" file 0)" credential:manual-documents
        fi
        ;;
      STATS) summary=$path ;;
    esac
  done < <(if have python3; then credential_python_scan "$@"; else credential_fallback_scan "$@"; fi)
  [[ -n $summary ]] || summary='Reader did not complete; coverage unavailable.'
  add_section 'Credential hunt coverage (values withheld)' "$summary; manual_documents=$manual"$'\n'"Roots: $*"$'\n''No-install readers: Python standard library when available; otherwise awk/od, existing unzip/gzip and optional Perl Inflate. PDF uses pdftotext or partial simple-text reading. No extraction, nested archives, OCR or protected-store decoding.'
  printf '%sCredential hunt: %s; manual_documents=%d%s\n' "$C_GRAY" "$summary" "$manual" "$C_RESET"
}

collect_secrets_and_user_trails() {
  local root fs env_names
  local -a roots=()
  env_names=$(env 2>/dev/null | cut -d= -f1 | grep -Ei '(^|_)(pass(word)?|passwd|secret|token|api_?key|credential|auth)$' | sort -u || true)
  add_section 'Credential-like environment variable names (values withheld)' "${env_names:-None found.}"
  for root in "${HOME:-/nonexistent}" /home /root /opt /srv /var/www /var/backups /etc; do
    [[ -d $root && ! -L $root ]] || continue
    if have findmnt; then
      fs=$(run_limited_quiet findmnt -T "$root" -no FSTYPE || true)
      case "$fs" in nfs*|cifs|smb*|fuse.sshfs|9p) continue ;; esac
    fi
    roots+=("$root")
  done
  ((${#roots[@]})) && collect_credentials_from_roots "${roots[@]}"
}

collect_processes_and_network() {
  local root_ps proc_secrets="" raw_secrets="" root_writable="" user pid exe listeners loopback="" commands=""
  declare -A seen_exes=()
  root_ps=$(ps -eo user:18,pid,ppid,lstart,args --sort=user 2>/dev/null | awk 'NR==1 || $1=="root"' || true)
  add_section "Root process snapshot" "${root_ps:-Process information unavailable.}"

  while read -r user pid; do
    [[ $user == root && $pid =~ ^[0-9]+$ ]] || continue
    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
    [[ -n $exe && -f $exe ]] || continue
    if [[ -w $exe && $(id -u 2>/dev/null || printf '0') != 0 ]]; then
      root_writable+="${root_writable:+$'\n'}pid=$pid $(file_meta "$exe")"
      if [[ -z ${seen_exes[$exe]+x} ]]; then
        commands+="${commands:+$'\n'}ps -p $pid -o user,pid,args"$'\n'"$(path_check_commands "$exe")"
        seen_exes[$exe]=1
      fi
    fi
  done < <(ps -eo user=,pid= 2>/dev/null || true)
  if [[ -n $root_writable ]]; then
    add_finding CRIT processes "Executable of a running root process is writable" \
      "$(limit_text "$root_writable")" \
      "Confirm process identity, executable path and the service that launches it." \
      "$commands"
  fi

  raw_secrets=$(ps -eo user=,pid=,args= 2>/dev/null | grep -Ei '((pass(word)?|passwd|secret|token|api[_-]?key)[[:space:]]*[:=]|--?(password|passwd|secret|token|api[_-]?key)[[:space:]]+)' | grep -v '[g]rep -E' || true)
  if [[ -n $raw_secrets ]]; then
    proc_secrets=$(redact_text "$raw_secrets")
    if grep -q '^root[[:space:]]' <<<"$raw_secrets"; then
      add_finding HIGH credentials "Credential-like value in root process arguments/environment" \
        "$(limit_text "$proc_secrets")" \
        "Identify the process owner and source configuration." \
        "ps -eo user,pid,args --sort=user | grep -iE 'password|passwd|secret|token'"
    else
      add_finding MED credentials "Credential-like value in process arguments/environment" \
        "$(limit_text "$proc_secrets")" \
        "Determine whether the value belongs to another account or privileged local service." \
        "ps -eo user,pid,args --sort=user | grep -iE 'password|passwd|secret|token'"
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
}

print_findings() {
  local sev i color line evidence count=0 total=${#FIND_SEV[@]}
  printf '\n%s====================================================================%s\n' "$C_BLUE" "$C_RESET"
  printf '%sACTION QUEUE%s  %d prioritized findings\n' "$C_BOLD" "$C_RESET" "$total"
  printf '%s====================================================================%s\n' "$C_BLUE" "$C_RESET"
  printf '%sCRIT/HIGH = check first | MED = needs context | green = next commands%s\n' "$C_GRAY" "$C_RESET"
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
      if ((ALL_FINDINGS == 0 && DETAILS == 0 && count >= TOP)); then continue; fi
      count=$((count + 1))
      color=$(severity_color "$sev")
      printf '\n%s[%d][%s] %s%s\n' "$color" "$count" "$sev" "${FIND_TITLE[$i]}" "$C_RESET"
      evidence=${FIND_EVIDENCE[$i]}
      ((DETAILS)) || evidence=$(printf '%s\n' "$evidence" | head -n 3)
      while IFS= read -r line; do printf '  %s| %s%s\n' "$C_GRAY" "$line" "$C_RESET"; done <<<"$evidence"
      printf '  Confirm: %s\n' "${FIND_NEXT[$i]}"
      printf '  %sNext commands (Bash):%s\n' "$C_CYAN" "$C_RESET"
      while IFS= read -r line; do printf '    %s%s%s\n' "$C_GREEN" "$line" "$C_RESET"; done <<<"${FIND_COMMANDS[$i]}"
      plain_emit ""
      plain_emit "[$sev] ${FIND_TITLE[$i]} (${FIND_CAT[$i]})"
      plain_emit "Evidence: ${FIND_EVIDENCE[$i]}"
      plain_emit "Next: ${FIND_NEXT[$i]}"
    done
  done
  if ((count < total)); then
    printf '\n%sShowing %d/%d. Use --all-findings or an HTML/text report for every candidate.%s\n' "$C_YELLOW" "$count" "$total" "$C_RESET"
  fi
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
  local target=$1 dir host user uid os elapsed i sev klass total preview extra_evidence
  dir=$(dirname -- "$target")
  mkdir -p -- "$dir" 2>/dev/null || die "cannot create HTML report directory: $dir"
  if ((DEMO)); then
    host=demo-linux; user=student; uid=1000; os='Synthetic Linux'
  else
    host=$(hostname 2>/dev/null || printf 'unknown')
    user=$(id -un 2>/dev/null || printf 'unknown')
    uid=$(id -u 2>/dev/null || printf '?')
    os=$(awk -F= '$1=="PRETTY_NAME"{gsub(/^"|"$/, "", $2); print $2}' /etc/os-release 2>/dev/null || printf 'Linux')
  fi
  elapsed=$(($(date +%s 2>/dev/null || printf '%s' "$START_EPOCH") - START_EPOCH))
  total=${#FIND_SEV[@]}
  {
    cat <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LPE-Scope report</title>
<style>
:root{--bg:#09111f;--panel:#111c2e;--panel2:#16243a;--text:#e8eef7;--muted:#9fb0c7;--blue:#4db6ff;--crit:#ff4d6d;--high:#ff9f43;--med:#ffd166;--low:#70e1a1;--line:#263a57}*{box-sizing:border-box}body{margin:0;background:linear-gradient(145deg,#07101d,#0d1930 60%,#10223d);color:var(--text);font:15px/1.55 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace}main{max-width:1180px;margin:auto;padding:34px 22px 70px}header{border:1px solid var(--line);border-radius:18px;padding:26px;background:rgba(17,28,46,.94);box-shadow:0 20px 55px #0007}h1{margin:0 0 6px;font-size:30px;letter-spacing:.04em}.accent{color:var(--blue)}.subtitle,.meta{color:var(--muted)}.meta{margin-top:16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:7px}.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0}.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:15px}.stat b{display:block;font-size:25px}.crit b,.badge.crit{color:var(--crit)}.high b,.badge.high{color:var(--high)}.med b,.badge.med{color:var(--med)}.low b,.badge.low{color:var(--low)}section{margin-top:28px}h2{font-size:19px;margin:0 0 12px}.finding{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--line);border-radius:12px;padding:16px 18px;margin:11px 0}.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.med{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}.badge{font-weight:800;margin-right:9px}.cat{color:var(--muted);font-size:12px}h3{display:inline;font-size:15px}dl{margin:10px 0 0;display:grid;grid-template-columns:88px 1fr;gap:5px 12px}dt{color:var(--muted)}dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:10px 0;overflow:hidden}summary{cursor:pointer;padding:14px 17px;background:var(--panel2);font-weight:700}pre{margin:0;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere;color:#d5dfed;font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}footer{color:var(--muted);margin-top:28px;font-size:12px}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}dl{grid-template-columns:1fr}main{padding:18px 12px 45px}}
.commands{background:#071321;border:1px solid #305d51;border-radius:8px;margin-top:12px}.commands pre{color:#93efbc;padding:12px 16px}.command-label{color:#93efbc;padding:8px 16px;border-bottom:1px solid #305d51;font-size:12px}.filters{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}button{border:1px solid #4a6483;border-radius:7px;background:#172842;color:#eaf1fb;padding:8px 13px;cursor:pointer}button[aria-pressed=true]{background:#284769;border-color:#54b8ff}.copy{float:right;padding:3px 10px;margin:-2px 0}.meta{overflow-wrap:anywhere}article[hidden]{display:none}
</style></head><body><main>
HTML
    printf '<header><h1>LPE-<span class="accent">SCOPE</span></h1><div class="subtitle">Linux privilege-escalation reconnaissance - prioritized, read-only, evidence-first</div>'
    printf '<div class="meta"><div>Target: <b>%s</b></div><div>Context: <b>%s (uid=%s)</b></div><div>OS: <b>%s</b></div><div>Mode: <b>%s</b></div><div>Elapsed: <b>%ss</b></div><div>Run: <b>%s</b></div></div></header>' \
      "$(html_escape "$host")" "$(html_escape "$user")" "$uid" "$(html_escape "$os")" "$MODE" "$elapsed" "$RUN_ID"
    printf '<style>.stats{grid-template-columns:repeat(4,1fr)}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}}</style><div class="stats"><div class="stat"><b>%d</b>Candidates</div><div class="stat crit"><b>%s</b>Critical</div><div class="stat high"><b>%s</b>Check first</div><div class="stat med"><b>%s</b>Possible</div></div>' \
      "$total" "$(count_severity CRIT)" "$(count_severity HIGH)" "$(count_severity MED)"
    printf '<section><h2>Action queue</h2><div class="filters"><button data-filter="all" aria-pressed="true">All candidates</button><button data-filter="CRIT">Critical</button><button data-filter="HIGH">High</button><button data-filter="MED">Possible</button></div>'
    printf '<style>code{font:inherit}.commands pre{font-size:14px;line-height:1.65}.finding h3{overflow-wrap:anywhere}.subtitle{overflow-wrap:anywhere}</style>'
    if ((total == 0)); then
      printf '<div class="finding low">No high-signal findings. Manual review is still required.</div>'
    else
      for sev in CRIT HIGH MED LOW; do
        for ((i=0; i<total; i++)); do
          [[ ${FIND_SEV[$i]} == "$sev" ]] || continue
          klass=${sev,,}
          preview=$(printf '%s\n' "${FIND_EVIDENCE[$i]}" | head -n 3)
          extra_evidence=''
          if [[ $preview != "${FIND_EVIDENCE[$i]}" ]]; then
            extra_evidence="<details><summary>All evidence</summary><pre>$(html_escape "${FIND_EVIDENCE[$i]}")</pre></details>"
          fi
          printf '<article class="finding %s" data-severity="%s"><span class="badge %s">[%s]</span><h3>%s</h3> <span class="cat">%s</span><dl><dt>Evidence</dt><dd>%s</dd><dt>Confirm</dt><dd>%s</dd></dl>%s<div class="commands"><div class="command-label">NEXT COMMANDS / Bash / manual<button class="copy">Copy</button></div><pre><code>%s</code></pre></div></article>' \
            "$klass" "$sev" "$klass" "$sev" "$(html_escape "${FIND_TITLE[$i]}")" "$(html_escape "${FIND_CAT[$i]}")" \
            "$(html_escape "$preview")" "$(html_escape "${FIND_NEXT[$i]}")" "$extra_evidence" "$(html_escape "${FIND_COMMANDS[$i]}")"
        done
      done
    fi
    printf '</section><section><details><summary>Supporting evidence and collection details</summary>'
    for ((i=0; i<${#SECTION_TITLES[@]}; i++)); do
      printf '<details><summary>%02d - %s</summary><pre>%s</pre></details>' "$((i + 1))" \
        "$(html_escape "${SECTION_TITLES[$i]}")" "$(html_escape "${SECTION_BODIES[$i]}")"
    done
    printf '</details></section><footer>LPE-Scope %s. Green commands are suggestions to run manually. Secrets are %s.</footer></main>' \
      "$VERSION" "$([[ $REVEAL_SECRETS == 1 ]] && printf 'included by operator request' || printf 'redacted by default')"
    cat <<'HTML'
<script>document.querySelectorAll('[data-filter]').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('[data-filter]').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));document.querySelectorAll('[data-severity]').forEach(x=>x.hidden=b.dataset.filter!=='all'&&x.dataset.severity!==b.dataset.filter)}));document.querySelectorAll('.copy').forEach(b=>b.addEventListener('click',async()=>{const c=b.closest('.commands').querySelector('code');try{await navigator.clipboard.writeText(c.textContent);b.textContent='Copied'}catch(e){const r=document.createRange();r.selectNodeContents(c);getSelection().removeAllRanges();getSelection().addRange(r);b.textContent='Select + Ctrl+C'}}));</script></body></html>
HTML
  } >"$target" || die "failed to write HTML report: $target"
}

write_text_report() {
  local target=$1 dir sev i
  dir=$(dirname -- "$target")
  mkdir -p -- "$dir" 2>/dev/null || die "cannot create report directory: $dir"
  {
    printf 'LPE-SCOPE %s / LINUX / OSCP LPE\nACTION QUEUE - %d candidates\n' "$VERSION" "${#FIND_SEV[@]}"
    for sev in CRIT HIGH MED; do
      for ((i=0; i<${#FIND_SEV[@]}; i++)); do
        [[ ${FIND_SEV[$i]} == "$sev" ]] || continue
        printf '\n[%s] %s\nEvidence: %s\nConfirm: %s\nCommands (Bash; run manually):\n%s\n' "$sev" "${FIND_TITLE[$i]}" "${FIND_EVIDENCE[$i]}" "${FIND_NEXT[$i]}" "${FIND_COMMANDS[$i]}"
      done
    done
    printf '\nSUPPORTING EVIDENCE\n'
    for ((i=0; i<${#SECTION_TITLES[@]}; i++)); do
      printf '\n## %s\n%s\n' "${SECTION_TITLES[$i]}" "${SECTION_BODIES[$i]}"
    done
  } >"$target" || die "failed to write text report: $target"
}

demo_data() {
  add_section 'Synthetic context' 'OS=Demo Linux; Identity=student; password=DemoSecretValue'
  add_finding HIGH sudo 'Sudo rules worth checking' '(root) NOPASSWD: /usr/bin/find' \
    'Check RunAs, arguments and the permitted binary behavior.' $'sudo -n -ll\nid'
  add_finding HIGH capabilities 'Interpreter has cap_setuid' '/opt/lab/python3.11 cap_setuid=ep' \
    'Verify effective/permitted flags and ownership.' \
    $'getcap -v /opt/lab/python3.11\nls -l -- /opt/lab/python3.11'
  add_finding MED credentials 'Credential content: onboarding.docx' \
    $'Path=/opt/demo docs/onboarding.docx\nLocation=word/document.xml; ExtractedTextLine=12; Match=literal credential assignment; Value=<redacted>; Synthetic=true' \
    'Review the indicated document location and identify the associated service account.' \
    "$(credential_check_commands '/opt/demo docs/onboarding.docx' word/document.xml 12)"
  add_finding LOW context 'Ordinary inventory noise' 'Normal information' 'No action needed.' 'id'
}

if [[ -n $INSPECT_FILE ]]; then
  credential_inspect_file
  inspect_status=$?
  rm -f -- "$RUN_LOG"
  exit "$inspect_status"
fi

banner
if ((DEMO)); then
  demo_data
else
run_phase "identity and sudo" collect_identity
run_phase "kernel context" collect_kernel
run_phase "file permissions" collect_critical_permissions
run_phase "scheduled tasks" collect_scheduled_tasks
run_phase "SUID and capabilities" collect_suid_and_capabilities
run_phase "credentials and trails" collect_secrets_and_user_trails
run_phase "processes and network" collect_processes_and_network
fi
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
