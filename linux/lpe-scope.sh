#!/usr/bin/env bash
# LPE-Scope - read-only Linux local privilege escalation reconnaissance.
# Use only on systems you own or are explicitly authorized to assess.

set -uo pipefail
umask 077
export LC_ALL=C

VERSION="1.2.0"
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
  --full                Broader filesystem and credential-path scan
  --report FILE         Save a plain-text report
  --html FILE           Save a standalone HTML report
  --max-items N         Maximum lines shown per evidence block (default: 80)
  --timeout SEC         Per-command timeout (quick: 6s, full: 20s)
  --reveal-secrets      Include matched secret values; default shows names/paths only
  --no-color            Disable ANSI colors
  --quiet               Show findings only; reports still contain evidence
  --details             Print supporting evidence (default: compact candidates)
  --top N               Show the first N candidates (default: 10)
  --all-findings         Show every candidate in the terminal
  --color auto|always|never  ANSI color is enabled by default, including remote shells
  --demo                Synthetic output only; no host enumeration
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

collect_secrets_and_user_trails() {
  local env_matches="" env_names="" candidates="" depth root content_hits="" history_hits="" key_hits="" private_keys="" path
  local history_commands="" key_commands="" content_commands="" config_hits="" config_commands="" count=0
  local -a secret_roots=() content_roots=()
  env_matches=$(env 2>/dev/null | grep -Ei '(^|_)(pass(word)?|passwd|secret|token|api_?key|credential|auth)=' || true)
  if [[ -n $env_matches ]]; then
    if ((REVEAL_SECRETS)); then
      env_names=$env_matches
    else
      env_names=$(cut -d= -f1 <<<"$env_matches" | sort -u | sed 's/$/=<redacted>/')
    fi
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
  while IFS=$'\t' read -r _ _ path; do
    [[ -r $path && -s $path ]] || continue
    case "$path" in
      *history|*/.netrc|*/.pgpass)
        history_commands+="${history_commands:+$'\n'}tail -n 60 -- $(shell_quote "$path")"
        ;;
      */.env|*/wp-config.php|*/config.php|*/settings.py|*/application.properties|*/credentials)
        config_hits+="${config_hits:+$'\n'}$path"
        config_commands+="${config_commands:+$'\n'}sed -n '1,100p' -- $(shell_quote "$path")"
        ;;
    esac
  done <<<"$candidates"
  if [[ -n $history_commands ]]; then
    history_hits=$(grep -Ei 'history|\.netrc|\.pgpass' <<<"$candidates" || true)
    add_finding MED credentials "Readable history or authentication helper files" \
      "$(limit_text "$history_hits")" \
      "Review sudo, su, backup and database trails for another account or a privileged script." \
      "$(printf '%s\n' "$history_commands" | head -n 3)"
  fi
  if [[ -n $config_hits ]]; then
    add_finding MED credentials 'Readable application credential/config files' "$config_hits" \
      'Inspect these files locally for service accounts or credentials relevant to a higher-privilege user.' \
      "$(printf '%s\n' "$config_commands" | head -n 3)"
  fi
  while IFS= read -r path; do
    [[ -f $path ]] || continue
    key_hits+="${key_hits:+$'\n'}$(file_meta "$path")"
    key_commands+="${key_commands:+$'\n'}ls -l -- $(shell_quote "$path")"$'\n'"file -- $(shell_quote "$path")"
  done <<<"$private_keys"
  if [[ -n $key_hits ]]; then
    add_finding HIGH credentials "Readable private-key candidate" \
      "$(limit_text "$key_hits")" \
      "Confirm file type and ownership, then correlate the account with known lab access." \
      "$(printf '%s\n' "$key_commands" | head -n 6)"
  fi

  if [[ $MODE == full ]]; then
    for root in /var/www /opt /srv; do
      [[ -d $root ]] && content_roots+=("$root")
    done
  fi
  if ((${#content_roots[@]})); then
    content_hits=$(run_limited_quiet find "${content_roots[@]}" -xdev -maxdepth "$((depth + 2))" \( -name .git -o -name node_modules -o -name .cache -o -name vendor \) -prune -o -type f -readable -size -2M \( -name '*.conf' -o -name '*.ini' -o -name '*.env' -o -name '.env' -o -name '*config*.php' -o -name '*settings*.py' -o -name '*.properties' \) -exec grep -IlE '(pass(word)?|passwd|secret|token|api[_-]?key|credentials)[[:space:]]*[:=]' '{}' + || true)
  fi
  content_hits=$(printf '%s\n' "$content_hits" | sed '/^[[:space:]]*$/d' | sort -u)
  if [[ $MODE == quick ]]; then
    add_section "Files containing credential-like assignments (paths only)" "Content search is skipped in quick mode. Known credential/config filenames were still enumerated; use --full for content matching."
  else
    add_section "Files containing credential-like assignments (paths only)" "${content_hits:-None found in scanned paths.}"
  fi
  if [[ -n $content_hits ]]; then
    while IFS= read -r path; do
      [[ -n $path ]] || continue
      content_commands+="${content_commands:+$'\n'}sed -n '1,100p' -- $(shell_quote "$path")"
      count=$((count + 1)); ((count >= 3)) && break
    done <<<"$content_hits"
    add_finding MED credentials "Readable files contain credential-like assignments" \
      "$(limit_text "$content_hits")" \
      "Inspect relevant application configs and identify the associated service account." \
      "$content_commands"
  fi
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
  add_finding MED credentials 'Readable application config' '/opt/demo app/config.ini' \
    'Identify the associated service account.' "sed -n '1,100p' -- $(shell_quote '/opt/demo app/config.ini')"
  add_finding LOW context 'Ordinary inventory noise' 'Normal information' 'No action needed.' 'id'
}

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
