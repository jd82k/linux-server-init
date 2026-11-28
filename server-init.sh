#!/usr/bin/env bash
# =============================================================================
# server-init.sh — security hardening and basic initialization for freshly installed servers
#
# Supported: Debian 12/13, Ubuntu 22.04/24.04/26.04 LTS (anything else exits immediately)
#
# Design principles:
#   * Modular:    each feature is a module; pick them interactively or with --all / --only / --skip
#   * Idempotent: every module checks the current state first and changes nothing that already complies
#   * Safe:       SSH changes are validated and rolled back on failure; the firewall opens a new port before SSH uses it; files are backed up first
#   * Persistent: applied settings are saved to /etc/server-init.conf and reused as defaults next time
# =============================================================================
set -euo pipefail

readonly SCRIPT_VERSION="2.0.0"
readonly STATE_FILE="/etc/server-init.conf"
readonly LOG_FILE="/var/log/server-init.log"
readonly BACKUP_BASE="/var/backups/server-init"
readonly LOCK_FILE="/run/lock/server-init.lock"
readonly MANAGED_MARK="Managed by server-init.sh"
readonly LEGACY_MARK="Managed by debian-init-server.sh"

export DEBIAN_FRONTEND=noninteractive
# Keep needrestart from restarting services while packages are installed; the final "update" module handles it.
export NEEDRESTART_SUSPEND=1
export LC_NUMERIC=C

# ----------------------------------------------------------------------------
# Module definitions (order = execution order: firewall before SSH, SSH before deleting users)
# ----------------------------------------------------------------------------
MODULE_ORDER=(swap time locale hostname firewall ssh users autoupdate docker bbr update)
declare -A MODULE_TITLE=(
  [swap]="Swap space"
  [time]="Timezone and time sync"
  [locale]="System locale"
  [hostname]="Hostname"
  [firewall]="nftables firewall"
  [ssh]="SSH hardening (key-only login)"
  [users]="Delete regular users (keep root only)"
  [autoupdate]="Automatic security updates"
  [docker]="Docker live-restore: on, off or leave as it is"
  [bbr]="BBR and network tuning"
  [update]="Upgrade system packages"
)
# hostname is enabled by default only when a hostname has been set
declare -A MODULE_DEFAULT_ON=(
  [swap]=1 [time]=1 [locale]=1 [hostname]=0 [firewall]=1
  [ssh]=1 [users]=1 [autoupdate]=1 [docker]=1 [bbr]=1 [update]=1
)

# ----------------------------------------------------------------------------
# Settings (built-in defaults < /etc/server-init.conf < --config file < command line)
# ----------------------------------------------------------------------------
SETTING_KEYS=(TIMEZONE LOCALE HOST_NAME SSH_PORT TCP_PORTS UDP_PORTS DOCKER_PORTS SSH_ALLOW_FROM SSH_RATE_LIMIT SWAP_SIZE AUTO_UPDATE AUTO_REBOOT LIVE_RESTORE)
declare -A KEY_MODULE=(
  [TIMEZONE]=time [LOCALE]=locale [HOST_NAME]=hostname [SSH_PORT]=ssh
  [TCP_PORTS]=firewall [UDP_PORTS]=firewall [DOCKER_PORTS]=firewall [SSH_ALLOW_FROM]=firewall [SSH_RATE_LIMIT]=firewall
  [SWAP_SIZE]=swap [AUTO_UPDATE]=autoupdate [AUTO_REBOOT]=autoupdate [LIVE_RESTORE]=docker
)
CFG_TIMEZONE="UTC"
CFG_LOCALE="en_US.UTF-8"
CFG_HOST_NAME=""          # empty = leave unchanged
CFG_SSH_PORT=""           # empty = keep the current port
CFG_TCP_PORTS="80,443"
CFG_UDP_PORTS="443"
CFG_DOCKER_PORTS=""       # host ports published by Docker that are reachable from outside: empty = none, all, or a list
CFG_SSH_ALLOW_FROM=""     # empty = allow SSH from anywhere
CFG_SSH_RATE_LIMIT="yes"
CFG_SWAP_SIZE="auto"
CFG_AUTO_UPDATE="all"       # all = every APT source; security = distribution default (official security updates)
CFG_AUTO_REBOOT="off"       # off or HH:MM
CFG_LIVE_RESTORE=""         # Docker live-restore: yes, no, or empty = leave as it is

# Runtime state
RUN_ALL=0
ONLY_LIST=""
SKIP_LIST=""
ASSUME_YES=0
CHECK_MODE=0
CONFIG_FILE=""
ALLOW_EMPTY_ROOT_KEY=0
ROOT_KEYS_TO_ADD=()
declare -A CLI_KV=()
declare -A STATE_ORIG=()
declare -A SELECTED=()
declare -A STATUS=()
HAVE_TTY=0
INTERACTIVE=0          # modules chosen through the interactive menu (also enables in-run confirmations)
UI_MODE="text"
WT_LANG="C"
RUN_DIR=""
BACKUP_DIR=""
TEE_PID=""
CURRENT_MODULE="main"
OS_ID="" OS_VERSION="" OS_PRETTY=""
IN_CONTAINER=0
VIRT_DESC="none"
CURRENT_SSH_PORTS=""
TARGET_SSH_PORT=""
FW_SSH_PORTS=""
SSH_LISTEN_PORTS=""      # ports sshd should listen on in this run (old + new during a port change)
SSH_OLD_PORTS=""         # ports in use now that are not the target port
SSH_PORT_CHANGE=0        # target port not listening yet; added in this run
CLOSE_OLD_SSH_PORT=0
SELF="server-init.sh"
[[ "$0" == *server-init*.sh ]] && SELF="$0"
USERS_TO_DELETE=()
SESSION_USERS=()
FW_CONFLICTS=()
ROOT_USABLE=0
ROOT_RESTRICTED=0
ROOT_COPY_FROM=""
ROOT_COPY_COUNT=0
PLAN_NOTES=()
PLAN_TEXT=""
ROOT_KEYS_CLI=()          # --root-key values (ROOT_KEYS_TO_ADD is rebuilt from them on every plan)
CLOSE_OLD_CLI=0
PROMPTED_ROOT_KEY=""      # key pasted in the interactive prompt (kept when going back)
PLAN_BACK=0               # set when the operator chose Back in a prompt of compute_plan
CONFIRM_BACK=0            # set when the operator chose Back on the confirmation screen
LR_ALL_WARN=0             # live-restore and automatic updates from all sources are both in effect
DOCKER_STEP_SEEN=0

# ----------------------------------------------------------------------------
# Output and logging
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_RED=$'\e[31m' C_GRN=$'\e[32m' C_YLW=$'\e[33m' C_BLU=$'\e[36m' C_BLD=$'\e[1m' C_RST=$'\e[0m'
else
  C_RED="" C_GRN="" C_YLW="" C_BLU="" C_BLD="" C_RST=""
fi

ts() { date +'%Y-%m-%d %H:%M:%S'; }
log()  { printf '[%s] %s\n' "$(ts)" "$*"; }
warn() { printf '[%s] %sWARNING:%s %s\n' "$(ts)" "$C_YLW" "$C_RST" "$*"; }
fail() { printf '[%s] %sERROR:%s %s\n' "$(ts)" "$C_RED" "$C_RST" "$*" >&2; exit 1; }
die()  { fail "$@"; }
# Only valid inside a module: the module does not apply to this environment; skip it (not a failure)
skip() { warn "$*"; exit 10; }
section() { printf '\n%s==> %s%s\n' "$C_BLD$C_BLU" "$*" "$C_RST"; }

# Check-mode output
ok()   { printf '    %s✔%s %s\n' "$C_GRN" "$C_RST" "$*"; }
need() { printf '    %s✘%s %s\n' "$C_YLW" "$C_RST" "$*"; : > "$RUN_DIR/need.$CURRENT_MODULE"; }
na()   { printf '    – %s\n' "$*"; exit 10; }

mark_changed() { [[ -n "$RUN_DIR" ]] && : > "$RUN_DIR/changed.$CURRENT_MODULE"; return 0; }

# ----------------------------------------------------------------------------
# Help
# ----------------------------------------------------------------------------
usage() {
  cat <<'EOF'
Usage:
  sudo ./server-init.sh                      Interactive: pick modules and set options
  sudo ./server-init.sh --all [-y]           Run all default modules
  sudo ./server-init.sh --only ssh,firewall  Run only the listed modules
  sudo ./server-init.sh --all --skip swap    Run everything except some modules
  sudo ./server-init.sh --check              Check only; change nothing

Supported: Debian 12/13, Ubuntu 22.04 / 24.04 / 26.04 LTS

Modules (in execution order):
  swap        Swap space (existing swap is kept, never resized)
  time        Timezone and time sync (chrony with NTS; replaces systemd-timesyncd)
  locale      System locale
  hostname    Hostname (needs --hostname; otherwise not run)
  firewall    nftables firewall (removes ufw / firewalld / iptables-persistent)
  ssh         SSH hardening: key-only login, root by key only
  users       Delete all regular users, keep only root (create accounts you need afterwards)
  autoupdate  unattended-upgrades automatic updates + needrestart service restarts
  docker      Docker live-restore on, off or left as it is (--live-restore yes|no|keep; default keep).
              Skipped when Docker is not installed
  bbr         BBR congestion control and network buffer tuning
  update      Upgrade all packages and restart services using outdated libraries

Selection and execution:
  -a, --all                Run all default modules (hostname only when a hostname is set)
      --only LIST          Run only these modules (comma-separated)
      --skip LIST          Skip these modules (comma-separated)
  -y, --yes                Do not ask for confirmation (required without a terminal)
      --check, --dry-run   Report the current state only; change nothing
      --config FILE        Read a KEY=VALUE configuration file
      --list-modules       List modules
  -h, --help               Show this help
  -V, --version            Show version

Options (defaults in parentheses; saved to /etc/server-init.conf once applied and reused next time):
      --timezone TZ        Timezone (UTC); any name from: timedatectl list-timezones
      --locale LOCALE      System locale (en_US.UTF-8), e.g. C.UTF-8
      --hostname NAME      Hostname (unchanged)
      --ssh-port PORT      SSH port (keep current). When changing it, sshd and the firewall keep the
                           old port too; close it with --close-old-ssh-port once the new one works
      --close-old-ssh-port Close the old SSH port kept open during a port change
      --tcp-ports LIST     Public TCP ports (80,443); ranges like 8000-8100 allowed; none = no ports
      --udp-ports LIST     Public UDP ports (443)
      --docker-ports LIST  Host ports published by Docker that are reachable from outside (none):
                           a list like 8080,8443, all, or none. Ports published as 127.0.0.1:PORT are local only anyway
      --ssh-allow-from L   Allow SSH only from these IPs/networks (anywhere), e.g. 203.0.113.0/24,2001:db8::/32
      --ssh-rate-limit Y/N SSH rate limit: >15 new connections/minute from one source (burst 15) bans it for 5 minutes (yes)
      --swap-size SIZE     Size of a newly created swap file: auto or MiB (auto)
      --auto-update MODE   all = every APT source, including third-party ones; security = distribution-default
                           security updates only (all)
      --auto-reboot TIME   Reboot at HH:MM when an update requires it; off disables (off)
      --live-restore MODE  yes, no or keep. Containers keep running while dockerd restarts or gets a
                           patch upgrade (keep = leave as it is). Not recommended with --auto-update all, see README
      --root-key KEY       Add a public key for root (repeatable)
      --allow-empty-root-key  Continue even if root has no key (console access only, or you will be locked out)

Configuration file example (--config or /etc/server-init.conf):
  TIMEZONE=UTC
  SSH_PORT=2222
  TCP_PORTS=80,443,8080
  SSH_ALLOW_FROM=203.0.113.10/32

Firewall and Docker:
  The firewall manages only the nftables table inet filter. Reloading, restarting or stopping
  nftables leaves Docker's rules alone. Containers can reach the internet and each other.
  Ports published by Docker (docker run -p) bypass the input chain; the forward chain decides
  which of them are reachable from outside: by default none, open them with --docker-ports 8080,8443
  (or all). Publish ports meant for this host only as 127.0.0.1:PORT.
  Forwarding from VMs and VPNs (virbr*, vnet*, lxdbr*, wg*, tailscale*, tun*) is allowed.
EOF
}

list_modules() {
  local m
  for m in "${MODULE_ORDER[@]}"; do
    printf '  %-11s %s%s\n' "$m" "${MODULE_TITLE[$m]}" "$( (( MODULE_DEFAULT_ON[$m] )) || printf ' (not run by default)')"
  done
}

# ----------------------------------------------------------------------------
# Validation / normalization: on success print the normalized value and return 0
# ----------------------------------------------------------------------------
norm_yesno() {
  case "${1,,}" in
    yes|y|true|1|on) printf 'yes' ;;
    no|n|false|0|off) printf 'no' ;;
    *) return 1 ;;
  esac
}

norm_timezone() {
  local tz="$1"
  [[ "$tz" =~ ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ ]] || return 1
  if [[ -d /usr/share/zoneinfo ]] && [[ "$tz" != "UTC" ]]; then
    [[ -f "/usr/share/zoneinfo/$tz" ]] || return 1
  fi
  printf '%s' "$tz"
}

norm_locale() {
  local l="$1"
  if [[ "${l,,}" =~ ^c\.utf-?8$ ]]; then printf 'C.UTF-8'; return 0; fi
  [[ "$l" =~ ^([a-zA-Z]{2,3})_([a-zA-Z]{2})\.([uU][tT][fF]-?8)$ ]] || return 1
  printf '%s_%s.UTF-8' "${BASH_REMATCH[1],,}" "${BASH_REMATCH[2]^^}"
}

norm_hostname() {
  local h="$1"
  [[ -z "$h" ]] && return 0
  (( ${#h} <= 253 )) || return 1
  [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]] || return 1
  printf '%s' "${h,,}"
}

norm_port() {
  [[ "$1" =~ ^[0-9]{1,5}$ ]] || return 1
  local p=$((10#$1))
  (( p >= 1 && p <= 65535 )) || return 1
  printf '%s' "$p"
}

# Port list: comma- or space-separated, ranges allowed; prints a merged, sorted list; none/empty = empty
norm_port_list() {
  local raw="${1//,/ }" tok a b pairs=""
  [[ "${raw,,}" =~ ^[[:space:]]*(none)?[[:space:]]*$ ]] && return 0
  for tok in $raw; do
    if [[ "$tok" =~ ^([0-9]{1,5})-([0-9]{1,5})$ ]]; then
      a="$(norm_port "${BASH_REMATCH[1]}")" || return 1
      b="$(norm_port "${BASH_REMATCH[2]}")" || return 1
      (( a <= b )) || return 1
    else
      a="$(norm_port "$tok")" || return 1
      b="$a"
    fi
    pairs+="$a $b"$'\n'
  done
  printf '%s' "$pairs" | sort -n -k1,1 -k2,2 | awk '
    NF == 2 {
      if (n && $1 <= e + 1) { if ($2 > e) e = $2; next }
      if (n) { out = out sep (s == e ? s : s "-" e); sep = "," }
      s = $1; e = $2; n = 1
    }
    END { if (n) out = out sep (s == e ? s : s "-" e); printf "%s", out }'
}

# Docker published ports: all, none/empty (prints empty) or a port list
norm_docker_ports() {
  case "${1,,}" in
    all) printf 'all' ;;
    *) norm_port_list "$1" ;;
  esac
}

norm_cidr_list() {
  local raw="${1//,/ }" tok out="" ip pfx o
  [[ "${raw,,}" =~ ^[[:space:]]*(none|any)?[[:space:]]*$ ]] && return 0
  for tok in $raw; do
    ip="${tok%%/*}"
    pfx=""
    [[ "$tok" == */* ]] && pfx="${tok#*/}"
    if [[ "$ip" == *:* ]]; then
      [[ "$ip" =~ ^[0-9A-Fa-f:.]+$ ]] || return 1
      if [[ -n "$pfx" ]]; then [[ "$pfx" =~ ^[0-9]{1,3}$ ]] && (( pfx <= 128 )) || return 1; fi
      tok="${tok,,}"
    else
      [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
      for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
      if [[ -n "$pfx" ]]; then [[ "$pfx" =~ ^[0-9]{1,2}$ ]] && (( pfx <= 32 )) || return 1; fi
    fi
    [[ ",$out," == *",$tok,"* ]] || out+="${out:+,}$tok"
  done
  printf '%s' "$out"
}

norm_swap_size() {
  [[ "${1,,}" == "auto" || -z "$1" ]] && { printf 'auto'; return 0; }
  [[ "$1" =~ ^[0-9]{1,7}$ ]] || return 1
  local s=$((10#$1))
  (( s >= 256 && s <= 1048576 )) || return 1
  printf '%s' "$s"
}

norm_auto_update() {
  case "${1,,}" in
    security|default) printf 'security' ;;
    all) printf 'all' ;;
    *) return 1 ;;
  esac
}

norm_auto_reboot() {
  case "${1,,}" in
    ""|off|no|false|0) printf 'off'; return 0 ;;
  esac
  [[ "$1" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || return 1
  printf '%s' "$1"
}

valid_pubkey_line() {
  local line="$1" tmp rc=0
  [[ "$line" =~ (^|[[:space:]])(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]{16,} ]] || return 1
  if command -v ssh-keygen >/dev/null 2>&1; then
    tmp="$(mktemp)"
    printf '%s\n' "$line" > "$tmp"
    ssh-keygen -l -f "$tmp" >/dev/null 2>&1 || rc=1
    rm -f -- "$tmp"
  fi
  return "$rc"
}

# ----------------------------------------------------------------------------
# Reading and writing settings
# ----------------------------------------------------------------------------
set_setting() {
  case "$1" in
    TIMEZONE) CFG_TIMEZONE="$2" ;;
    LOCALE) CFG_LOCALE="$2" ;;
    HOST_NAME) CFG_HOST_NAME="$2" ;;
    SSH_PORT) CFG_SSH_PORT="$2" ;;
    TCP_PORTS) CFG_TCP_PORTS="$2" ;;
    UDP_PORTS) CFG_UDP_PORTS="$2" ;;
    DOCKER_PORTS) CFG_DOCKER_PORTS="$2" ;;
    SSH_ALLOW_FROM) CFG_SSH_ALLOW_FROM="$2" ;;
    SSH_RATE_LIMIT) CFG_SSH_RATE_LIMIT="$2" ;;
    SWAP_SIZE) CFG_SWAP_SIZE="$2" ;;
    AUTO_UPDATE) CFG_AUTO_UPDATE="$2" ;;
    AUTO_REBOOT) CFG_AUTO_REBOOT="$2" ;;
    LIVE_RESTORE) CFG_LIVE_RESTORE="$2" ;;
    *) return 1 ;;
  esac
}

get_setting() {
  local v="CFG_$1"
  printf '%s' "${!v}"
}

# Parse a KEY=VALUE file safely (never sourced, no code is executed)
# $1 = file, $2 = strict (1: unknown keys are errors) / state (0: unknown keys ignored, original values recorded)
load_kv_file() {
  local file="$1" strict="$2" line key val n=0
  [[ -r "$file" ]] || die "Cannot read configuration file: $file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      val="${BASH_REMATCH[2]}"
      val="${val%"${val##*[![:space:]]}"}"
      if [[ "$val" =~ ^\"(.*)\"$ ]] || [[ "$val" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      if set_setting "$key" "$val"; then
        [[ "$strict" == 1 ]] || STATE_ORIG[$key]="$val"
      elif [[ "$strict" == 1 ]]; then
        die "$file line $n: unknown setting $key (valid: ${SETTING_KEYS[*]})"
      else
        warn "$file line $n: ignoring unknown setting $key"
      fi
    else
      die "$file line $n: invalid format, expected KEY=VALUE"
    fi
  done < "$file"
}

validate_settings() {
  local v
  v="$(norm_timezone "$CFG_TIMEZONE")" || die "Invalid timezone: $CFG_TIMEZONE (example: UTC; see timedatectl list-timezones)"; CFG_TIMEZONE="$v"
  v="$(norm_locale "$CFG_LOCALE")" || die "Invalid locale: $CFG_LOCALE (examples: en_US.UTF-8, C.UTF-8)"; CFG_LOCALE="$v"
  v="$(norm_hostname "$CFG_HOST_NAME")" || die "Invalid hostname: $CFG_HOST_NAME"; CFG_HOST_NAME="$v"
  if [[ -n "$CFG_SSH_PORT" ]]; then
    v="$(norm_port "$CFG_SSH_PORT")" || die "Invalid SSH port: $CFG_SSH_PORT"; CFG_SSH_PORT="$v"
  fi
  v="$(norm_port_list "$CFG_TCP_PORTS")" || die "Invalid TCP port list: $CFG_TCP_PORTS"; CFG_TCP_PORTS="$v"
  v="$(norm_port_list "$CFG_UDP_PORTS")" || die "Invalid UDP port list: $CFG_UDP_PORTS"; CFG_UDP_PORTS="$v"
  v="$(norm_docker_ports "$CFG_DOCKER_PORTS")" || die "Invalid Docker port list: $CFG_DOCKER_PORTS (all, none or ports like 8080,8443)"; CFG_DOCKER_PORTS="$v"
  v="$(norm_cidr_list "$CFG_SSH_ALLOW_FROM")" || die "Invalid SSH source list: $CFG_SSH_ALLOW_FROM"; CFG_SSH_ALLOW_FROM="$v"
  v="$(norm_yesno "$CFG_SSH_RATE_LIMIT")" || die "SSH_RATE_LIMIT must be yes or no"; CFG_SSH_RATE_LIMIT="$v"
  v="$(norm_swap_size "$CFG_SWAP_SIZE")" || die "Invalid swap size: $CFG_SWAP_SIZE (auto or 256..1048576 MiB)"; CFG_SWAP_SIZE="$v"
  v="$(norm_auto_update "$CFG_AUTO_UPDATE")" || die "AUTO_UPDATE must be security or all"; CFG_AUTO_UPDATE="$v"
  v="$(norm_auto_reboot "$CFG_AUTO_REBOOT")" || die "AUTO_REBOOT must be off or HH:MM"; CFG_AUTO_REBOOT="$v"
  case "${CFG_LIVE_RESTORE,,}" in
    ""|keep|unchanged) CFG_LIVE_RESTORE="" ;;
    *) v="$(norm_yesno "$CFG_LIVE_RESTORE")" || die "LIVE_RESTORE must be yes, no or keep"; CFG_LIVE_RESTORE="$v" ;;
  esac
  local k
  for k in "${ROOT_KEYS_TO_ADD[@]}"; do
    valid_pubkey_line "$k" || die "--root-key is not a valid SSH public key: ${k:0:40}..."
  done
}

save_state() {
  local tmp k m val
  declare -A ok_mod=()
  for m in "${MODULE_ORDER[@]}"; do
    [[ "${STATUS[$m]:-}" == "changed" || "${STATUS[$m]:-}" == "ok" ]] && ok_mod[$m]=1
  done
  tmp="$(mktemp)"
  {
    echo "# Settings saved by server-init.sh; used as defaults on the next run. May be edited by hand."
    for k in "${SETTING_KEYS[@]}"; do
      m="${KEY_MODULE[$k]}"
      if [[ -n "${ok_mod[$m]:-}" ]]; then
        val="$(get_setting "$k")"
      elif [[ -v "STATE_ORIG[$k]" ]]; then
        val="${STATE_ORIG[$k]}"
      else
        continue
      fi
      printf '%s="%s"\n' "$k" "$val"
    done
  } > "$tmp"
  if [[ ! -f "$STATE_FILE" ]] || ! cmp -s "$tmp" "$STATE_FILE"; then
    install -m 600 -o root -g root "$tmp" "$STATE_FILE"
  fi
  rm -f -- "$tmp"
}

# ----------------------------------------------------------------------------
# Command-line parsing
# ----------------------------------------------------------------------------
parse_args() {
  local opt val has_val
  while (( $# )); do
    opt="$1"; val=""; has_val=0
    if [[ "$opt" == --*=* ]]; then
      val="${opt#*=}"; opt="${opt%%=*}"; has_val=1
    fi
    case "$opt" in
      --only|--skip|--config|--timezone|--locale|--hostname|--ssh-port|--tcp-ports|--udp-ports|--docker-ports|\
      --ssh-allow-from|--ssh-rate-limit|--swap-size|--swap-size-mib|--auto-update|--auto-reboot|--root-key|--live-restore)
        if (( ! has_val )); then
          [[ $# -ge 2 ]] || die "$opt requires an argument"
          val="$2"; shift
        fi
        ;;
      *)
        (( ! has_val )) || die "$opt does not take an argument"
        ;;
    esac
    case "$opt" in
      -a|--all) RUN_ALL=1 ;;
      --only) ONLY_LIST+="${ONLY_LIST:+,}$val" ;;
      --skip) SKIP_LIST+="${SKIP_LIST:+,}$val" ;;
      -y|--yes) ASSUME_YES=1 ;;
      --check|--dry-run) CHECK_MODE=1 ;;
      --config) CONFIG_FILE="$val" ;;
      --timezone) CLI_KV[TIMEZONE]="$val" ;;
      --locale) CLI_KV[LOCALE]="$val" ;;
      --hostname) CLI_KV[HOST_NAME]="$val" ;;
      --ssh-port) CLI_KV[SSH_PORT]="$val" ;;
      --tcp-ports) CLI_KV[TCP_PORTS]="$val" ;;
      --udp-ports) CLI_KV[UDP_PORTS]="$val" ;;
      --docker-ports) CLI_KV[DOCKER_PORTS]="$val" ;;
      --ssh-allow-from) CLI_KV[SSH_ALLOW_FROM]="$val" ;;
      --ssh-rate-limit) CLI_KV[SSH_RATE_LIMIT]="$val" ;;
      --swap-size|--swap-size-mib) CLI_KV[SWAP_SIZE]="$val" ;;
      --auto-update) CLI_KV[AUTO_UPDATE]="$val" ;;
      --auto-reboot) CLI_KV[AUTO_REBOOT]="$val" ;;
      --live-restore) CLI_KV[LIVE_RESTORE]="$val" ;;
      --root-key) ROOT_KEYS_TO_ADD+=("$val") ;;
      --allow-empty-root-key) ALLOW_EMPTY_ROOT_KEY=1 ;;
      --close-old-ssh-port) CLOSE_OLD_SSH_PORT=1 ;;
      # Options of the old debian-init-server.sh, kept for compatibility
      --swap-only) ONLY_LIST+="${ONLY_LIST:+,}swap" ;;
      --ssh-only) ONLY_LIST+="${ONLY_LIST:+,}ssh" ;;
      --skip-swap) SKIP_LIST+="${SKIP_LIST:+,}swap" ;;
      --list-modules) list_modules; exit 0 ;;
      -h|--help) usage; exit 0 ;;
      -V|--version) echo "server-init.sh $SCRIPT_VERSION"; exit 0 ;;
      *) die "Unknown option: $1 (see --help)" ;;
    esac
    shift
  done
  if [[ -n "$ONLY_LIST" ]] && (( RUN_ALL )); then
    die "--all and --only cannot be combined"
  fi
  # Validate module names early
  [[ -z "$ONLY_LIST" ]] || parse_module_list "$ONLY_LIST" >/dev/null
  [[ -z "$SKIP_LIST" ]] || parse_module_list "$SKIP_LIST" >/dev/null
  return 0
}

parse_module_list() {
  local list="${1//,/ }" m out=""
  for m in $list; do
    [[ -n "${MODULE_TITLE[$m]:-}" ]] || die "Unknown module: $m (valid: ${MODULE_ORDER[*]})"
    out+="$m "
  done
  printf '%s' "$out"
}

# ----------------------------------------------------------------------------
# Environment detection
# ----------------------------------------------------------------------------
ensure_root() {
  [[ "$(id -u)" -eq 0 ]] || die "Run as root (e.g. sudo $SELF)"
}

detect_os() {
  [[ -r /etc/os-release ]] || die "/etc/os-release not found; cannot identify the system."
  local ID="" VERSION_ID="" PRETTY_NAME=""
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="$ID"; OS_VERSION="${VERSION_ID:-}"; OS_PRETTY="${PRETTY_NAME:-$ID}"
  local supported=0
  case "$OS_ID" in
    debian) [[ "${OS_VERSION%%.*}" == "12" || "${OS_VERSION%%.*}" == "13" ]] && supported=1 ;;
    ubuntu) [[ "$OS_VERSION" == "22.04" || "$OS_VERSION" == "24.04" || "$OS_VERSION" == "26.04" ]] && supported=1 ;;
  esac
  if (( ! supported )); then
    printf '%sERROR:%s Unsupported system: %s (ID=%s, VERSION_ID=%s)\n' "$C_RED" "$C_RST" "$OS_PRETTY" "$OS_ID" "${OS_VERSION:-none}" >&2
    printf '       Supported: Debian 12/13, Ubuntu 22.04/24.04/26.04 LTS\n' >&2
    exit 1
  fi
}

detect_env() {
  [[ -d /run/systemd/system ]] || die "systemd is required as the init system."
  command -v apt-get >/dev/null || die "apt-get not found."
  VIRT_DESC="$(systemd-detect-virt 2>/dev/null || true)"
  VIRT_DESC="${VIRT_DESC:-none}"
  if systemd-detect-virt --container --quiet 2>/dev/null; then IN_CONTAINER=1; fi
  if ( : </dev/tty ) 2>/dev/null; then HAVE_TTY=1; fi
}

in_container() { (( IN_CONTAINER == 1 )); }

acquire_lock() {
  mkdir -p "$(dirname "$LOCK_FILE")"
  exec 7>"$LOCK_FILE"
  flock -n 7 || die "Another server-init.sh is already running."
}

# ----------------------------------------------------------------------------
# Common helpers
# ----------------------------------------------------------------------------
apt_get() { apt-get -o DPkg::Lock::Timeout=600 "$@"; }

apt_update_once() {
  [[ -f "$RUN_DIR/apt-updated" ]] && return 0
  log "Updating package index (apt-get update)"
  apt_get update -q || fail "apt-get update failed; check the network and APT sources."
  : > "$RUN_DIR/apt-updated"
}

pkg_installed() {
  dpkg-query -W -f='${Status}\n' "$1" 2>/dev/null | grep -q '^install ok installed$'
}

pkg_install() {
  local missing=() p
  for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
  (( ${#missing[@]} )) || return 0
  apt_update_once
  log "Installing packages: ${missing[*]}"
  apt_get install -y -q --no-install-recommends \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${missing[@]}" \
    || fail "Package installation failed: ${missing[*]}"
  mark_changed
}

service_exists() {
  systemctl list-unit-files "$1.service" --no-legend --no-pager 2>/dev/null | grep -q .
}

# Copy a file to this run's backup directory before its first modification
backup_file() {
  local f="$1" dst
  [[ -e "$f" || -L "$f" ]] || return 0
  dst="${BACKUP_DIR}${f}"
  [[ -e "$dst" || -L "$dst" ]] && return 0
  ( umask 077; mkdir -p "$(dirname "$dst")" )
  cp -a -- "$f" "$dst"
}

# Write only if the content differs; returns 0 when written, 1 when unchanged
write_if_changed() {
  local src="$1" dst="$2" mode="${3:-644}"
  if [[ -f "$dst" ]] && cmp -s "$src" "$dst"; then
    chmod "$mode" "$dst"
    return 1
  fi
  mkdir -p "$(dirname "$dst")"
  backup_file "$dst"
  install -m "$mode" -o root -g root "$src" "$dst" || fail "Cannot write $dst"
  mark_changed
  return 0
}

# Write standard input to a file: write_content DST MODE <<EOF
write_content() {
  local dst="$1" mode="${2:-644}" tmp rc=0
  tmp="$(mktemp)"
  cat > "$tmp"
  write_if_changed "$tmp" "$dst" "$mode" || rc=1
  rm -f -- "$tmp"
  return "$rc"
}

# Remove configuration created by the old debian-init-server.sh that a new file replaces
remove_legacy_file() {
  local f="$1"
  if [[ -f "$f" ]] && grep -qF "$LEGACY_MARK" "$f"; then
    backup_file "$f"
    rm -f -- "$f"
    mark_changed
    log "Removed $f created by the old script"
    return 0
  fi
  return 1
}

trim_spaces() {
  local s="$1"
  s="${s//$'\t'/ }"; s="${s//$'\r'/ }"; s="${s//$'\n'/ }"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  while [[ "$s" == *"  "* ]]; do s="${s//  / }"; done
  printf '%s' "$s"
}

primary_ip() {
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "${ip:-<server-ip>}"
}

# Comment out keys in a config file that conflict with this script. $1=file $2=ssh|sysctl
comment_managed_keys() {
  local file="$1" kind="$2" tmp line key changed=0
  [[ -f "$file" ]] || return 1
  tmp="$(mktemp)"
  while IFS= read -r line || [[ -n "$line" ]]; do
    key=""
    if [[ ! "$line" =~ ^[[:space:]]*(#|$) ]]; then
      if [[ "$kind" == ssh ]]; then
        [[ "$line" =~ ^[[:space:]]*([A-Za-z][A-Za-z0-9]*)([[:space:]]|=) ]] && key="${BASH_REMATCH[1]}"
        [[ -n "$key" ]] && ! is_managed_ssh_key "$key" && key=""
      else
        [[ "$line" =~ ^[[:space:]]*-?([A-Za-z0-9_./-]+)[[:space:]]*= ]] && key="${BASH_REMATCH[1]//\//.}"
        [[ -n "$key" ]] && ! is_managed_sysctl_key "$key" && key=""
      fi
    fi
    if [[ -n "$key" ]]; then
      printf '# [server-init] %s\n' "$line" >> "$tmp"
      changed=1
    else
      printf '%s\n' "$line" >> "$tmp"
    fi
  done < "$file"
  if (( changed )); then
    local mode
    mode="$(stat -c '%a' "$file")"
    backup_file "$file"
    install -m "$mode" "$tmp" "$file" || { rm -f -- "$tmp"; fail "Cannot update $file"; }
    rm -f -- "$tmp"
    mark_changed
    log "Commented out settings in $file that conflict with this script"
    return 0
  fi
  rm -f -- "$tmp"
  return 1
}

# ----------------------------------------------------------------------------
# root public keys
# ----------------------------------------------------------------------------
# Cloud images (Ubuntu/Debian cloud-init) put a restricted line in root's authorized_keys with
# command="echo 'Please login as the user ...'": a key seems present, but login is impossible.
# Only lines of this kind are commented out.
key_line_restricted() {
  [[ "$1" == *command=* && "$1" == *"Please login as the user"* ]]
}

# Forced-command keys with command= (e.g. borg/rsync backup keys): kept, but not counted as login keys
key_line_forced_command() {
  [[ ! "$1" =~ ^(ssh-|ecdsa-|sk-) ]] && [[ "$1" == *command=* ]]
}

usable_key_lines() {
  local f="$1" line
  [[ -f "$f" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    key_line_restricted "$line" && continue
    key_line_forced_command "$line" && continue
    valid_pubkey_line "$line" && printf '%s\n' "$line"
  done < "$f"
  return 0
}

restricted_key_count() {
  local f="$1" line n=0
  [[ -f "$f" ]] || { echo 0; return 0; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    key_line_restricted "$line" && n=$((n + 1))
  done < "$f"
  echo "$n"
}

key_blob() {
  awk '{for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {print $(i + 1); exit}}' <<< "$1"
}

user_home() { getent passwd "$1" | cut -d: -f6; }

ensure_root_key_safety() {
  local n
  n="$(usable_key_lines /root/.ssh/authorized_keys | wc -l)"
  if (( n == 0 )) && (( ALLOW_EMPTY_ROOT_KEY == 0 )); then
    fail "root has no usable SSH public key; continuing would lock you out. Add one with --root-key, or use --allow-empty-root-key (console access only)."
  fi
}

apply_root_keys() {
  local ak=/root/.ssh/authorized_keys tmp line blob existing="" added=0 disabled=0
  local -a candidates=("${ROOT_KEYS_TO_ADD[@]}")
  if [[ -n "$ROOT_COPY_FROM" ]]; then
    mapfile -t -O "${#candidates[@]}" candidates < <(usable_key_lines "$(user_home "$ROOT_COPY_FROM")/.ssh/authorized_keys")
  fi
  (( ${#candidates[@]} > 0 || ROOT_RESTRICTED > 0 )) || return 0

  install -d -m 700 -o root -g root /root/.ssh
  [[ -f "$ak" ]] || install -m 600 -o root -g root /dev/null "$ak"
  backup_file "$ak"
  while IFS= read -r line; do
    existing+=" $(key_blob "$line") "
  done < <(usable_key_lines "$ak")

  tmp="$(mktemp)"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ ! "$line" =~ ^[[:space:]]*# ]] && key_line_restricted "$line"; then
      printf '# [disabled by server-init: cloud-image "please log in as another user" restriction] %s\n' "$line" >> "$tmp"
      disabled=$((disabled + 1))
    else
      printf '%s\n' "$line" >> "$tmp"
    fi
  done < "$ak"
  for line in "${candidates[@]}"; do
    blob="$(key_blob "$line")"
    [[ -n "$blob" && "$existing" != *" $blob "* ]] || continue
    printf '%s\n' "$line" >> "$tmp"
    existing+=" $blob "
    added=$((added + 1))
  done
  if ! cmp -s "$tmp" "$ak"; then
    install -m 600 -o root -g root "$tmp" "$ak"
    if (( added )); then
      log "Added $added public key(s) for root${ROOT_COPY_FROM:+ (copied from user $ROOT_COPY_FROM)}"
      : > "$RUN_DIR/rootkeys-changed"
    fi
    (( disabled )) && log "Commented out $disabled cloud-image line(s) that blocked root login"
  fi
  rm -f -- "$tmp"
  ensure_root_key_safety
}

# ----------------------------------------------------------------------------
# SSH helpers
# ----------------------------------------------------------------------------
SSH_DROPIN="/etc/ssh/sshd_config.d/zz-server-init-hardening.conf"
LEGACY_SSH_DROPIN="/etc/ssh/sshd_config.d/zz-root-only-hardening.conf"

sshd_dump() {
  install -d -m 755 /run/sshd 2>/dev/null || true
  sshd -T -C user=root -C host=localhost -C addr=127.0.0.1 2>/dev/null
}

# Comma-separated port set: deduplicated and sorted (not merged into ranges)
port_set() { tr ', ' '\n\n' <<< "$*" | grep -E '^[0-9]+$' | sort -un | paste -sd, - || true; }

# Port set $1 minus $2
port_set_minus() {
  local p out=""
  for p in ${1//,/ }; do [[ ",$2," == *",$p,"* ]] || out+="${out:+,}$p"; done
  printf '%s' "$out"
}

# Ports SSH actually uses: ports from sshd -T + ports currently listening
# (with Ubuntu socket activation, ssh.socket may override the port with ListenStream)
sshd_current_ports() {
  command -v sshd >/dev/null 2>&1 || return 0
  local cfg live=""
  cfg="$(sshd_dump | awk '$1 == "port" {print $2}' | paste -sd, - || true)"
  if ssh_socket_mode; then
    live="$(systemctl show -p Listen --value ssh.socket 2>/dev/null | grep -oE ':[0-9]+ ' | tr -d ': ' | paste -sd, - || true)"
  elif command -v ss >/dev/null 2>&1; then
    live="$(ss -Hltnp 2>/dev/null | awk '/"sshd"/ {n = split($4, a, ":"); print a[n]}' | paste -sd, - || true)"
  fi
  port_set "$cfg,$live"
}

is_managed_ssh_key() {
  case "${1,,}" in
    port|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|\
    permitrootlogin|pubkeyauthentication|usepam|x11forwarding) return 0 ;;
  esac
  return 1
}

render_ssh_dropin() {
  cat <<EOF
# $MANAGED_MARK
# Generated by the script; rerunning overwrites it. To change the port: server-init.sh --only firewall,ssh --ssh-port N
# During a port change both old and new ports listen; close the old one with --close-old-ssh-port once the new one works.
$(for p in ${SSH_LISTEN_PORTS//,/ }; do echo "Port $p"; done)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
UsePAM yes
X11Forwarding no
EOF
}

# Prints a "key expected-value" list
ssh_expected() {
  cat <<EOF
port $SSH_LISTEN_PORTS
passwordauthentication no
kbdinteractiveauthentication no
permitrootlogin prohibit-password
pubkeyauthentication yes
usepam yes
x11forwarding no
EOF
}

# Compare sshd's effective values; print mismatches, return 0 when everything matches
ssh_effective_mismatches() {
  local dump key want got bad=0
  dump="$(sshd_dump)" || { echo "sshd -T failed"; return 1; }
  while read -r key want; do
    got="$(awk -v k="$key" '$1 == k {sub(/^[^ ]+ /, ""); print}' <<< "$dump" | paste -sd, -)"
    got="$(trim_spaces "${got,,}")"
    [[ "$key" == port ]] && got="$(port_set "$got")"
    [[ "$key" == permitrootlogin && "$got" == without-password ]] && got=prohibit-password
    if [[ "$got" != "$want" ]]; then
      echo "$key: expected '$want', got '${got:-<none>}'"
      bad=1
    fi
  done < <(ssh_expected)
  # A port hard-coded in ListenAddress overrides Port
  got="$(port_set "$(awk '$1 == "listenaddress" {n = split($2, a, ":"); print a[n]}' <<< "$dump")")"
  if [[ -n "$got" && "$got" != "$SSH_LISTEN_PORTS" ]]; then
    echo "listenaddress ports are $got, not the target ports $SSH_LISTEN_PORTS (check ListenAddress)"
    bad=1
  fi
  return "$bad"
}

# Print sshd settings that would stop root from logging in with a key (one per line); no output = root can log in.
# With $1=1, ignore PermitRootLogin / PubkeyAuthentication, which the ssh module fixes
root_login_blockers() {
  local ignore_fixable="${1:-0}" dump v pat ok_allow groups
  command -v sshd >/dev/null 2>&1 || { echo "sshd is not installed"; return 0; }
  dump="$(sshd_dump)" || { echo "sshd -T failed; cannot confirm that root can log in"; return 0; }
  sshv() { awk -v k="$1" '$1 == k {sub(/^[^ ]+ ?/, ""); print}' <<< "$dump"; }
  if [[ "$ignore_fixable" != 1 ]]; then
    v="$(sshv permitrootlogin)"
    [[ "$v" =~ ^(yes|prohibit-password|without-password)$ ]] || echo "PermitRootLogin is ${v:-<none>}"
    v="$(sshv pubkeyauthentication)"
    [[ "$v" == yes ]] || echo "PubkeyAuthentication is ${v:-<none>}"
  fi
  groups="$(id -Gn root 2>/dev/null || echo root)"
  # shellcheck disable=SC2254,SC2194
  matches_root() { case root in ${1%%@*}) return 0 ;; esac; return 1; }
  # shellcheck disable=SC2254
  matches_group() { local gg; for gg in $groups; do case "$gg" in $1) return 0 ;; esac; done; return 1; }
  set -f
  v="$(sshv allowusers | tr '\n' ' ')"
  if [[ -n "${v// /}" ]]; then
    ok_allow=0
    for pat in $v; do matches_root "$pat" && ok_allow=1; done
    (( ok_allow )) || echo "AllowUsers does not include root ($v)"
  fi
  for pat in $(sshv denyusers); do if matches_root "$pat"; then echo "DenyUsers matches root ($pat)"; fi; done
  v="$(sshv allowgroups | tr '\n' ' ')"
  if [[ -n "${v// /}" ]]; then
    ok_allow=0
    for pat in $v; do matches_group "$pat" && ok_allow=1; done
    (( ok_allow )) || echo "AllowGroups does not include any group of root ($v)"
  fi
  for pat in $(sshv denygroups); do if matches_group "$pat"; then echo "DenyGroups matches a group of root ($pat)"; fi; done
  v="$(sshv authenticationmethods)"
  if [[ -n "$v" && "$v" != any ]]; then
    ok_allow=0
    for pat in $v; do [[ "$pat" == publickey ]] && ok_allow=1; done
    (( ok_allow )) || echo "AuthenticationMethods is $v (key-only login not possible)"
  fi
  set +f
  return 0
}

ssh_service_name() {
  if service_exists ssh; then echo ssh
  elif service_exists sshd; then echo sshd
  fi
}

# Ubuntu 22.10+ uses ssh.socket activation by default; systemd listens on the port
ssh_socket_mode() {
  systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null
}

wait_port_listening() {
  local port="$1" i
  command -v ss >/dev/null 2>&1 || { warn "ss not found; skipping the listening-port check"; return 0; }
  for i in 1 2 3 4 5 6 7 8 9 10; do
    ss -Hltn "( sport = :$port )" 2>/dev/null | grep -q . && return 0
    sleep 1
  done
  return 1
}

# ----------------------------------------------------------------------------
# Users
# ----------------------------------------------------------------------------
list_target_users() {
  local uid_min uid_max
  uid_min="$(awk '$1 == "UID_MIN" {print $2}' /etc/login.defs 2>/dev/null)"
  uid_max="$(awk '$1 == "UID_MAX" {print $2}' /etc/login.defs 2>/dev/null)"
  [[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
  [[ "$uid_max" =~ ^[0-9]+$ ]] || uid_max=60000
  # Only regular users in UID_MIN..UID_MAX: nobody, snap_daemon and other system accounts are outside this range
  awk -F: -v min="$uid_min" -v max="$uid_max" \
    '$3 >= min && $3 <= max && $1 != "root" && $1 != "nobody" {print $1}' /etc/passwd
}

# Users owning the session that runs this script (walks the parent chain: sudo, su and sudo -i are all detected)
detect_session_users() {
  local pid=$$ uid ppid name
  declare -A seen=()
  SESSION_USERS=()
  while [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 1 )); do
    uid="$(awk '/^Uid:/ {print $2; exit}' "/proc/$pid/status" 2>/dev/null)" || break
    ppid="$(awk '/^PPid:/ {print $2; exit}' "/proc/$pid/status" 2>/dev/null)" || break
    if [[ -n "$uid" && "$uid" != 0 && -z "${seen[$uid]:-}" ]]; then
      seen[$uid]=1
      name="$(getent passwd "$uid" | cut -d: -f1)"
      [[ -n "$name" ]] && SESSION_USERS+=("$name")
    fi
    pid="$ppid"
  done
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root && -z "${seen[$(id -u "$SUDO_USER" 2>/dev/null || echo x)]:-}" ]]; then
    SESSION_USERS+=("$SUDO_USER")
  fi
  return 0
}

is_session_user() {
  local u
  for u in "${SESSION_USERS[@]}"; do [[ "$u" == "$1" ]] && return 0; done
  return 1
}

# ----------------------------------------------------------------------------
# Firewall helpers
# ----------------------------------------------------------------------------
NFT_KEEP_DROPIN="/etc/systemd/system/nftables.service.d/keep-docker.conf"

ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; }

FW_CONFLICT_PKGS=()
detect_fw_conflicts() {
  local p state
  FW_CONFLICTS=()
  FW_CONFLICT_PKGS=()
  for p in ufw firewalld iptables-persistent netfilter-persistent; do
    pkg_installed "$p" || continue
    # Already handled earlier by masking (purging would have removed other packages)
    case "$p" in
      ufw|firewalld|netfilter-persistent)
        svc_masked "$p" && ! systemctl is-active --quiet "$p" 2>/dev/null && continue ;;
      iptables-persistent)
        svc_masked netfilter-persistent && continue ;;
    esac
    FW_CONFLICT_PKGS+=("$p")
    state="installed"
    case "$p" in
      ufw) ufw_active && state="active" ;;
      firewalld) systemctl is-active --quiet firewalld 2>/dev/null && state="active" ;;
      netfilter-persistent) systemctl is-enabled --quiet netfilter-persistent 2>/dev/null && state="loads rules at boot" ;;
    esac
    FW_CONFLICTS+=("$p ($state)")
  done
}

# Rules that old tools (iptables-persistent, Oracle Cloud images, ufw leftovers, ...) loaded into the INPUT chain
# of the iptables filter table stay active after the package is removed and block newly opened ports (including a new SSH port).
# Rules of Docker, Kubernetes, fail2ban and similar are excluded. Prints "command|rule".
IPT_SKIP_RE='(DOCKER|KUBE-|cali-|CILIUM|f2b-)'
ipt_cmds() {
  local c
  for c in iptables-nft ip6tables-nft; do command -v "$c" >/dev/null 2>&1 && echo "$c"; done
  if ! command -v iptables-nft >/dev/null 2>&1; then
    for c in iptables ip6tables; do command -v "$c" >/dev/null 2>&1 && echo "$c"; done
  fi
  # Only check legacy tables when already loaded, to avoid loading the old kernel modules for nothing
  # Files under /proc always report size 0, so -s cannot be used; read the content instead
  [[ -n "$(cat /proc/net/ip_tables_names 2>/dev/null)" ]] && command -v iptables-legacy >/dev/null 2>&1 && echo iptables-legacy
  [[ -n "$(cat /proc/net/ip6_tables_names 2>/dev/null)" ]] && command -v ip6tables-legacy >/dev/null 2>&1 && echo ip6tables-legacy
  return 0
}

legacy_input_rules() {
  local c line
  while IFS= read -r c; do
    while IFS= read -r line; do
      case "$line" in
        "-P INPUT ACCEPT") ;;
        "-P INPUT "*) echo "$c|$line" ;;
        "-A INPUT "*) [[ "$line" =~ $IPT_SKIP_RE ]] || echo "$c|$line" ;;
      esac
    done < <("$c" -w 5 -S INPUT 2>/dev/null || true)
  done < <(ipt_cmds)
  return 0
}

clear_legacy_input_rules() {
  local c i n=0 line
  local -a ipt_rules
  while IFS= read -r c; do
    mapfile -t ipt_rules < <("$c" -w 5 -S INPUT 2>/dev/null | grep '^-A INPUT ' || true)
    for (( i = ${#ipt_rules[@]}; i >= 1; i-- )); do
      [[ "${ipt_rules[$((i - 1))]}" =~ $IPT_SKIP_RE ]] && continue
      "$c" -w 5 -D INPUT "$i" || fail "$c cannot delete INPUT rule $i"
      n=$((n + 1))
    done
    line="$("$c" -w 5 -S INPUT 2>/dev/null | grep '^-P INPUT ' || true)"
    if [[ -n "$line" && "$line" != "-P INPUT ACCEPT" ]]; then
      "$c" -w 5 -P INPUT ACCEPT || fail "$c cannot set the INPUT policy to ACCEPT"
      n=$((n + 1))
    fi
  done < <(ipt_cmds)
  if (( n )); then
    mark_changed
    log "Removed $n old iptables INPUT rule(s)/policy (inbound filtering is now done by nftables)"
  fi
  if command -v iptables-save >/dev/null 2>&1 && iptables-save -t filter 2>/dev/null | grep -Eq '^-A FORWARD (.* )?-j (REJECT|DROP)'; then
    warn "The iptables FORWARD chain still has REJECT/DROP rules (e.g. Oracle Cloud images), which may affect containers or forwarding. Check manually: iptables -S FORWARD"
  fi
}

svc_masked() { [[ "$(systemctl is-enabled "$1" 2>/dev/null || true)" == masked ]]; }

nft_conf_is_ours() {
  [[ -f /etc/nftables.conf ]] && grep -qE "$MANAGED_MARK|nftables dual-stack \"host firewall\" template" /etc/nftables.conf
}

render_nft_conf() {
  local ssh_ports="$1" tcp="$2" udp="$3" allow="$4" ratelimit="$5" docker_ports="${6:-}"
  local a allow4="" allow6="" sets="" rules="" docker_rule
  for a in ${allow//,/ }; do
    if [[ "$a" == *:* ]]; then allow6+="${allow6:+, }$a"; else allow4+="${allow4:+, }$a"; fi
  done
  nft_set() {  # name type elements (comma-separated)
    if [[ -n "$3" ]]; then
      printf '  set %s { type %s; flags interval; auto-merge; elements = { %s }; }\n' "$1" "$2" "${3//,/, }"
    else
      printf '  set %s { type %s; flags interval; auto-merge; }\n' "$1" "$2"
    fi
  }
  sets+="$(nft_set ssh_ports inet_service "$ssh_ports")"$'\n'
  sets+="$(nft_set tcp_in_services inet_service "$tcp")"$'\n'
  sets+="$(nft_set udp_in_services inet_service "$udp")"$'\n'
  case "$docker_ports" in
    all)
      docker_rule="    # Docker published ports: all are reachable from outside (DOCKER_PORTS=all)
    ct status dnat accept" ;;
    "")
      docker_rule="    # Docker published ports: none reachable from outside (open some with --docker-ports 8080,8443)" ;;
    *)
      sets+="$(nft_set docker_ports inet_service "$docker_ports")"$'\n'
      docker_rule="    # Docker published ports reachable from outside: host ports in @docker_ports (--docker-ports)
    ct status dnat ct original proto-dst @docker_ports accept" ;;
  esac

  if [[ -n "$allow4$allow6" ]]; then
    rules+="    # 6) SSH: only from the allowed sources"$'\n'
    if [[ -n "$allow4" ]]; then
      sets+="$(nft_set ssh_allow4 ipv4_addr "$allow4")"$'\n'
      rules+="    tcp dport @ssh_ports ct state new ip saddr @ssh_allow4 accept"$'\n'
    fi
    if [[ -n "$allow6" ]]; then
      sets+="$(nft_set ssh_allow6 ipv6_addr "$allow6")"$'\n'
      rules+="    tcp dport @ssh_ports ct state new ip6 saddr @ssh_allow6 accept"$'\n'
    fi
  elif [[ "$ratelimit" == yes ]]; then
    sets+='  set ssh_flood4     { type ipv4_addr; flags dynamic,timeout; timeout 30s; size 65535; }'$'\n'
    sets+='  set ssh_blackhole4 { type ipv4_addr; flags dynamic,timeout; timeout 5m;  size 65535; }'$'\n'
    sets+='  set ssh_flood6     { type ipv6_addr; flags dynamic,timeout; timeout 30s; size 65535; }'$'\n'
    sets+='  set ssh_blackhole6 { type ipv6_addr; flags dynamic,timeout; timeout 5m;  size 65535; }'$'\n'
    rules+='    # 6) SSH: open to all sources; >15 new connections/minute from one source (burst 15) bans it for 5 minutes
    ip  saddr @ssh_blackhole4 tcp dport @ssh_ports drop
    ip6 saddr @ssh_blackhole6 tcp dport @ssh_ports drop
    meta nfproto ipv4 tcp dport @ssh_ports ct state new tcp flags syn \
      add @ssh_flood4     { ip  saddr limit rate over 15/minute burst 15 packets } \
      add @ssh_blackhole4 { ip  saddr timeout 5m } \
      drop
    meta nfproto ipv6 tcp dport @ssh_ports ct state new tcp flags syn \
      add @ssh_flood6     { ip6 saddr limit rate over 15/minute burst 15 packets } \
      add @ssh_blackhole6 { ip6 saddr timeout 5m } \
      drop
    tcp dport @ssh_ports ct state new accept'$'\n'
  else
    rules+="    # 6) SSH: open to all sources (no rate limit)"$'\n'
    rules+="    tcp dport @ssh_ports ct state new accept"$'\n'
  fi

  cat <<EOF
#!/usr/sbin/nft -f
# $MANAGED_MARK
# Generated by the script from /etc/server-init.conf; rerunning overwrites this file.
# To change the open ports: server-init.sh --only firewall --tcp-ports 80,443,8080
#
# - Inbound and forwarded traffic dropped by default, outbound allowed; ICMPv6 needed by IPv6 (NDP/PMTU) kept
# - Only the inet filter table is replaced (no flush ruleset), so Docker's own tables are untouched;
#   the systemd drop-in nftables.service.d/keep-docker.conf makes stopping the service delete only this table too
# - Ports published by Docker bypass the input chain; the forward chain decides which are reachable from outside.
#   Publish ports meant for this host only as 127.0.0.1:PORT

table inet filter
delete table inet filter

table inet filter {
${sets}
  chain input {
    type filter hook input priority 0; policy drop;

    # 0) loopback
    iif "lo" accept

    # 1) connection tracking (most packets belong to established connections: match them first)
    ct state { established, related } accept
    ct state invalid drop

    # 2) drop spoofed loopback addresses
    ip saddr 127.0.0.0/8 drop
    ip6 saddr ::1 drop

    # 3) ICMPv4: PMTU and diagnostics; rate-limited ping
    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
    ip protocol icmp icmp type echo-request limit rate 50/second burst 200 packets accept
    ip protocol icmp icmp type echo-reply accept

    # 4) ICMPv6: errors and PMTU, rate-limited ping, NDP/MLD (hop limit checked)
    #    meta l4proto is used because MLD packets carry a hop-by-hop header that ip6 nexthdr would not match
    meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
    meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 50/second burst 200 packets accept
    meta l4proto ipv6-icmp icmpv6 type echo-reply accept
    meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
    meta l4proto ipv6-icmp icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } ip6 hoplimit 1 accept

    # 5) DHCP clients (v4 and v6)
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 ip6 saddr fe80::/10 accept

${rules}
    # 7) public TCP / UDP services
    tcp dport @tcp_in_services ct state new accept
    udp dport @udp_in_services accept

    # Containers reaching services on this host itself (not published ports) are dropped as well. If needed, e.g.:
    # iifname { "docker0", "br-*" } tcp dport 5432 accept

    # 8) log and drop everything else
    limit rate 10/second burst 50 packets log prefix "nft drop input: " flags all counter drop
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state { established, related } accept
    ct state invalid drop

${docker_rule}

    # Containers may connect out and to each other (default bridge and Compose networks);
    # isolation between Docker networks is left to Docker itself
    iifname "docker0" accept
    iifname "br-*" accept

    # VMs and VPNs (rules for interfaces that do not exist have no effect)
    iifname "virbr*" accept
    iifname "vnet*" accept
    iifname "lxdbr*" accept
    iifname "wg*" accept
    iifname "tailscale*" accept
    iifname "tun*" accept

    limit rate 10/second burst 50 packets log prefix "nft drop fwd: " flags all counter drop
  }

  chain output {
    type filter hook output priority 0; policy accept;
  }
}
EOF
}

render_nft_keep_dropin() {
  cat <<EOF
# $MANAGED_MARK
# Debian/Ubuntu's nftables.service runs flush ruleset on stop, which deletes Docker's rules too.
# Here stopping deletes only this host's firewall table.
[Service]
ExecStop=
ExecStop=-/usr/sbin/nft delete table inet filter
EOF
}

# Host ports currently published by running containers and reachable from outside
# (bindings to 127.0.0.1 / ::1 are skipped). Prints a normalized port list.
docker_published_ports() {
  command -v docker >/dev/null 2>&1 || return 0
  systemctl is-active --quiet docker 2>/dev/null || return 0
  local list
  list="$(timeout 10 docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' \
    | sed -nE 's/^[[:space:]]*(.*):([0-9]+(-[0-9]+)?)->.*/\1 \2/p' \
    | awk '$1 !~ /^(127\.|\[::1\])/ {print $2}' | paste -sd, - || true)"
  norm_port_list "$list" 2>/dev/null || true
}

# Ports in $1 not covered by the DOCKER_PORTS setting $2
docker_ports_uncovered() {
  local p a b out="" lo hi covered r
  [[ "$2" == all ]] && return 0
  for p in ${1//,/ }; do
    if [[ "$p" == *-* ]]; then a="${p%-*}"; b="${p#*-}"; else a="$p"; b="$p"; fi
    covered=0
    for r in ${2//,/ }; do
      if [[ "$r" == *-* ]]; then lo="${r%-*}"; hi="${r#*-}"; else lo="$r"; hi="$r"; fi
      (( a >= lo && b <= hi )) && covered=1
    done
    (( covered )) || out+="${out:+,}$p"
  done
  printf '%s' "$out"
}

docker_is_running() { command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; }
docker_rules_present() { nft list chain ip nat DOCKER >/dev/null 2>&1 || nft list table ip docker-bridges >/dev/null 2>&1; }

# ----------------------------------------------------------------------------
# Automatic update helpers
# ----------------------------------------------------------------------------
UU_PERIODIC="/etc/apt/apt.conf.d/20auto-upgrades"
UU_DROPIN="/etc/apt/apt.conf.d/52server-init-unattended-upgrades"
NR_DROPIN="/etc/needrestart/conf.d/50-server-init.conf"

render_uu_periodic() {
  cat <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
}

render_uu_dropin() {
  echo "// $MANAGED_MARK"
  if [[ "$CFG_AUTO_UPDATE" == all ]]; then
    cat <<'EOF'
// Update automatically from every configured APT source (including third-party ones such as nginx.org and Docker);
// appended to the Origins-Pattern list of 50unattended-upgrades.
Unattended-Upgrade::Origins-Pattern {
        "origin=*";
};

EOF
  else
    cat <<'EOF'
// Update scope: distribution default (50unattended-upgrades, mainly official security updates).

EOF
  fi
  cat <<'EOF'
// Upgrade packages with locally modified config files, keeping the local version
// (otherwise unattended-upgrades skips those packages). The new default is saved as *.dpkg-dist.
Dpkg::Options {
        "--force-confdef";
        "--force-confold";
};

EOF
  if [[ "$CFG_AUTO_REBOOT" != off ]]; then
    printf 'Unattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$CFG_AUTO_REBOOT"
  else
    printf 'Unattended-Upgrade::Automatic-Reboot "false";\n'
  fi
}

render_nr_dropin() {
  cat <<EOF
# $MANAGED_MARK
EOF
  cat <<'EOF'
# After package updates, restart services still running outdated programs or libraries (also unattended).
# needrestart's own exclusions still apply: docker, dbus, systemd-logind, networking, getty etc. are only listed.
$nrconf{restart} = 'a';
# For a new kernel, only report it without waiting for a keypress, so scripted/unattended runs never block. A reboot is still needed.
$nrconf{kernelhints} = -1;
EOF
}

# ----------------------------------------------------------------------------
# BBR helpers
# ----------------------------------------------------------------------------
SYSCTL_TARGET="/etc/sysctl.d/99-server-init-network.conf"
LEGACY_SYSCTL="/etc/sysctl.d/99-bbr-tuning.conf"

is_managed_sysctl_key() {
  case "${1,,}" in
    net.core.default_qdisc|net.ipv4.tcp_congestion_control|net.core.rmem_max|net.core.wmem_max|\
    net.ipv4.tcp_rmem|net.ipv4.tcp_wmem|net.core.somaxconn|net.ipv4.tcp_max_syn_backlog|\
    net.ipv4.udp_rmem_min|net.ipv4.udp_wmem_min|net.ipv6.udp_rmem_min|net.ipv6.udp_wmem_min) return 0 ;;
  esac
  return 1
}

# Prints a "key=value" list (buffers sized by RAM)
bbr_desired() {
  local mem_kb max_buf backlog
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  if (( mem_kb < 524288 )); then max_buf=8388608; backlog=4096
  elif (( mem_kb < 1048576 )); then max_buf=16777216; backlog=8192
  elif (( mem_kb < 2097152 )); then max_buf=33554432; backlog=8192
  else max_buf=67108864; backlog=16384
  fi
  cat <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=$max_buf
net.core.wmem_max=$max_buf
net.ipv4.tcp_rmem=4096 87380 $max_buf
net.ipv4.tcp_wmem=4096 65536 $max_buf
net.core.somaxconn=$backlog
net.ipv4.tcp_max_syn_backlog=$backlog
net.ipv4.udp_rmem_min=16384
net.ipv4.udp_wmem_min=16384
EOF
  if [[ -e /proc/sys/net/ipv6/udp_rmem_min && -e /proc/sys/net/ipv6/udp_wmem_min ]]; then
    printf 'net.ipv6.udp_rmem_min=16384\nnet.ipv6.udp_wmem_min=16384\n'
  fi
}

bbr_mismatches() {
  local key want got bad=0
  while IFS='=' read -r key want; do
    got="$(trim_spaces "$(sysctl -n "$key" 2>/dev/null || true)")"
    if [[ "$got" != "$(trim_spaces "$want")" ]]; then
      echo "$key: expected '$want', got '${got:-<none>}'"
      bad=1
    fi
  done < <(bbr_desired)
  return "$bad"
}

# ----------------------------------------------------------------------------
# Swap helpers
# ----------------------------------------------------------------------------
# Automatic size (servers without hibernation):
#   RAM <= 2 GiB: 2x, at least 512 MiB; 2–8 GiB: 1x, at least 4 GiB; > 8 GiB: 0.5x, 8–16 GiB
swap_recommended_mib() {
  local mem_kib="$1" ram_mib target_mib
  ram_mib=$(( (mem_kib + 262143) / 262144 * 256 ))
  if (( ram_mib <= 2048 )); then
    target_mib=$(( ram_mib * 2 )); (( target_mib >= 512 )) || target_mib=512
  elif (( ram_mib <= 8192 )); then
    target_mib="$ram_mib"; (( target_mib >= 4096 )) || target_mib=4096
  else
    target_mib=$(( (ram_mib + 1) / 2 ))
    (( target_mib >= 8192 )) || target_mib=8192
    (( target_mib <= 16384 )) || target_mib=16384
  fi
  printf '%s\n' "$(( (target_mib + 255) / 256 * 256 ))"
}

swap_active_mib() {
  local sizes
  sizes="$(LC_ALL=C swapon --show=SIZE --bytes --raw --noheadings 2>/dev/null)" || { echo 0; return 0; }
  awk '{t += $1} END {printf "%d\n", int((t + 1048575) / 1048576)}' <<< "$sizes"
}

# ============================================================================
# Module: swap
# ============================================================================
check_swap() {
  in_container && na "swap inside a container is managed by the host"
  local active fs
  active="$(swap_active_mib)"
  if (( active > 0 )); then ok "swap active: ${active} MiB"; return 0; fi
  fs="$(findmnt --noheadings --raw --output FSTYPE --target / 2>/dev/null || true)"
  if ! awk '$1 !~ /^#/ && $3 == "swap" {f = 1} END {exit !f}' /etc/fstab 2>/dev/null && [[ ! -e /swapfile ]]; then
    case "$fs" in
      ext2|ext3|ext4|xfs) ;;
      *) na "root filesystem is ${fs:-unknown}; automatic swap file creation is not supported (configure manually)" ;;
    esac
  fi
  need "no active swap; /swapfile will be created"
}

report_swap() {
  local recommended_mib="$1" active_mib
  active_mib="$(swap_active_mib)"
  log "Active swap: ${active_mib} MiB; RAM-based recommendation: ${recommended_mib} MiB"
  if (( active_mib < recommended_mib )); then
    log "Note: existing swap is below the recommendation; the script never resizes existing swap."
  fi
  swapon --show=NAME,TYPE,SIZE,USED,PRIO || true
}

persist_swapfile() (
  local swap_file="$1" tmp="" before
  [[ -f /etc/fstab && ! -L /etc/fstab ]] || fail "/etc/fstab is not a regular file; configure swap at boot manually."
  if awk -v p="$swap_file" '$1 == p {f = 1} END {exit !f}' /etc/fstab; then
    awk -v p="$swap_file" '$1 == p && $3 == "swap" {f = 1} END {exit !f}' /etc/fstab \
      || fail "Conflicting /etc/fstab entry for $swap_file; swap is active but not enabled at boot."
    log "$swap_file is already in /etc/fstab; existing options kept."
    return 0
  fi
  trap '[[ -z "$tmp" ]] || rm -f -- "$tmp"' EXIT
  before="$(sha256sum /etc/fstab)"
  tmp="$(mktemp /etc/.fstab.server-init.XXXXXX)"
  cp --preserve=mode,ownership /etc/fstab "$tmp"
  printf '\n%s none swap sw,nofail 0 0\n' "$swap_file" >> "$tmp"
  backup_file /etc/fstab
  [[ "$before" == "$(sha256sum /etc/fstab)" ]] || fail "/etc/fstab changed during setup; swap is active. Rerun to enable it at boot."
  mv -f -- "$tmp" /etc/fstab
  tmp=""
  systemctl daemon-reload || fail "Swap is active and in fstab, but systemctl daemon-reload failed."
  log "Enabled swap at boot in /etc/fstab"
)

mod_swap() (
  # Subshell: the temp-file cleanup trap only applies to this module
  in_container && skip "Container detected: swap must be managed by the host/provider; skipping."
  pkg_install util-linux mount
  local swap_file="/swapfile" staged="" mem_kib recommended_mib active_mib names units label
  local fs_type disk_info disk_bytes free_bytes disk_mib free_mib reserve_mib budget_mib size_mib cmd
  for cmd in swapon mkswap blkid findmnt df dd; do
    command -v "$cmd" >/dev/null || fail "Missing command: $cmd"
  done
  umask 077
  # shellcheck disable=SC2154
  trap 'rc_=$?; [[ -z "$staged" ]] || rm -f -- "$staged"; exit "$rc_"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  mem_kib="$(awk '$1 == "MemTotal:" {print $2}' /proc/meminfo)"
  [[ "$mem_kib" =~ ^[0-9]+$ ]] && (( mem_kib > 0 )) || fail "Cannot determine RAM size."
  recommended_mib="$(swap_recommended_mib "$mem_kib")"
  log "RAM: $(( mem_kib / 1024 )) MiB; automatic swap target: ${recommended_mib} MiB"

  active_mib="$(swap_active_mib)"
  if (( active_mib > 0 )); then
    names="$(swapon --show=NAME --raw --noheadings)"
    # If an earlier run stopped right after activating our file, add the fstab entry now
    if grep -Fxq -- "$swap_file" <<< "$names" && [[ -f "$swap_file" && ! -L "$swap_file" ]]; then
      label="$(blkid -p -s LABEL -o value -- "$swap_file" 2>/dev/null || true)"
      if [[ "$label" == "server-init" || "$label" == "debian-init" ]]; then
        persist_swapfile "$swap_file"
      fi
    fi
    log "Existing swap kept, not resized."
    [[ "$CFG_SWAP_SIZE" == auto ]] || log "--swap-size only applies when creating swap; existing swap kept."
    grep -Eq '^/dev/zram[0-9]+$' <<< "$names" && log "zram detected: it compresses RAM and does not add physical memory."
    report_swap "$recommended_mib"
    return 0
  fi

  [[ -f /etc/fstab && ! -L /etc/fstab ]] || fail "/etc/fstab is not a regular file; refusing to create swap automatically."
  if awk '$1 !~ /^#/ && $3 == "swap" {f = 1} END {exit !f}' /etc/fstab; then
    log "No active swap; trying the existing swap entries in /etc/fstab (noauto entries are skipped)"
    swapon --all --verbose || fail "Cannot activate the swap in /etc/fstab; fix it before creating another swap."
    active_mib="$(swap_active_mib)"
    (( active_mib > 0 )) || fail "Swap is configured in fstab but could not be activated (noauto or missing device?). Check fstab, or use --skip swap."
    mark_changed
    report_swap "$recommended_mib"
    return 0
  fi

  units="$(systemctl list-unit-files --no-legend --no-pager '*.swap' 2>/dev/null | awk '{print $1}')" || true
  [[ -z "$units" ]] || fail "Inactive systemd swap units exist ($units); review them to avoid a duplicate configuration."

  if [[ -e "$swap_file" || -L "$swap_file" ]]; then
    [[ -f "$swap_file" && ! -L "$swap_file" ]] || fail "$swap_file is not a regular file; refusing to overwrite it."
    [[ "$(stat -c '%u:%h' "$swap_file")" == "0:1" ]] || fail "$swap_file must be owned by root with no extra hard links."
    [[ "$(blkid -p -s TYPE -o value -- "$swap_file" 2>/dev/null || true)" == "swap" ]] || fail "$swap_file is not a valid swap file; refusing to overwrite it."
    chmod 600 "$swap_file"
    log "Reusing the existing $swap_file (no reformatting, no resizing)"
  else
    [[ ! -e /swap.img && ! -L /swap.img ]] || fail "An unconfigured /swap.img exists; review it before creating another swap file."
    fs_type="$(findmnt --noheadings --raw --output FSTYPE --target /)"
    case "$fs_type" in
      ext2|ext3|ext4|xfs) ;;
      *) skip "Root filesystem is ${fs_type:-unknown}; automatic swap file creation supports only ext2/3/4 and XFS; skipping." ;;
    esac
    disk_info="$(LC_ALL=C df -B1 --output=size,avail /)"
    read -r disk_bytes free_bytes < <(awk 'NR == 2 {print $1, $2}' <<< "$disk_info")
    [[ "$disk_bytes" =~ ^[0-9]+$ && "$free_bytes" =~ ^[0-9]+$ ]] || fail "Cannot determine free disk space."
    disk_mib=$(( (disk_bytes + 1048575) / 1048576 ))
    free_mib=$(( free_bytes / 1048576 ))
    reserve_mib=$(( (disk_mib + 9) / 10 ))
    (( reserve_mib >= 2048 )) || reserve_mib=2048
    budget_mib=$(( free_mib - reserve_mib ))
    if [[ "$CFG_SWAP_SIZE" != auto ]]; then
      size_mib="$CFG_SWAP_SIZE"
      (( size_mib <= budget_mib )) || fail "A ${size_mib} MiB swap does not fit: ${free_mib} MiB available, ${reserve_mib} MiB must stay free."
    else
      size_mib="$recommended_mib"
      (( budget_mib >= 512 )) || skip "Not enough disk space (${free_mib} MiB available, ${reserve_mib} MiB must stay free); skipping swap creation."
      budget_mib=$(( budget_mib / 256 * 256 ))
      if (( size_mib > budget_mib )); then
        size_mib="$budget_mib"
        warn "Disk space limits swap to ${size_mib} MiB instead of ${recommended_mib} MiB."
      fi
    fi
    log "Creating ${size_mib} MiB swap (disk reserve ${reserve_mib} MiB, currently available ${free_mib} MiB)"
    staged="$(mktemp /swapfile.server-init.XXXXXX)"
    # Fill with dd to avoid sparse files / unwritten extents that make swapon fail
    dd if=/dev/zero of="$staged" bs=1M count="$size_mib" conv=fsync status=progress || fail "Writing the swap file failed; temporary file removed."
    mkswap -L server-init "$staged" >/dev/null || fail "mkswap failed; temporary file removed."
    # Publish via hard link: fails instead of overwriting if a file of that name appeared meanwhile
    ln -- "$staged" "$swap_file" || fail "$swap_file appeared during setup; not overwritten."
    rm -f -- "$staged"
    staged=""
    mark_changed
  fi

  # Write fstab only after activation succeeds; never swapoff on a running server
  swapon -- "$swap_file" || fail "Cannot activate $swap_file (kernel/provider/filesystem restriction?). File kept; fstab unchanged."
  mark_changed
  (( $(swap_active_mib) > 0 )) || fail "swapon succeeded but no active swap is visible; fstab unchanged."
  persist_swapfile "$swap_file"
  report_swap "$recommended_mib"
)

# ============================================================================
# Module: time
# ============================================================================
# Time sync is always chrony. Installing it replaces systemd-timesyncd / ntpsec / openntpd
# (they conflict in Debian/Ubuntu packaging).
OTHER_TIME_DAEMONS=(systemd-timesyncd ntpsec ntp openntpd)
CHRONY_NTS_FILE="/etc/chrony/sources.d/server-init-nts.sources"
# Public NTS servers (authenticated time): Cloudflare (anycast), Netnod (anycast), PTB (Germany)
CHRONY_NTS_SERVERS=(time.cloudflare.com nts.netnod.se ptbtime1.ptb.de ptbtime2.ptb.de)

render_chrony_nts() {
  local h
  cat <<EOF
# $MANAGED_MARK
# NTS (Network Time Security): authenticated time sources. NTS-KE uses outbound 4460/tcp, NTP 123/udp.
# The distribution's plain NTP sources stay configured as a fallback. With chrony's default
# authselectmode (mix), unauthenticated sources are used only if they agree with the
# authenticated ones, or when no authenticated source is reachable (e.g. 4460/tcp blocked).
EOF
  for h in "${CHRONY_NTS_SERVERS[@]}"; do echo "server $h iburst nts"; done
}

# Does the distribution's chrony configuration already use NTS (e.g. Ubuntu 25.10+)? Our own file is excluded.
chrony_distro_has_nts() {
  local f
  for f in /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources; do
    [[ -f "$f" && "$f" != "$CHRONY_NTS_FILE" ]] || continue
    grep -Eq '^[[:space:]]*(server|pool|peer)[[:space:]].*[[:space:]]nts([[:space:]]|$)' "$f" && return 0
  done
  return 1
}

# Our sources file is only read if chrony.conf includes /etc/chrony/sources.d
chrony_has_sourcedir() {
  local f
  for f in /etc/chrony/chrony.conf /etc/chrony/conf.d/*.conf; do
    [[ -f "$f" ]] || continue
    grep -Eq '^[[:space:]]*sourcedir[[:space:]]+/etc/chrony/sources\.d/?[[:space:]]*$' "$f" && return 0
  done
  return 1
}

chrony_synced() { chronyc -n sources 2>/dev/null | grep -q '^\^\*'; }

current_timezone() {
  local tz
  tz="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
  [[ -n "$tz" ]] || tz="$(cat /etc/timezone 2>/dev/null || true)"
  # Etc/UTC, Universal etc. are equivalent to UTC; treat them as UTC to avoid needless changes
  case "$tz" in Etc/UTC|Etc/UCT|Etc/Universal|Etc/Zulu|UCT|Universal|Zulu) tz=UTC ;; esac
  printf '%s' "$tz"
}

check_time() {
  local cur p others="" tmp
  cur="$(current_timezone)"
  if [[ "$cur" == "$CFG_TIMEZONE" ]]; then ok "timezone: $cur"; else need "timezone: ${cur:-unknown} → $CFG_TIMEZONE"; fi
  if in_container; then ok "container uses the host clock"; return 0; fi
  if ! pkg_installed chrony; then
    for p in "${OTHER_TIME_DAEMONS[@]}"; do pkg_installed "$p" && others+="${others:+, }$p"; done
    need "install chrony${others:+ (replaces $others)} with NTS sources"
    return 0
  fi
  if systemctl is-enabled --quiet chrony 2>/dev/null && systemctl is-active --quiet chrony 2>/dev/null; then
    ok "chrony is running"
  else
    need "enable chrony"
  fi
  if chrony_distro_has_nts; then
    ok "chrony uses the distribution's NTS sources"
  else
    tmp="$(mktemp)"
    render_chrony_nts > "$tmp"
    if cmp -s "$tmp" "$CHRONY_NTS_FILE" 2>/dev/null; then ok "NTS sources configured ($CHRONY_NTS_FILE)"; else need "add NTS sources ($CHRONY_NTS_FILE)"; fi
    rm -f -- "$tmp"
  fi
  # Sync status is reported but not counted as a needed change: rerunning the script cannot fix it
  if chrony_synced; then ok "clock synchronized"; else printf '    ! clock not synchronized yet (see: chronyc sources)\n'; fi
}

mod_time() {
  local cur
  if [[ "$CFG_TIMEZONE" != UTC && ! -f "/usr/share/zoneinfo/$CFG_TIMEZONE" ]]; then
    pkg_install tzdata
  fi
  [[ "$CFG_TIMEZONE" == UTC || -f "/usr/share/zoneinfo/$CFG_TIMEZONE" ]] || fail "Unknown timezone: $CFG_TIMEZONE"
  cur="$(current_timezone)"
  if [[ "$cur" == "$CFG_TIMEZONE" ]]; then
    log "Timezone already $cur"
  else
    if ! timedatectl set-timezone "$CFG_TIMEZONE" 2>/dev/null; then
      local zf="/usr/share/zoneinfo/$CFG_TIMEZONE"
      [[ -f "$zf" ]] || zf="/usr/share/zoneinfo/Etc/UTC"
      backup_file /etc/localtime
      ln -sfn "$zf" /etc/localtime
      echo "$CFG_TIMEZONE" > /etc/timezone
    fi
    mark_changed
    log "Timezone: ${cur:-unknown} → $CFG_TIMEZONE"
  fi

  if in_container; then
    log "Container uses the host clock; skipping time sync setup"
    return 0
  fi
  local p others=() nts_changed=0 i
  if ! pkg_installed chrony; then
    for p in "${OTHER_TIME_DAEMONS[@]}"; do pkg_installed "$p" && others+=("$p"); done
    (( ${#others[@]} )) && log "Installing chrony; it replaces: ${others[*]}"
  fi
  # ca-certificates: NTS verifies the servers' TLS certificates against the system CA store
  pkg_install chrony ca-certificates
  pkg_installed chrony || fail "chrony is not installed."
  # Another time daemon left running (e.g. held back from removal) would fight chrony over the clock
  for p in "${OTHER_TIME_DAEMONS[@]}"; do
    if service_exists "$p" && systemctl is-active --quiet "$p" 2>/dev/null; then
      systemctl disable --now "$p" >/dev/null 2>&1 || warn "Cannot stop $p"
      mark_changed
      log "Stopped $p (chrony is the time daemon)"
    fi
  done

  if chrony_distro_has_nts; then
    log "chrony uses the distribution's NTS sources"
    if [[ -f "$CHRONY_NTS_FILE" ]] && grep -qF "$MANAGED_MARK" "$CHRONY_NTS_FILE"; then
      backup_file "$CHRONY_NTS_FILE"
      rm -f -- "$CHRONY_NTS_FILE"
      mark_changed
      nts_changed=1
    fi
  elif chrony_has_sourcedir; then
    install -d -m 755 /etc/chrony/sources.d
    if render_chrony_nts | write_content "$CHRONY_NTS_FILE" 644; then
      nts_changed=1
      log "Added NTS sources: ${CHRONY_NTS_SERVERS[*]} (distribution NTP sources kept as fallback)"
    fi
  else
    warn "chrony.conf does not include /etc/chrony/sources.d; NTS sources not added. Add 'server time.cloudflare.com iburst nts' manually."
  fi

  if ! systemctl is-enabled --quiet chrony 2>/dev/null || ! systemctl is-active --quiet chrony 2>/dev/null; then
    systemctl unmask chrony >/dev/null 2>&1 || true
    systemctl enable --now chrony || fail "Cannot enable chrony"
    mark_changed
  elif (( nts_changed )); then
    chronyc reload sources >/dev/null 2>&1 || systemctl restart chrony || fail "Cannot reload chrony sources"
  fi
  if [[ "$(timedatectl show -p CanNTP --value 2>/dev/null || echo no)" == yes && "$(timedatectl show -p NTP --value 2>/dev/null)" != yes ]]; then
    timedatectl set-ntp true || warn "timedatectl set-ntp failed"
    mark_changed
  fi

  # Wait briefly for the first sync; only a warning if it takes longer (e.g. a network blocking NTP/NTS)
  for (( i = 0; i < 20; i++ )); do chrony_synced && break; sleep 1; done
  if chrony_synced; then
    log "Time sync: chrony running and synchronized"
  else
    warn "chrony is running but not synchronized yet. Check later: chronyc sources; NTS status: chronyc -N authdata (NTS needs outbound 4460/tcp)"
  fi
}

# ============================================================================
# Module: locale
# ============================================================================
locale_generated() {
  local want
  want="$(tr '[:upper:]' '[:lower:]' <<< "${1/UTF-8/utf8}")"
  locale -a 2>/dev/null | tr '[:upper:]' '[:lower:]' | grep -qx -- "$want"
}

current_default_lang() {
  local f
  for f in /etc/default/locale /etc/locale.conf; do
    [[ -f "$f" ]] || continue
    awk -F= '$1 == "LANG" {gsub(/"/, "", $2); print $2; exit}' "$f"
    return 0
  done
}

check_locale() {
  local cur
  if locale_generated "$CFG_LOCALE"; then ok "$CFG_LOCALE generated"; else need "generate $CFG_LOCALE"; fi
  cur="$(current_default_lang)"
  if [[ "$cur" == "$CFG_LOCALE" ]]; then ok "default locale: $cur"; else need "default locale: ${cur:-unset} → $CFG_LOCALE"; fi
}

mod_locale() {
  local loc="$CFG_LOCALE" cur
  pkg_install locales
  if ! locale_generated "$loc"; then
    [[ "$loc" == C.UTF-8 ]] && fail "C.UTF-8 (built into glibc) is missing; the environment is broken."
    grep -qx "$loc UTF-8" /usr/share/i18n/SUPPORTED 2>/dev/null || fail "Locale not supported: $loc (see /usr/share/i18n/SUPPORTED)"
    if [[ -f /etc/locale.gen ]]; then
      backup_file /etc/locale.gen
      if grep -Eq "^[#[:space:]]*${loc//./\\.}[[:space:]]+UTF-8" /etc/locale.gen; then
        sed -ri "s/^[#[:space:]]*(${loc//./\\.}[[:space:]]+UTF-8)/\\1/" /etc/locale.gen
      else
        printf '%s UTF-8\n' "$loc" >> /etc/locale.gen
      fi
    fi
    locale-gen "$loc" >/dev/null || fail "locale-gen $loc failed"
    locale_generated "$loc" || fail "$loc still unavailable after generation"
    mark_changed
    log "Generated $loc"
  else
    log "$loc already generated"
  fi
  cur="$(current_default_lang)"
  if [[ "$cur" != "$loc" ]]; then
    [[ -f /etc/default/locale ]] && backup_file /etc/default/locale
    update-locale LANG="$loc" || fail "update-locale failed"
    mark_changed
    log "Default locale: ${cur:-unset} → $loc (applies at next login)"
  else
    log "Default locale already $loc"
  fi
}

# ============================================================================
# Module: hostname
# ============================================================================
current_hostname() { hostnamectl --static 2>/dev/null || hostname; }

hosts_has_mapping() {
  local h="$1" short="${1%%.*}"
  awk -v h="$h" -v s="$short" '$1 !~ /^#/ {for (i = 2; i <= NF; i++) if ($i == h || $i == s) f = 1} END {exit !f}' /etc/hosts 2>/dev/null
}

check_hostname() {
  [[ -n "$CFG_HOST_NAME" ]] || na "no hostname set (--hostname)"
  local cur
  cur="$(current_hostname)"
  if [[ "$cur" == "$CFG_HOST_NAME" ]]; then ok "hostname: $cur"; else need "hostname: $cur → $CFG_HOST_NAME"; fi
  if hosts_has_mapping "$CFG_HOST_NAME"; then ok "/etc/hosts contains the hostname"; else need "/etc/hosts: add 127.0.1.1 $CFG_HOST_NAME"; fi
}

mod_hostname() {
  [[ -n "$CFG_HOST_NAME" ]] || skip "No hostname set; skipping."
  local h="$CFG_HOST_NAME" short="${CFG_HOST_NAME%%.*}" cur names tmp
  cur="$(current_hostname)"
  if [[ "$cur" != "$h" ]]; then
    hostnamectl set-hostname "$h" 2>/dev/null || { backup_file /etc/hostname; echo "$h" > /etc/hostname; hostname "$h"; }
    mark_changed
    log "Hostname: $cur → $h"
  else
    log "Hostname already $h"
  fi
  if ! hosts_has_mapping "$h"; then
    names="$h"; [[ "$short" != "$h" ]] && names="$h $short"
    tmp="$(mktemp)"
    if grep -q '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
      sed "s/^127\.0\.1\.1[[:space:]].*/127.0.1.1\t$names/" /etc/hosts > "$tmp"
    else
      cat /etc/hosts > "$tmp"
      printf '127.0.1.1\t%s\n' "$names" >> "$tmp"
    fi
    write_if_changed "$tmp" /etc/hosts 644 || true
    rm -f -- "$tmp"
    log "/etc/hosts: 127.0.1.1 $names"
  fi
  if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    write_content /etc/cloud/cloud.cfg.d/99-server-init-hostname.cfg 644 <<EOF && log "Set cloud-init to preserve the hostname" || true
# $MANAGED_MARK
preserve_hostname: true
manage_etc_hosts: false
EOF
  fi
}

# ============================================================================
# Module: firewall
# ============================================================================
check_firewall() {
  in_container && na "the firewall of a container is managed by the host"
  local tmp c n
  detect_fw_conflicts
  for c in "${FW_CONFLICTS[@]}"; do need "remove $c"; done
  if ! pkg_installed nftables; then need "install nftables"; fi
  tmp="$(mktemp)"
  render_nft_conf "$FW_SSH_PORTS" "$CFG_TCP_PORTS" "$CFG_UDP_PORTS" "$CFG_SSH_ALLOW_FROM" "$CFG_SSH_RATE_LIMIT" "$CFG_DOCKER_PORTS" > "$tmp"
  if cmp -s "$tmp" /etc/nftables.conf 2>/dev/null; then ok "/etc/nftables.conf matches the target rules"; else need "update /etc/nftables.conf (SSH ${FW_SSH_PORTS}, TCP ${CFG_TCP_PORTS:-none}, UDP ${CFG_UDP_PORTS:-none}, Docker ${CFG_DOCKER_PORTS:-none})"; fi
  render_nft_keep_dropin > "$tmp"
  cmp -s "$tmp" "$NFT_KEEP_DROPIN" 2>/dev/null || need "add the drop-in that keeps Docker's rules when nftables stops"
  rm -f -- "$tmp"
  n="$(legacy_input_rules | wc -l)"
  (( n == 0 )) || need "remove $n old iptables INPUT rule(s)/policy (they block newly opened ports)"
  if systemctl is-enabled --quiet nftables 2>/dev/null && systemctl is-active --quiet nftables 2>/dev/null \
     && nft list table inet filter >/dev/null 2>&1; then
    ok "nftables enabled"
  else
    need "enable the nftables service"
  fi
}

remove_fw_conflicts() {
  local -a pkgs=() extra=() svcs=()
  local p removed
  detect_fw_conflicts
  pkgs=("${FW_CONFLICT_PKGS[@]}")
  (( ${#pkgs[@]} )) || { log "No other firewall managers"; return 0; }
  log "Removing firewall tools that conflict with nftables: ${pkgs[*]}"
  if ufw_active; then ufw --force disable >/dev/null || warn "ufw disable failed"; fi
  for p in ufw firewalld netfilter-persistent; do
    service_exists "$p" && svcs+=("$p")
  done
  (( ${#svcs[@]} )) && systemctl disable --now "${svcs[@]}" >/dev/null 2>&1 || true
  # Simulate first: if purging would also remove other packages (e.g. Ubuntu metapackages), only disable
  removed="$(apt_get -s purge "${pkgs[@]}" 2>/dev/null | awk '/^(Remv|Purg) / {print $2}')" || true
  for p in $removed; do
    [[ " ${pkgs[*]} " == *" $p "* ]] || extra+=("$p")
  done
  if (( ${#extra[@]} )); then
    warn "Purging ${pkgs[*]} would also remove ${extra[*]}; disabling and masking the services instead."
    (( ${#svcs[@]} )) && systemctl mask "${svcs[@]}" >/dev/null 2>&1 || true
  else
    apt_get purge -y -q "${pkgs[@]}" || fail "Purging ${pkgs[*]} failed"
    log "Purged: ${pkgs[*]}"
  fi
  mark_changed
}

mod_firewall() {
  in_container && skip "Container detected: the firewall is managed by the host; skipping."
  local tmp changed=0 docker_before=0
  remove_fw_conflicts
  pkg_install nftables

  tmp="$(mktemp)"
  render_nft_conf "$FW_SSH_PORTS" "$CFG_TCP_PORTS" "$CFG_UDP_PORTS" "$CFG_SSH_ALLOW_FROM" "$CFG_SSH_RATE_LIMIT" "$CFG_DOCKER_PORTS" > "$tmp"
  nft -c -f "$tmp" >/dev/null || { rm -f -- "$tmp"; fail "The generated nftables rules failed the syntax check."; }
  if write_if_changed "$tmp" /etc/nftables.conf 755; then
    changed=1
    log "Updated /etc/nftables.conf (SSH ${FW_SSH_PORTS}, TCP ${CFG_TCP_PORTS:-none}, UDP ${CFG_UDP_PORTS:-none}, Docker ${CFG_DOCKER_PORTS:-none}${CFG_SSH_ALLOW_FROM:+, SSH only from $CFG_SSH_ALLOW_FROM})"
  else
    log "/etc/nftables.conf already matches the target rules"
  fi
  rm -f -- "$tmp"

  # Write it before nftables is started/reloaded, so stopping only ever deletes our table
  if render_nft_keep_dropin | write_content "$NFT_KEEP_DROPIN" 644; then
    log "Wrote $NFT_KEEP_DROPIN"
  fi
  systemctl daemon-reload || fail "systemctl daemon-reload failed"

  if docker_is_running && docker_rules_present; then docker_before=1; fi
  if ! systemctl is-enabled --quiet nftables 2>/dev/null; then
    systemctl enable nftables >/dev/null 2>&1 || fail "Cannot enable nftables at boot"
    mark_changed
  fi
  if ! systemctl is-active --quiet nftables; then
    systemctl start nftables || fail "nftables failed to start"
    mark_changed
  elif (( changed )) || ! nft list table inet filter >/dev/null 2>&1; then
    systemctl reload nftables || fail "nftables reload failed"
    mark_changed
  fi
  nft list table inet filter >/dev/null 2>&1 || fail "nftables is running but table inet filter is missing."
  log "nftables enabled and running"
  # Remove old iptables INPUT rules only after nftables is active, so filtering never stops
  clear_legacy_input_rules

  if docker_is_running; then
    local blocked
    blocked="$(docker_ports_uncovered "$(docker_published_ports)" "$CFG_DOCKER_PORTS")"
    [[ -z "$blocked" ]] || warn "Containers publish port(s) $blocked, which are NOT reachable from outside. To open them: $SELF --only firewall --docker-ports ${CFG_DOCKER_PORTS:+$CFG_DOCKER_PORTS,}$blocked -y"
    if docker_rules_present; then
      log "Docker's firewall rules are intact"
    elif (( docker_before )); then
      fail "Docker's rules disappeared while loading nftables. Run: systemctl restart docker"
    else
      warn "Docker is running but its firewall rules are missing (an earlier flush ruleset?). Run: systemctl restart docker"
    fi
  fi
  if [[ "$SSH_LISTEN_PORTS" != "$TARGET_SSH_PORT" ]]; then
    warn "SSH ports ${SSH_LISTEN_PORTS} are open during the transition. Once new port $TARGET_SSH_PORT works, run: $SELF --only ssh,firewall --close-old-ssh-port -y"
  fi
}

# ============================================================================
# Module: ssh
# ============================================================================
check_ssh() {
  command -v sshd >/dev/null 2>&1 || na "openssh-server is not installed"
  local line n
  while IFS= read -r line; do need "$line"; done < <(ssh_effective_mismatches || true)
  [[ -f "$RUN_DIR/need.ssh" ]] || ok "sshd effective settings match the target (port $SSH_LISTEN_PORTS, key-only login)"
  n="$(usable_key_lines /root/.ssh/authorized_keys | wc -l)"
  if (( n > 0 )); then ok "root has $n usable public key(s)"; else need "root has no usable public key"; fi
}

ensure_sshd_include_dropins() {
  local file="/etc/ssh/sshd_config" tmp mode
  tmp="$(mktemp)"
  # OpenSSH uses the first value it reads: put the standard Include at the very top so drop-ins take effect
  awk '
    BEGIN {print "Include /etc/ssh/sshd_config.d/*.conf"; in_match = 0}
    tolower($1) == "match" {in_match = 1}
    !in_match && tolower($1) == "include" && $2 == "/etc/ssh/sshd_config.d/*.conf" && (NF == 2 || $3 ~ /^#/) {next}
    {print}
  ' "$file" > "$tmp" || { rm -f -- "$tmp"; fail "Cannot process the Include in sshd_config"; }
  if ! cmp -s "$file" "$tmp"; then
    mode="$(stat -c '%a' "$file")"
    backup_file "$file"
    install -m "$mode" "$tmp" "$file"
    mark_changed
    log "Moved Include /etc/ssh/sshd_config.d/*.conf to the top of sshd_config"
  fi
  rm -f -- "$tmp"
}

# New settings are live but not committed: have the operator really log in from another terminal. A failed read (terminal gone) = rollback.
confirm_root_login() {
  local reason="$1" ans ip
  ip="$(primary_ip)"
  {
    printf '\n%s================ Test the root login ================%s\n' "$C_YLW" "$C_RST"
    printf 'The new SSH settings are live (%s).\n' "$reason"
    printf 'KEEP THIS SESSION OPEN and log in with your key from another terminal:\n\n    ssh -p %s root@%s\n\n' "$TARGET_SSH_PORT" "$ip"
    printf 'If it works, type yes and press Enter. Anything else, Ctrl-C, or no answer within 5 minutes rolls back the SSH settings.\n> '
  } >/dev/tty 2>/dev/null || return 1
  IFS= read -r -t 300 ans </dev/tty 2>/dev/null || ans=""
  [[ "${ans,,}" == yes ]]
}

mod_ssh() (
  # The subshell owns the rollback trap: all changes below are one transaction, restored on any failure (including fail)
  command -v sshd >/dev/null 2>&1 || skip "openssh-server is not installed; skipping SSH hardening."
  local txn="$RUN_DIR/ssh-txn" had_dropin_dir=0 committed=0 reload_attempted=0 socket_mode=0
  local svc f line port_changed=0 reason=""
  [[ "$SSH_LISTEN_PORTS" != "$CURRENT_SSH_PORTS" ]] && port_changed=1
  [[ -f /etc/ssh/sshd_config && ! -L /etc/ssh/sshd_config ]] || fail "/etc/ssh/sshd_config is not a regular file; nothing changed."
  [[ ! -L /etc/ssh/sshd_config.d ]] || fail "/etc/ssh/sshd_config.d is a symlink; manage it manually."
  shopt -s nullglob
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ -f "$f" && ! -L "$f" ]] || fail "$f is not a regular file; nothing changed."
  done
  shopt -u nullglob
  svc="$(ssh_service_name)"
  [[ -n "$svc" ]] || fail "Cannot find ssh.service / sshd.service."
  ssh_socket_mode && socket_mode=1
  ensure_root_key_safety

  rm -rf -- "$txn"; mkdir -p "$txn"
  cp -a /etc/ssh/sshd_config "$txn/sshd_config"
  if [[ -d /etc/ssh/sshd_config.d ]]; then had_dropin_dir=1; cp -a /etc/ssh/sshd_config.d "$txn/sshd_config.d"; fi

  ssh_runtime_apply() {
    if (( socket_mode )); then
      systemctl daemon-reload || return 1
      if (( port_changed )); then systemctl restart ssh.socket || return 1; fi
      if systemctl is-active --quiet "$svc"; then systemctl reload "$svc" || return 1; fi
    elif systemctl is-active --quiet "$svc"; then
      systemctl reload "$svc" || return 1
    else
      systemctl start "$svc" || return 1
    fi
  }

  ssh_cleanup() {
    local rc="$1" restored=1
    # Rollback must not be interrupted by signals or a dead terminal (SIGPIPE would kill the logging process)
    trap - EXIT
    trap '' PIPE HUP INT TERM
    set +e
    if (( committed == 0 )); then
      cp -a "$txn/sshd_config" /etc/ssh/sshd_config || restored=0
      if rm -rf -- /etc/ssh/sshd_config.d; then
        (( had_dropin_dir )) && { cp -a "$txn/sshd_config.d" /etc/ssh/sshd_config.d || restored=0; }
      else
        restored=0
      fi
      if (( restored )); then
        log "SSH configuration files restored to their state before this run"
        if (( reload_attempted )); then
          if sshd -t && ssh_runtime_apply; then
            log "SSH service reloaded with the restored configuration"
          else
            log "ERROR: the restored configuration could not be loaded. Keep this session open and check SSH."
          fi
        fi
      else
        log "ERROR: SSH rollback incomplete. KEEP THIS SESSION OPEN! Original files are in ${BACKUP_DIR}"
      fi
      (( rc != 0 )) || rc=1
    fi
    printf '%s' "$rc" > "$RUN_DIR/rc"
    exit "$rc"
  }
  trap 'ssh_cleanup "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  install -d -m 755 /etc/ssh/sshd_config.d
  install -d -m 755 /run/sshd
  # Note whether the login method changes; if so, require a real login test (interactive mode)
  # Capture first, then match: the function returns 1 on mismatches, and with pipefail a direct pipe would always be false
  local pre_mismatch
  pre_mismatch="$(ssh_effective_mismatches 2>/dev/null || true)"
  if grep -qE '^(passwordauthentication|permitrootlogin|pubkeyauthentication|kbdinteractiveauthentication):' <<< "$pre_mismatch"; then
    reason="switching to key-only login"
  fi
  [[ -f "$RUN_DIR/rootkeys-changed" ]] && reason+="${reason:+, }new root public key(s)"
  (( SSH_PORT_CHANGE )) && reason+="${reason:+, }new port $TARGET_SSH_PORT"
  ensure_sshd_include_dropins
  remove_legacy_file "$LEGACY_SSH_DROPIN" || true
  comment_managed_keys /etc/ssh/sshd_config ssh || true
  shopt -s nullglob
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ "$f" == "$SSH_DROPIN" ]] && continue
    comment_managed_keys "$f" ssh || true
  done
  shopt -u nullglob
  if render_ssh_dropin | write_content "$SSH_DROPIN" 644; then log "Wrote $SSH_DROPIN"; fi

  sshd -t || fail "sshd configuration test failed; rolling back."
  if ! ssh_effective_mismatches > "$RUN_DIR/ssh-mismatch"; then
    while IFS= read -r line; do log "SSH effective value mismatch: $line"; done < "$RUN_DIR/ssh-mismatch"
    fail "SSH effective settings are not as expected; rolling back."
  fi

  # Reload even if the files are unchanged: an earlier run may have stopped before applying them. Reload keeps existing sessions.
  reload_attempted=1
  ssh_runtime_apply || fail "SSH service reload failed; rolling back."
  for f in ${SSH_LISTEN_PORTS//,/ }; do
    wait_port_listening "$f" || fail "SSH is not listening on port $f; rolling back."
  done
  (( port_changed )) && log "SSH listening ports: ${CURRENT_SSH_PORTS:-none} → $SSH_LISTEN_PORTS"
  if [[ -n "$reason" ]] && (( INTERACTIVE )); then
    confirm_root_login "$reason" || fail "Root login not confirmed; rolling back the SSH changes."
  fi
  committed=1
  log "SSH hardening active (port $SSH_LISTEN_PORTS, key-only login, root by key only)"
  if [[ "$SSH_LISTEN_PORTS" != "$TARGET_SSH_PORT" ]]; then
    warn "The old port is still listening. Once new port $TARGET_SSH_PORT works, run: $SELF --only ssh,firewall --close-old-ssh-port -y"
  fi

  if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    write_content /etc/cloud/cloud.cfg.d/99-server-init-ssh.cfg 644 <<EOF && log "Set cloud-init to stop disabling root login and enabling password login" || true
# $MANAGED_MARK
disable_root: false
ssh_pwauth: false
EOF
  fi
)

# ============================================================================
# Module: users
# ============================================================================
check_users() {
  local -a users
  mapfile -t users < <(list_target_users)
  if (( ${#users[@]} )); then need "delete regular users: ${users[*]}"; else ok "no regular users besides root"; fi
}

cleanup_sudoers_for_user() {
  local u="$1" f tmp
  shopt -s nullglob
  for f in /etc/sudoers.d/*; do
    # sudo ignores files whose names contain . or end in ~
    [[ -f "$f" && "${f##*/}" != *.* && "$f" != *~ ]] || continue
    grep -Eq "^[[:space:]]*${u}[[:space:]]" "$f" || continue
    tmp="$(mktemp)"
    sed -E "s/^([[:space:]]*${u}[[:space:]].*)$/# [server-init: user deleted] \\1/" "$f" > "$tmp"
    if visudo -cqf "$tmp" >/dev/null 2>&1; then
      backup_file "$f"
      install -m 440 -o root -g root "$tmp" "$f"
      log "Commented out the sudo rules of user $u in $f"
    else
      warn "Cannot clean up the sudo rules of user $u in $f automatically; check it manually."
    fi
    rm -f -- "$tmp"
  done
  shopt -u nullglob
}

confirm_delete_session_user() {
  local u="$1" ans ip
  ip="$(primary_ip)"
  {
    printf '\n%s================ About to delete the logged-in user %s ================%s\n' "$C_YLW" "$u" "$C_RST"
    printf 'After deletion only root can log in. Test it from another terminal:\n\n    ssh -p %s root@%s\n\n' "$TARGET_SSH_PORT" "$ip"
    printf 'If it works, type yes and press Enter to delete the user; anything else keeps the user.\n> '
  } >/dev/tty
  IFS= read -r -t 600 ans </dev/tty || ans=""
  [[ "${ans,,}" == yes ]]
}

mod_users() {
  local -a users
  local u home rc
  mapfile -t users < <(list_target_users)
  (( ${#users[@]} )) || { log "No regular users besides root"; return 0; }
  ensure_root_key_safety
  local blockers
  blockers="$(root_login_blockers 0)"
  if [[ -n "$blockers" ]]; then
    fail "sshd does not currently let root log in with a key; deleting users would lock you out: $(paste -sd';' - <<< "$blockers"). Run the ssh module or fix these settings first."
  fi
  for u in "${users[@]}"; do
    home="$(user_home "$u")"
    if is_session_user "$u"; then
      if (( INTERACTIVE )) && ! confirm_delete_session_user "$u"; then
        warn "Keeping user $u (root login not confirmed). Once confirmed, run: server-init.sh --only users"
        continue
      fi
      warn "$u owns the current session: its processes are not killed, so this session continues; log in as root afterwards."
    else
      loginctl terminate-user "$u" >/dev/null 2>&1 || true
      pkill -KILL -u "$u" >/dev/null 2>&1 || true
      sleep 1
    fi
    crontab -r -u "$u" >/dev/null 2>&1 || true
    rc=0
    userdel -r -f "$u" >"$RUN_DIR/userdel.out" 2>&1 || rc=$?
    if getent passwd "$u" >/dev/null; then
      fail "Failed to delete user $u: $(tr '\n' ' ' < "$RUN_DIR/userdel.out")"
    fi
    (( rc == 0 )) || warn "User $u deleted, with messages during cleanup: $(tr '\n' ' ' < "$RUN_DIR/userdel.out")"
    cleanup_sudoers_for_user "$u"
    mark_changed
    log "Deleted user: $u (home ${home:-none})"
  done
}

# ============================================================================
# Module: autoupdate
# ============================================================================
check_autoupdate() {
  local tmp p
  for p in unattended-upgrades needrestart; do pkg_installed "$p" || need "install $p"; done
  tmp="$(mktemp)"
  render_uu_periodic > "$tmp"; cmp -s "$tmp" "$UU_PERIODIC" 2>/dev/null || need "update $UU_PERIODIC"
  render_uu_dropin > "$tmp"; cmp -s "$tmp" "$UU_DROPIN" 2>/dev/null || need "update $UU_DROPIN (scope: $CFG_AUTO_UPDATE, auto reboot: $CFG_AUTO_REBOOT)"
  render_nr_dropin > "$tmp"; cmp -s "$tmp" "$NR_DROPIN" 2>/dev/null || need "update $NR_DROPIN"
  rm -f -- "$tmp"
  systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null || need "enable apt-daily-upgrade.timer"
  [[ -f "$RUN_DIR/need.autoupdate" ]] || ok "automatic updates configured (scope: $CFG_AUTO_UPDATE, auto reboot: $CFG_AUTO_REBOOT)"
}

mod_autoupdate() {
  local dump t
  pkg_install unattended-upgrades needrestart
  if render_uu_periodic | write_content "$UU_PERIODIC" 644; then log "Updated $UU_PERIODIC"; fi
  echo 'unattended-upgrades unattended-upgrades/enable_auto_updates boolean true' | debconf-set-selections
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    if ! systemctl is-enabled --quiet "$t" 2>/dev/null; then
      systemctl unmask "$t" >/dev/null 2>&1 || true
      systemctl enable --now "$t" >/dev/null 2>&1 || warn "Cannot enable $t"
      mark_changed
    fi
  done
  if ! systemctl is-enabled --quiet unattended-upgrades.service 2>/dev/null; then
    systemctl enable --now unattended-upgrades.service >/dev/null 2>&1 || true
    mark_changed
  fi

  remove_legacy_file /etc/apt/apt.conf.d/52debian-init-unattended-upgrades || true
  if render_uu_dropin | write_content "$UU_DROPIN" 644; then log "Updated $UU_DROPIN"; fi
  dump="$(apt-config dump 2>/dev/null)" || fail "apt-config cannot parse the APT configuration."
  grep -iFq -- 'DPkg::Options:: "--force-confold";' <<< "$dump" || fail "dpkg --force-confold is not active; check $UU_DROPIN"
  if [[ "$CFG_AUTO_UPDATE" == all ]]; then
    grep -iFq 'Unattended-Upgrade::Origins-Pattern:: "origin=*";' <<< "$dump" || fail "The all-sources update rule is not active; check $UU_DROPIN"
  fi
  log "Automatic updates: scope $([[ "$CFG_AUTO_UPDATE" == all ]] && echo 'all APT sources' || echo 'distribution default (security updates)'), auto reboot $CFG_AUTO_REBOOT"

  command -v needrestart >/dev/null || fail "needrestart is not installed."
  remove_legacy_file /etc/needrestart/conf.d/50-debian-init.conf || true
  install -d -m 755 /etc/needrestart/conf.d
  if render_nr_dropin | write_content "$NR_DROPIN" 644; then log "Updated $NR_DROPIN"; fi
  env -u NEEDRESTART_SUSPEND needrestart -r l -b >/dev/null || fail "needrestart failed to run with $NR_DROPIN."
  log "needrestart set to restart services using outdated libraries automatically"
}

# ============================================================================
# Module: docker
# ============================================================================
# live-restore keeps containers running while dockerd stops, restarts or is upgraded
# (upgrades across patch releases; see the Docker documentation). It can be enabled with a
# reload (SIGHUP), so running containers are never stopped by this module.
DOCKER_DAEMON_JSON="/etc/docker/daemon.json"

docker_is_snap() { command -v snap >/dev/null 2>&1 && snap list docker >/dev/null 2>&1; }
docker_installed() { command -v dockerd >/dev/null 2>&1 || docker_is_snap; }

# live-restore given as a dockerd flag: setting it in daemon.json too would stop dockerd from starting.
# Looks at the unit's ExecStart, its Environment= and EnvironmentFile= (e.g. DOCKER_OPTS="--live-restore"
# expanded via $DOCKER_OPTS), and the arguments of the running dockerd.
docker_flag_live_restore() {
  local pid f
  systemctl show docker -p ExecStart --value 2>/dev/null | grep -q -- '--live-restore' && return 0
  systemctl show docker -p Environment --value 2>/dev/null | grep -q -- '--live-restore' && return 0
  while read -r f; do
    f="${f#-}"
    [[ -f "$f" ]] && grep -Eq '^[^#]*--live-restore' "$f" && return 0
  done < <(systemctl show docker -p EnvironmentFiles --value 2>/dev/null | tr ' ' '\n' | grep '^-\?/' || true)
  pid="$(systemctl show docker -p MainPID --value 2>/dev/null || true)"
  if [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 0 )) && [[ -r "/proc/$pid/cmdline" ]]; then
    tr '\0' '\n' < "/proc/$pid/cmdline" | grep -q -- '^--live-restore' && return 0
  fi
  return 1
}

docker_swarm_active() {
  [[ "$(timeout 15 docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)" == active ]]
}

docker_live_restore_running() {
  [[ "$(timeout 15 docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)" == true ]]
}

# State of live-restore in daemon.json: missing (no file / empty), absent (no key), on, off (key not true),
# invalid, unknown (no parser)
docker_json_live_restore() {
  local f="$DOCKER_DAEMON_JSON"
  if [[ ! -f "$f" ]] || [[ -z "$(tr -d '[:space:]' < "$f")" ]]; then echo missing; return 0; fi
  if command -v jq >/dev/null 2>&1; then
    jq -e 'type == "object"' "$f" >/dev/null 2>&1 || { echo invalid; return 0; }
    if jq -e '."live-restore" == true' "$f" >/dev/null 2>&1; then echo on
    elif jq -e 'has("live-restore")' "$f" >/dev/null 2>&1; then echo off; else echo absent; fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
print("invalid" if not isinstance(d, dict) else ("on" if d.get("live-restore") is True else ("off" if "live-restore" in d else "absent")))' "$f" 2>/dev/null || echo invalid
  else
    echo unknown
  fi
}

# Current live-restore state of this host: on / off (file, dockerd flag or running daemon)
live_restore_current() {
  local v
  if systemctl is-active --quiet docker 2>/dev/null; then
    v="$(timeout 15 docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)" || v=""
    case "$v" in true) echo on; return 0 ;; false) echo off; return 0 ;; esac
  fi
  docker_flag_live_restore && { echo "set by a dockerd flag"; return 0; }
  case "$(docker_json_live_restore)" in
    on) echo on ;;
    unknown) echo unknown ;;
    *) echo off ;;
  esac
}

# Make sure daemon.json can be read (jq or python3) before deciding anything; apply mode only
docker_json_reader() {
  [[ "$(docker_json_live_restore)" == unknown ]] && pkg_install jq
  return 0
}

LR_ALL_WARNING="Docker live-restore together with automatic updates from all APT sources: new Docker CE minor versions (e.g. 29.9 -> 29.10) are installed automatically, but live-restore only covers patch upgrades. After such an upgrade, containers that kept running may no longer be managed by Docker and must be stopped and started by hand. To avoid this, use --auto-update security or --live-restore no."

# live-restore will be on after this run
live_restore_in_effect() {
  docker_installed || return 1
  # The module changes it only for yes/no, never when a dockerd flag sets it, never for the snap,
  # and does not enable it in Swarm mode; otherwise the current state stays.
  if sel docker && [[ -n "$CFG_LIVE_RESTORE" ]] && ! docker_is_snap && ! docker_flag_live_restore; then
    if [[ "$CFG_LIVE_RESTORE" == no ]]; then return 1; fi
    if ! { systemctl is-active --quiet docker 2>/dev/null && docker_swarm_active; }; then return 0; fi
  fi
  [[ "$(live_restore_current)" != off ]]
}

# Automatic updates from all APT sources will be in effect after this run
auto_update_all_in_effect() {
  if sel autoupdate; then
    [[ "$CFG_AUTO_UPDATE" == all ]]
  else
    [[ -f "$UU_DROPIN" ]] && grep -qF '"origin=*"' "$UU_DROPIN"
  fi
}

check_docker() {
  docker_installed || na "Docker is not installed"
  docker_is_snap && na "Docker is installed as a snap (set live-restore in its daemon.json manually)"
  local state running=0
  systemctl is-active --quiet docker 2>/dev/null && running=1
  if [[ -z "$CFG_LIVE_RESTORE" ]]; then
    ok "live-restore left as it is (currently $(live_restore_current)); change with --live-restore yes|no"
    return 0
  fi
  if [[ "$(docker_json_live_restore)" == unknown ]]; then
    need "install jq to read $DOCKER_DAEMON_JSON, then set live-restore to $CFG_LIVE_RESTORE"
    return 0
  fi
  if [[ "$CFG_LIVE_RESTORE" == yes ]]; then
    if docker_flag_live_restore; then
      if (( running )) && ! docker_live_restore_running; then
        printf '    ! live-restore is set (to false) as a dockerd flag or environment variable; change it there\n'
      else
        ok "live-restore is set on the dockerd command line"
      fi
      return 0
    fi
    if (( running )) && docker_swarm_active; then na "Swarm mode is active; it does not support live-restore"; fi
    state="$(docker_json_live_restore)"
    if [[ "$state" == missing || "$state" == absent ]] && (( running )) && docker_live_restore_running; then
      ok "live-restore is active (set outside $DOCKER_DAEMON_JSON; the file is left alone)"
      return 0
    fi
    case "$state" in
      on) ok "live-restore enabled in $DOCKER_DAEMON_JSON" ;;
      invalid) need "$DOCKER_DAEMON_JSON is not a valid JSON object (fix it by hand first)" ;;
      *) need "enable live-restore in $DOCKER_DAEMON_JSON" ;;
    esac
    if (( running )); then
      if docker_live_restore_running; then ok "running Docker daemon has live-restore"; else need "reload Docker to apply live-restore"; fi
    fi
  else
    if docker_flag_live_restore; then
      printf '    ! live-restore is set as a dockerd flag or environment variable; remove it there to turn it off\n'
      return 0
    fi
    state="$(docker_json_live_restore)"
    case "$state" in
      on) need "remove live-restore from $DOCKER_DAEMON_JSON" ;;
      invalid) need "$DOCKER_DAEMON_JSON is not a valid JSON object (fix it by hand first)" ;;
      *) ok "live-restore is off in $DOCKER_DAEMON_JSON" ;;
    esac
    if (( running )) && docker_live_restore_running && [[ "$state" != on ]]; then
      need "reload Docker to turn live-restore off"
    fi
  fi
}

# Write a modified daemon.json: $1 = jq filter. Validated first; mode and other settings are kept.
docker_json_rewrite() {
  local filter="$1" tmp mode
  pkg_install jq
  tmp="$(mktemp)"
  if [[ -f "$DOCKER_DAEMON_JSON" && -n "$(tr -d '[:space:]' < "$DOCKER_DAEMON_JSON")" ]]; then
    jq "$filter" "$DOCKER_DAEMON_JSON" > "$tmp" || { rm -f -- "$tmp"; fail "Cannot update $DOCKER_DAEMON_JSON"; }
  else
    jq -n "{} | $filter" > "$tmp" || { rm -f -- "$tmp"; fail "Cannot create $DOCKER_DAEMON_JSON"; }
  fi
  # Docker 23+ can validate a configuration file without touching the running daemon
  if dockerd --help 2>&1 | grep -q -- '--validate'; then
    if ! dockerd --validate --config-file "$tmp" >"$RUN_DIR/dockerd-validate" 2>&1; then
      rm -f -- "$tmp"
      fail "dockerd rejects the configuration ($(tr '\n' ' ' < "$RUN_DIR/dockerd-validate")); $DOCKER_DAEMON_JSON left unchanged."
    fi
  fi
  mode=644
  [[ -f "$DOCKER_DAEMON_JSON" ]] && mode="$(stat -c '%a' "$DOCKER_DAEMON_JSON")"
  install -d -m 755 /etc/docker
  write_if_changed "$tmp" "$DOCKER_DAEMON_JSON" "$mode" || true
  rm -f -- "$tmp"
}

# Apply the file to the running daemon with a reload (SIGHUP): never a restart, containers keep running.
# $1 = expected live-restore state after the reload (true/false)
docker_reload_to() {
  local want="$1" i
  if ! systemctl reload docker 2>/dev/null; then
    warn "Docker could not be reloaded; the setting applies at the next Docker restart."
    return 0
  fi
  mark_changed
  for (( i = 0; i < 10; i++ )); do
    [[ "$(timeout 15 docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)" == "$want" ]] && return 0
    sleep 1
  done
  warn "Docker was reloaded but live-restore is not $want yet. Check: docker info --format '{{.LiveRestoreEnabled}}' and journalctl -u docker"
}

mod_docker() {
  docker_installed || skip "Docker is not installed; nothing to do."
  docker_is_snap && skip "Docker is installed as a snap; set \"live-restore\" in /var/snap/docker/current/config/daemon.json manually."
  local running=0 state
  systemctl is-active --quiet docker 2>/dev/null && running=1

  if [[ -z "$CFG_LIVE_RESTORE" ]]; then
    log "Docker live-restore left as it is (currently $(live_restore_current)); change with --live-restore yes|no"
    return 0
  fi
  docker_json_reader

  if [[ "$CFG_LIVE_RESTORE" == no ]]; then
    if docker_flag_live_restore; then
      warn "live-restore is set as a dockerd flag or environment variable (unit ExecStart, Environment or /etc/default/docker); remove it there to turn it off."
      return 0
    fi
    state="$(docker_json_live_restore)"
    # An explicit false is needed: a reload ignores keys that are absent from the file, so just
    # deleting "live-restore" would leave the running daemon with live-restore on.
    case "$state" in
      invalid|unknown)
        fail "$DOCKER_DAEMON_JSON is not a valid JSON object; fix it first (nothing changed)."
        ;;
      on)
        docker_json_rewrite '. + {"live-restore": false}'
        log "Set \"live-restore\": false in $DOCKER_DAEMON_JSON (other settings kept)"
        ;;
      *)
        # Not enabled in the file. The running daemon may still have it from an earlier file
        # (the flag case was excluded above, including the running process's own arguments).
        if (( running )) && docker_live_restore_running; then
          docker_json_rewrite '. + {"live-restore": false}'
          log "Set \"live-restore\": false in $DOCKER_DAEMON_JSON (other settings kept)"
        else
          log "live-restore is off"
        fi
        ;;
    esac
    if (( running )) && docker_live_restore_running; then
      docker_reload_to false
    fi
    log "Docker live-restore: off (containers stop when the Docker daemon stops; restart policies decide what comes back)"
    return 0
  fi

  # CFG_LIVE_RESTORE == yes
  if docker_flag_live_restore; then
    if (( running )) && ! docker_live_restore_running; then
      warn "live-restore is set (to false) as a dockerd flag or environment variable (unit ExecStart, Environment or /etc/default/docker); change it there."
      return 0
    fi
    log "live-restore is already set on the dockerd command line"
  else
    if (( running )) && docker_swarm_active; then
      skip "This node runs Docker Swarm mode, which does not support live-restore; skipping."
    fi
    state="$(docker_json_live_restore)"
    # Running daemon already has live-restore but the file does not: it comes from a flag or
    # environment variable that the checks above could not see. Adding it to the file would make
    # the next dockerd start fail ("specified both as a flag and in the configuration file").
    if [[ "$state" == missing || "$state" == absent ]] && (( running )) && docker_live_restore_running; then
      log "live-restore is already active (set outside $DOCKER_DAEMON_JSON); leaving the file alone"
    else
      case "$state" in
        on) log "live-restore already enabled in $DOCKER_DAEMON_JSON" ;;
        missing|absent|off)
          docker_json_rewrite '. + {"live-restore": true}'
          log "Enabled live-restore in $DOCKER_DAEMON_JSON (other settings kept)"
          ;;
        *) fail "$DOCKER_DAEMON_JSON is not a valid JSON object; fix it first (nothing changed)." ;;
      esac
      if (( running )) && ! docker_live_restore_running; then
        docker_reload_to true
      fi
    fi
  fi
  (( LR_ALL_WARN )) && warn "$LR_ALL_WARNING"
  if (( running )); then
    log "Docker live-restore: on (containers keep running while the Docker daemon restarts or gets a patch upgrade)"
  else
    log "Docker is not running; live-restore takes effect when it starts"
  fi
  return 0
}

# ============================================================================
# Module: bbr
# ============================================================================
check_bbr() {
  in_container && na "kernel parameters of a container are managed by the host"
  local line
  while IFS= read -r line; do need "$line"; done < <(bbr_mismatches || true)
  [[ -f "$RUN_DIR/need.bbr" ]] || ok "BBR and network settings are active"
}

mod_bbr() {
  in_container && skip "Container detected: kernel parameters are managed by the host; skipping."
  local available tmp f need_apply=0 line
  available="$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)"
  if ! grep -qw bbr <<< "$available"; then
    modprobe tcp_bbr 2>/dev/null || true
    available="$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)"
  fi
  grep -qw bbr <<< "$available" || skip "This kernel does not support BBR; skipping."

  remove_legacy_file "$LEGACY_SYSCTL" && need_apply=1
  comment_managed_keys /etc/sysctl.conf sysctl && need_apply=1
  shopt -s nullglob
  for f in /etc/sysctl.d/*.conf; do
    [[ "$f" == "$SYSCTL_TARGET" ]] && continue
    comment_managed_keys "$f" sysctl && need_apply=1
  done
  shopt -u nullglob

  tmp="$(mktemp)"
  { echo "# $MANAGED_MARK"; bbr_desired | sed 's/=/ = /'; } > "$tmp"
  if write_if_changed "$tmp" "$SYSCTL_TARGET" 644; then need_apply=1; log "Updated $SYSCTL_TARGET"; fi
  rm -f -- "$tmp"
  echo tcp_bbr | write_content /etc/modules-load.d/bbr.conf 644 || true

  bbr_mismatches >/dev/null || need_apply=1
  if (( need_apply )); then
    sysctl -p "$SYSCTL_TARGET" >/dev/null || fail "sysctl -p $SYSCTL_TARGET failed"
    mark_changed
  fi
  if ! bbr_mismatches > "$RUN_DIR/bbr-mismatch"; then
    while IFS= read -r line; do log "sysctl mismatch: $line"; done < "$RUN_DIR/bbr-mismatch"
    fail "Some network settings did not take effect (possibly overridden by another sysctl file)."
  fi
  log "BBR enabled; network buffers sized by RAM"
}

# ============================================================================
# Module: update
# ============================================================================
check_update() {
  local n
  n="$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -c '^Inst ' || true)"
  if (( n > 0 )); then need "$n package(s) can be upgraded (based on the local package index)"; else ok "packages are up to date (based on the local package index)"; fi
}

restart_outdated_services() {
  local out ksta
  command -v needrestart >/dev/null 2>&1 || return 0
  env -u NEEDRESTART_SUSPEND NEEDRESTART_MODE=a needrestart -r a -q >/dev/null 2>&1 \
    || warn "needrestart could not restart every service; review: needrestart -r l"
  out="$(env -u NEEDRESTART_SUSPEND needrestart -r l -b 2>/dev/null || true)"
  ksta="$(awk -F': ' '/^NEEDRESTART-KSTA/ {print $2}' <<< "$out")"
  if [[ "$ksta" == 2 || "$ksta" == 3 ]]; then
    : > "$RUN_DIR/reboot"
  fi
  if grep -q '^NEEDRESTART-SVC' <<< "$out"; then
    log "Services not restarted automatically (restart them when convenient):"
    awk -F': ' '/^NEEDRESTART-SVC/ {print "    " $2}' <<< "$out"
  fi
}

mod_update() {
  local n
  rm -f -- "$RUN_DIR/apt-updated"
  apt_update_once
  n="$(apt_get -s dist-upgrade 2>/dev/null | grep -c '^Inst ' || true)"
  if (( n > 0 )); then
    log "Upgrading $n package(s)"
    apt_get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade || fail "apt-get upgrade failed"
    apt_get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade || fail "apt-get full-upgrade failed"
    mark_changed
  else
    log "Packages are up to date"
  fi
  pkg_install ca-certificates sudo
  if [[ -n "$(apt_get -s autoremove 2>/dev/null | grep '^Remv ' || true)" ]]; then
    apt_get -y -q autoremove --purge || warn "autoremove failed"
    mark_changed
  fi
  apt_get -y -q autoclean >/dev/null || true
  restart_outdated_services
  [[ -f /run/reboot-required ]] && : > "$RUN_DIR/reboot"
  return 0
}

# ============================================================================
# Interactive UI (whiptail, falling back to plain text)
# ============================================================================
ui_init() {
  local rows=0 cols=0
  UI_MODE=text
  if command -v whiptail >/dev/null 2>&1; then
    read -r rows cols < <(stty size </dev/tty 2>/dev/null || echo "0 0")
    (( rows >= 24 && cols >= 80 )) && UI_MODE=whiptail
  fi
  WT_LANG="${LANG:-C}"
  if locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then WT_LANG=C.UTF-8; fi
}

wt() {
  LANG="$WT_LANG" LC_ALL="$WT_LANG" whiptail --backtitle "server-init.sh $SCRIPT_VERSION — $OS_PRETTY" "$@" 2>&1 >/dev/tty </dev/tty
}

tty_print() { printf '%s\n' "$@" >/dev/tty; }
tty_read() { local v; IFS= read -r v </dev/tty || return 1; printf '%s' "$v"; }

cancelled() { tty_print "" "Cancelled; nothing was changed."; exit 0; }

# Return codes of the UI helpers: 0 = OK, 2 = Back, 1 = cancelled / no terminal.
# whiptail: the Cancel button is labelled "Back" (Esc also goes back). Plain text: enter < to go back.
BACK_HINT="(< = back)"

ui_msg() {
  if [[ "$UI_MODE" == whiptail ]]; then
    wt --title "$1" --msgbox "$2" 10 70 >/dev/null || true
  else
    tty_print "$2"
  fi
}

ui_yesno() {  # title text [yes-label] [no-label] → 0 yes / 1 no
  local yes="${3:-OK}" no="${4:-Cancel}" a
  if [[ "$UI_MODE" == whiptail ]]; then
    wt --title "$1" --scrolltext --yes-button "$yes" --no-button "$no" --yesno "$2" 22 76 >/dev/null
    return
  fi
  tty_print "" "== $1 ==" "$2"
  printf '%s? [y/N] ' "$yes" >/dev/tty
  a="$(tty_read)" || return 1
  [[ "${a,,}" == y || "${a,,}" == yes ]]
}

# Final confirmation of the interactive wizard → 0 run / 2 back / 1 quit
ui_confirm_run() {
  local a rc=0
  if [[ "$UI_MODE" == whiptail ]]; then
    wt --title "$1" --scrolltext --yes-button "Run" --no-button "Back" --yesno "$2" 22 76 >/dev/null || rc=$?
    (( rc == 0 )) && return 0
    return 2
  fi
  tty_print "" "== $1 ==" "$2"
  while true; do
    printf 'Run now? [r]un / [b]ack to change settings / [q]uit: ' >/dev/tty
    a="$(tty_read)" || return 1
    case "${a,,}" in
      r|run|y|yes) return 0 ;;
      b|back|"<") return 2 ;;
      q|quit|n|no) return 1 ;;
    esac
  done
}

ui_input() {  # title text default → prints the input; 2 = back
  local a
  if [[ "$UI_MODE" == whiptail ]]; then
    a="$(wt --title "$1" --ok-button "OK" --cancel-button "Back" --inputbox "$2" 14 76 "$3")" || return 2
    printf '%s' "$a"
    return 0
  fi
  tty_print "" "== $1 ==" "$2"
  printf '[%s] %s: ' "$3" "$BACK_HINT" >/dev/tty
  a="$(tty_read)" || return 1
  [[ "$a" == "<" ]] && return 2
  printf '%s' "${a:-$3}"
}

ui_menu() {  # title text default tag1 desc1 ... → prints the tag; 2 = back
  local title="$1" text="$2" def="$3"; shift 3
  if [[ "$UI_MODE" == whiptail ]]; then
    local out
    out="$(wt --title "$title" --ok-button "OK" --cancel-button "Back" --default-item "$def" --menu "$text" 20 76 10 "$@")" || return 2
    printf '%s' "$out"
    return 0
  fi
  local -a tags=() descs=()
  local i a defn=1
  while (( $# )); do tags+=("$1"); descs+=("$2"); shift 2; done
  tty_print "" "== $title ==" "$text"
  for i in "${!tags[@]}"; do
    [[ "${tags[$i]}" == "$def" ]] && defn=$((i + 1))
    printf '  %2d) %s  %s\n' $((i + 1)) "${tags[$i]}" "${descs[$i]}" >/dev/tty
  done
  while true; do
    printf 'Choice [%s] %s: ' "$defn" "$BACK_HINT" >/dev/tty
    a="$(tty_read)" || return 1
    [[ "$a" == "<" ]] && return 2
    a="${a:-$defn}"
    if [[ "$a" =~ ^[0-9]+$ ]] && (( a >= 1 && a <= ${#tags[@]} )); then
      printf '%s' "${tags[$((a - 1))]}"
      return 0
    fi
    tty_print "Invalid choice"
  done
}

ui_checklist() {  # title text tag desc ON/OFF ... → one selected tag per line; 1 = quit (first screen)
  local title="$1" text="$2"; shift 2
  if [[ "$UI_MODE" == whiptail ]]; then
    wt --title "$title" --ok-button "OK" --cancel-button "Quit" --separate-output --checklist "$text" 22 76 12 "$@"
    return
  fi
  local -a tags=() descs=() states=()
  local i tok input mark
  while (( $# )); do tags+=("$1"); descs+=("$2"); states+=("$3"); shift 3; done
  while true; do
    {
      printf '\n== %s ==\n%s\n' "$title" "$text"
      for i in "${!tags[@]}"; do
        mark=' '; [[ "${states[$i]}" == ON ]] && mark='x'
        printf '  %2d) [%s] %-11s %s\n' $((i + 1)) "$mark" "${tags[$i]}" "${descs[$i]}"
      done
      printf 'Numbers to toggle (several, space-separated), a=all, n=none, Enter=confirm, q=quit: '
    } >/dev/tty
    input="$(tty_read)" || return 1
    case "$input" in
      "") break ;;
      q|Q) return 1 ;;
      a|A) for i in "${!states[@]}"; do states[$i]=ON; done ;;
      n|N) for i in "${!states[@]}"; do states[$i]=OFF; done ;;
      *)
        for tok in $input; do
          if [[ "$tok" =~ ^[0-9]+$ ]] && (( tok >= 1 && tok <= ${#tags[@]} )); then
            i=$((tok - 1))
            if [[ "${states[$i]}" == ON ]]; then states[$i]=OFF; else states[$i]=ON; fi
          else
            tty_print "Ignoring invalid input: $tok"
          fi
        done
        ;;
    esac
  done
  for i in "${!tags[@]}"; do [[ "${states[$i]}" == ON ]] && printf '%s\n' "${tags[$i]}"; done
  return 0
}

# Prompt until the value passes validation. $1 title $2 text $3 default $4 validator function. 2 = back
prompt_valid() {
  local title="$1" text="$2" def="$3" fn="$4" v n
  while true; do
    v="$(ui_input "$title" "$text" "$def")" || return $?
    if n="$("$fn" "$v")"; then printf '%s' "$n"; return 0; fi
    ui_msg "Invalid input" "\"$v\" is invalid; please try again."
    def="$v"
  done
}

# ----------------------------------------------------------------------------
# Interactive wizard: one function per screen. Each returns 0 = next, 2 = back, 1 = quit.
# Values already entered are kept (they are the defaults when a screen is shown again).
# ----------------------------------------------------------------------------
WIZARD_STEPS=(modules timezone locale hostname ssh_port tcp_ports udp_ports docker_ports ssh_sources ssh_rate_limit swap auto_update auto_reboot live_restore)

wizard_step_applies() {
  case "$1" in
    modules) return 0 ;;
    timezone) sel time ;;
    locale) sel locale ;;
    hostname) sel hostname ;;
    ssh_port) sel ssh || sel firewall ;;
    tcp_ports|udp_ports|docker_ports|ssh_sources) sel firewall ;;
    ssh_rate_limit) sel firewall && [[ -z "$CFG_SSH_ALLOW_FROM" ]] ;;
    swap) sel swap ;;
    auto_update|auto_reboot) sel autoupdate ;;
    live_restore) sel docker && docker_installed && ! docker_is_snap ;;
    *) return 1 ;;
  esac
}

step_modules() {
  local -a items
  local m state out
  while true; do
    items=()
    for m in "${MODULE_ORDER[@]}"; do
      state=OFF
      if (( ${#SELECTED[@]} )); then
        sel "$m" && state=ON
      else
        (( MODULE_DEFAULT_ON[$m] )) && state=ON
        [[ "$m" == hostname && -n "$CFG_HOST_NAME" ]] && state=ON
      fi
      items+=("$m" "${MODULE_TITLE[$m]}" "$state")
    done
    out="$(ui_checklist "Choose what to run" "System: $OS_PRETTY (virtualization: $VIRT_DESC)
Space toggles, Enter confirms. The next screens have a Back button. Rerunning is safe: items that already comply are skipped." "${items[@]}")" || return 1
    SELECTED=()
    for m in $out; do SELECTED[$m]=1; done
    if (( ! ${#SELECTED[@]} )); then
      ui_msg "Nothing selected" "Select at least one module."
      continue
    fi
    return 0
  done
}

step_timezone() {
  local tz rc
  while true; do
    tz="$(ui_menu "Timezone" "Current timezone: $(current_timezone)" "$CFG_TIMEZONE" \
      UTC "Coordinated Universal Time (recommended for servers)" \
      America/Los_Angeles "North America Pacific, UTC-8/-7" \
      America/New_York "North America Eastern, UTC-5/-4" \
      America/Sao_Paulo "South America, UTC-3" \
      Europe/London "Western Europe, UTC+0/+1" \
      Europe/Berlin "Central Europe, UTC+1/+2" \
      Asia/Dubai "Gulf, UTC+4" \
      Asia/Kolkata "South Asia, UTC+5:30" \
      Asia/Singapore "Southeast Asia, UTC+8" \
      Asia/Tokyo "East Asia, UTC+9" \
      Australia/Sydney "Eastern Australia, UTC+10/+11" \
      custom "Enter another timezone…")" || return $?
    if [[ "$tz" == custom ]]; then
      rc=0
      tz="$(prompt_valid "Timezone" "Enter a timezone name (e.g. UTC; full list: timedatectl list-timezones)" "$CFG_TIMEZONE" norm_timezone)" || rc=$?
      (( rc == 2 )) && continue   # back to the timezone list
      (( rc == 0 )) || return "$rc"
    fi
    CFG_TIMEZONE="$tz"
    return 0
  done
}

step_locale() {
  local loc rc
  while true; do
    loc="$(ui_menu "System locale" "Current default: $(current_default_lang)" "$CFG_LOCALE" \
      en_US.UTF-8 "English (recommended; logs and errors are easy to search)" \
      C.UTF-8 "Minimal UTF-8, no generation needed" \
      en_GB.UTF-8 "English (UK formats)" \
      de_DE.UTF-8 "German" \
      fr_FR.UTF-8 "French" \
      es_ES.UTF-8 "Spanish" \
      custom "Enter another locale…")" || return $?
    if [[ "$loc" == custom ]]; then
      rc=0
      loc="$(prompt_valid "System locale" "Enter a locale (e.g. en_US.UTF-8; see /usr/share/i18n/SUPPORTED)" "$CFG_LOCALE" norm_locale)" || rc=$?
      (( rc == 2 )) && continue   # back to the locale list
      (( rc == 0 )) || return "$rc"
    fi
    CFG_LOCALE="$loc"
    return 0
  done
}

step_hostname() {
  local v
  v="$(prompt_valid "Hostname" "Enter the hostname (may be an FQDN, e.g. web1.example.com)" "${CFG_HOST_NAME:-$(current_hostname)}" norm_hostname)" || return $?
  CFG_HOST_NAME="$v"
}

step_ssh_port() {
  local v
  v="$(prompt_valid "SSH port" "SSH port (current: ${CURRENT_SSH_PORTS:-22}). After a change, the old port stays open too until you close it." "${CFG_SSH_PORT:-${CURRENT_SSH_PORTS%%,*}}" norm_port)" || return $?
  CFG_SSH_PORT="$v"
}

step_tcp_ports() {
  local v
  v="$(prompt_valid "Firewall: TCP ports" "Public TCP ports (comma-separated, ranges like 8000-8100; none = no ports). The SSH port is opened automatically; do not list it here." "${CFG_TCP_PORTS:-none}" norm_port_list)" || return $?
  CFG_TCP_PORTS="$v"
}

step_udp_ports() {
  local v
  v="$(prompt_valid "Firewall: UDP ports" "Public UDP ports (443 is used by HTTP/3; none = no ports)" "${CFG_UDP_PORTS:-none}" norm_port_list)" || return $?
  CFG_UDP_PORTS="$v"
}

step_docker_ports() {
  local v dp_now dp_def
  dp_now="$(docker_published_ports)"
  dp_def="${CFG_DOCKER_PORTS:-none}"
  # First visit and no saved choice yet: suggest the ports containers already publish, so nothing breaks
  if (( ! DOCKER_STEP_SEEN )) && [[ -n "$dp_now" && ! -v "STATE_ORIG[DOCKER_PORTS]" && -z "${CLI_KV[DOCKER_PORTS]:-}" && -z "$CFG_DOCKER_PORTS" ]]; then
    dp_def="$dp_now"
  fi
  v="$(prompt_valid "Firewall: Docker published ports" "Host ports published by Docker (docker run -p) that are reachable from outside: a list like 8080,8443, all, or none.
Currently published by running containers: ${dp_now:-none}" "$dp_def" norm_docker_ports)" || return $?
  CFG_DOCKER_PORTS="$v"
  DOCKER_STEP_SEEN=1
}

step_ssh_sources() {
  local v
  v="$(prompt_valid "Firewall: SSH sources" "Allow SSH only from these IPs/networks (comma-separated, e.g. 203.0.113.10,198.51.100.0/24).
Empty or any = from anywhere. Careful: a mistake here locks you out!" "${CFG_SSH_ALLOW_FROM:-any}" norm_cidr_list)" || return $?
  CFG_SSH_ALLOW_FROM="$v"
}

step_ssh_rate_limit() {
  local v
  v="$(ui_menu "Firewall: SSH rate limit" "More than 15 new SSH connections per minute from one source (burst 15) bans it for 5 minutes" "$CFG_SSH_RATE_LIMIT" \
    yes "On (recommended)" no "Off")" || return $?
  CFG_SSH_RATE_LIMIT="$v"
}

step_swap() {
  local v
  v="$(prompt_valid "Swap" "Size of a new swap file: auto or MiB (256–1048576). Existing swap is left unchanged." "$CFG_SWAP_SIZE" norm_swap_size)" || return $?
  CFG_SWAP_SIZE="$v"
}

step_auto_update() {
  local v
  v="$(ui_menu "Automatic update scope" "Which updates unattended-upgrades installs" "$CFG_AUTO_UPDATE" \
    all "All APT sources, including third-party ones such as nginx.org and Docker (default)" \
    security "Distribution default: official security updates only")" || return $?
  CFG_AUTO_UPDATE="$v"
}

step_auto_reboot() {
  local v
  v="$(prompt_valid "Automatic reboot" "When an update needs a reboot (e.g. a kernel update), reboot at this time: HH:MM, or off" "$CFG_AUTO_REBOOT" norm_auto_reboot)" || return $?
  CFG_AUTO_REBOOT="$v"
}

step_live_restore() {
  local v cur
  cur="$(live_restore_current)"
  v="$(ui_menu "Docker live-restore" "With live-restore, containers keep running while the Docker daemon restarts or gets a patch upgrade. Not recommended together with automatic updates from all APT sources (minor Docker upgrades are not covered). Currently: $cur" "${CFG_LIVE_RESTORE:-keep}" \
    keep "Leave as it is (currently $cur)" \
    yes "On" \
    no "Off")" || return $?
  [[ "$v" == keep ]] && v=""
  CFG_LIVE_RESTORE="$v"
}

# $1 = first (start at the module list) or last (resume at the last screen, e.g. Back from the confirmation)
interactive_setup() {
  local start="${1:-first}" n=${#WIZARD_STEPS[@]} i dir rc step
  ui_init
  if [[ "$start" == last ]]; then i=$((n - 1)); dir=-1; else i=0; dir=1; fi
  while (( i < n )); do
    if (( i < 0 )); then i=0; dir=1; fi
    step="${WIZARD_STEPS[$i]}"
    if ! wizard_step_applies "$step"; then i=$((i + dir)); continue; fi
    rc=0
    "step_$step" || rc=$?
    case "$rc" in
      0) dir=1; i=$((i + 1)) ;;
      2) dir=-1; i=$((i - 1)) ;;
      *) cancelled ;;
    esac
  done
  if sel hostname && [[ -z "$CFG_HOST_NAME" ]]; then unset 'SELECTED[hostname]'; fi
  (( ${#SELECTED[@]} )) || cancelled
}

# ============================================================================
# Plan, confirmation and execution
# ============================================================================
resolve_selection() {
  local m
  SELECTED=()
  if [[ -n "$ONLY_LIST" ]]; then
    for m in $(parse_module_list "$ONLY_LIST"); do SELECTED[$m]=1; done
    if [[ -n "${SELECTED[hostname]:-}" && -z "$CFG_HOST_NAME" ]]; then
      die "The hostname module needs --hostname NAME"
    fi
  elif (( RUN_ALL || CHECK_MODE )); then
    for m in "${MODULE_ORDER[@]}"; do
      (( MODULE_DEFAULT_ON[$m] )) && SELECTED[$m]=1
    done
    [[ -n "$CFG_HOST_NAME" ]] && SELECTED[hostname]=1
  elif (( HAVE_TTY )); then
    INTERACTIVE=1
    interactive_setup
  else
    die "No interactive terminal: choose modules with --all or --only (and add -y). See --help."
  fi
  if [[ -n "$SKIP_LIST" ]]; then
    for m in $(parse_module_list "$SKIP_LIST"); do unset 'SELECTED[$m]'; done
  fi
  (( ${#SELECTED[@]} )) || die "No modules to run."
}

sel() { [[ -n "${SELECTED[$1]:-}" ]]; }

compute_plan() {
  local first u n
  # Rebuilt on every pass (the operator may go back from the confirmation and change settings)
  PLAN_BACK=0
  ROOT_KEYS_TO_ADD=("${ROOT_KEYS_CLI[@]}")
  CLOSE_OLD_SSH_PORT="$CLOSE_OLD_CLI"
  CURRENT_SSH_PORTS="$(sshd_current_ports)"
  first="${CURRENT_SSH_PORTS%%,*}"
  TARGET_SSH_PORT="${CFG_SSH_PORT:-${first:-22}}"
  CFG_SSH_PORT="$TARGET_SSH_PORT"
  SSH_OLD_PORTS="$(port_set_minus "$CURRENT_SSH_PORTS" "$TARGET_SSH_PORT")"
  SSH_PORT_CHANGE=0
  if [[ -n "$CURRENT_SSH_PORTS" && ",$CURRENT_SSH_PORTS," != *",$TARGET_SSH_PORT,"* ]]; then SSH_PORT_CHANGE=1; fi
  PLAN_NOTES=()

  # A port change takes two steps: old and new ports both listen/open first; the old one closes after the operator confirms the new one works
  if [[ -n "$SSH_OLD_PORTS" ]] && (( ! SSH_PORT_CHANGE && ! CLOSE_OLD_SSH_PORT && INTERACTIVE && ! CHECK_MODE )) && { sel ssh || sel firewall; }; then
    if ui_yesno "Close the old SSH port?" "SSH currently listens on ports ${CURRENT_SSH_PORTS}; the target port is ${TARGET_SSH_PORT}.

If you have confirmed that root can log in on port ${TARGET_SSH_PORT}, choose \"Close old port\" to close old port(s) ${SSH_OLD_PORTS};
otherwise choose \"Keep it\"." "Close old port" "Keep it"; then
      CLOSE_OLD_SSH_PORT=1
    fi
  fi
  if [[ -n "$SSH_OLD_PORTS" ]] && (( CLOSE_OLD_SSH_PORT && ! SSH_PORT_CHANGE )); then
    SSH_LISTEN_PORTS="$TARGET_SSH_PORT"
    SELECTED[ssh]=1
    if ! in_container && nft_conf_is_ours; then SELECTED[firewall]=1; fi
    PLAN_NOTES+=("Old SSH port(s) ${SSH_OLD_PORTS} will be closed; only ${TARGET_SSH_PORT} stays")
  elif [[ -n "$SSH_OLD_PORTS" ]]; then
    SSH_LISTEN_PORTS="$(port_set "$TARGET_SSH_PORT,$SSH_OLD_PORTS")"
  else
    SSH_LISTEN_PORTS="$TARGET_SSH_PORT"
  fi
  FW_SSH_PORTS="$(norm_port_list "$SSH_LISTEN_PORTS")"

  if sel ssh && (( SSH_PORT_CHANGE )) && ! sel firewall && ! in_container; then
    if systemctl is-active --quiet nftables 2>/dev/null && nft_conf_is_ours; then
      SELECTED[firewall]=1
      PLAN_NOTES+=("Changing the SSH port requires the firewall to open it; the firewall module was added automatically")
    elif ufw_active || systemctl is-active --quiet firewalld 2>/dev/null || nft list table inet filter >/dev/null 2>&1 \
         || [[ -n "$(legacy_input_rules)" ]]; then
      if (( CHECK_MODE )); then
        PLAN_NOTES+=("Changing the SSH port requires the firewall module as well")
      else
        die "A running firewall was detected (ufw/firewalld/iptables/custom nftables). To change the SSH port, select the firewall module too, or the new port will be blocked."
      fi
    fi
  fi
  if (( SSH_PORT_CHANGE )) && sel ssh; then
    PLAN_NOTES+=("SSH adds port ${TARGET_SSH_PORT}; old port(s) ${SSH_OLD_PORTS:-none} keep listening and stay open. Once the new port works, run $SELF --only ssh,firewall --close-old-ssh-port -y to close them (an interactive rerun also asks)")
  fi

  if sel firewall && ! in_container; then
    detect_fw_conflicts
    (( ${#FW_CONFLICTS[@]} )) && PLAN_NOTES+=("Conflicting firewall tools will be removed: ${FW_CONFLICTS[*]}")
    n="$(legacy_input_rules | wc -l)"
    (( n == 0 )) || PLAN_NOTES+=("$n old iptables INPUT rule(s) will be removed (they keep blocking ports after the old firewall is uninstalled; Docker/K8s/fail2ban rules are kept)")
    [[ -n "$CFG_SSH_ALLOW_FROM" ]] && PLAN_NOTES+=("SSH will only be allowed from ${CFG_SSH_ALLOW_FROM} — make sure this includes your current IP!")
    local dp_blocked
    dp_blocked="$(docker_ports_uncovered "$(docker_published_ports)" "$CFG_DOCKER_PORTS")"
    [[ -z "$dp_blocked" ]] || PLAN_NOTES+=("Running containers publish port(s) $dp_blocked, which will NOT be reachable from outside. To keep them open add: --docker-ports ${CFG_DOCKER_PORTS:+$CFG_DOCKER_PORTS,}$dp_blocked")
  fi

  LR_ALL_WARN=0
  if live_restore_in_effect && auto_update_all_in_effect; then
    PLAN_NOTES+=("$LR_ALL_WARNING")
    LR_ALL_WARN=1
  fi

  detect_session_users
  USERS_TO_DELETE=()
  if sel users; then
    mapfile -t USERS_TO_DELETE < <(list_target_users)
    if (( ${#USERS_TO_DELETE[@]} )); then
      local desc=""
      for u in "${USERS_TO_DELETE[@]}"; do
        desc+="${desc:+, }$u"
        is_session_user "$u" && desc+=" (current login user)"
      done
      PLAN_NOTES+=("Users and their home directories will be deleted: $desc")
    fi
  fi

  ROOT_USABLE=0 ROOT_RESTRICTED=0 ROOT_COPY_FROM="" ROOT_COPY_COUNT=0
  if sel ssh || sel users; then
    ROOT_USABLE="$(usable_key_lines /root/.ssh/authorized_keys | wc -l)"
    ROOT_RESTRICTED="$(restricted_key_count /root/.ssh/authorized_keys)"
    # If the logged-in user will be deleted, always merge its keys into root (root's existing keys may not be the operator's)
    for u in "${SESSION_USERS[@]}"; do
      [[ " ${USERS_TO_DELETE[*]} " == *" $u "* ]] || continue
      n="$(usable_key_lines "$(user_home "$u")/.ssh/authorized_keys" | wc -l)"
      if (( n > 0 )); then ROOT_COPY_FROM="$u"; ROOT_COPY_COUNT="$n"; break; fi
    done
    if [[ -z "$ROOT_COPY_FROM" ]] && (( ROOT_USABLE == 0 && ${#ROOT_KEYS_TO_ADD[@]} == 0 )); then
      for u in "${SESSION_USERS[@]}" "${USERS_TO_DELETE[@]}"; do
        n="$(usable_key_lines "$(user_home "$u")/.ssh/authorized_keys" | wc -l)"
        if (( n > 0 )); then ROOT_COPY_FROM="$u"; ROOT_COPY_COUNT="$n"; break; fi
      done
    fi
    (( ROOT_RESTRICTED > 0 )) && PLAN_NOTES+=("root's authorized_keys has $ROOT_RESTRICTED cloud-image restriction line(s) (\"please log in as another user\"); they will be commented out")
    [[ -n "$ROOT_COPY_FROM" ]] && PLAN_NOTES+=("$ROOT_COPY_COUNT public key(s) of user $ROOT_COPY_FROM will be merged into root (no duplicates)")
    (( ${#ROOT_KEYS_TO_ADD[@]} )) && PLAN_NOTES+=("${#ROOT_KEYS_TO_ADD[@]} public key(s) will be added for root")
    if (( ROOT_USABLE == 0 && ROOT_COPY_COUNT == 0 && ${#ROOT_KEYS_TO_ADD[@]} == 0 )) && (( ! CHECK_MODE )); then
      if (( ALLOW_EMPTY_ROOT_KEY )); then
        PLAN_NOTES+=("root has no usable public key (--allow-empty-root-key given): login only via console!")
      elif (( INTERACTIVE )); then
        local key rc=0
        key="$(prompt_valid "root public key" "root has no usable SSH public key; you could not log in after hardening.
Paste a public key (e.g. ssh-ed25519 AAAA... you@pc):" "$PROMPTED_ROOT_KEY" norm_pubkey)" || rc=$?
        if (( rc == 2 )); then PLAN_BACK=1; return 0; fi
        (( rc == 0 )) || cancelled
        PROMPTED_ROOT_KEY="$key"
        ROOT_KEYS_TO_ADD+=("$key")
        PLAN_NOTES+=("1 public key will be added for root")
      else
        die "root has no usable SSH public key; after hardening or deleting users you could not log in. Add one with --root-key 'ssh-ed25519 AAAA...', or write it to /root/.ssh/authorized_keys first."
      fi
    fi
  fi

  # Before deleting users, confirm that sshd lets root log in with a key (AllowUsers, PermitRootLogin no, ...)
  if sel users && (( ${#USERS_TO_DELETE[@]} )); then
    local blockers
    if sel ssh; then blockers="$(root_login_blockers 1)"; else blockers="$(root_login_blockers 0)"; fi
    if [[ -n "$blockers" ]]; then
      if (( CHECK_MODE )); then
        PLAN_NOTES+=("sshd currently does not let root log in: $(paste -sd';' - <<< "$blockers")")
      else
        die "sshd settings do not let root log in with a key; deleting users would lock you out: $(paste -sd';' - <<< "$blockers")"
      fi
    fi
  elif sel ssh; then
    local blockers
    blockers="$(root_login_blockers 1)"
    [[ -z "$blockers" ]] || PLAN_NOTES+=("Note: these sshd settings block root login: $(paste -sd';' - <<< "$blockers")")
  fi
}

norm_pubkey() { valid_pubkey_line "$1" && printf '%s' "$1"; }

build_plan_text() {
  local m list="" n
  for m in "${MODULE_ORDER[@]}"; do sel "$m" && list+="  • ${MODULE_TITLE[$m]}"$'\n'; done
  PLAN_TEXT="System: $OS_PRETTY (virtualization: $VIRT_DESC)

Will run:
${list}
Settings:"
  sel time && PLAN_TEXT+=$'\n'"  Timezone: $CFG_TIMEZONE"
  sel locale && PLAN_TEXT+=$'\n'"  Locale: $CFG_LOCALE"
  sel hostname && PLAN_TEXT+=$'\n'"  Hostname: $CFG_HOST_NAME"
  if sel ssh || sel firewall; then
    PLAN_TEXT+=$'\n'"  SSH port: $TARGET_SSH_PORT"
    [[ "$SSH_LISTEN_PORTS" == "$TARGET_SSH_PORT" ]] || PLAN_TEXT+=" (old port(s) ${SSH_OLD_PORTS} kept during the transition)"
  fi
  if sel firewall; then
    PLAN_TEXT+=$'\n'"  Public TCP: ${CFG_TCP_PORTS:-none}    Public UDP: ${CFG_UDP_PORTS:-none}    Docker published: ${CFG_DOCKER_PORTS:-none}"
    PLAN_TEXT+=$'\n'"  SSH sources: ${CFG_SSH_ALLOW_FROM:-anywhere}    SSH rate limit: $( [[ -n "$CFG_SSH_ALLOW_FROM" ]] && echo 'not needed' || echo "$CFG_SSH_RATE_LIMIT")"
  fi
  sel swap && PLAN_TEXT+=$'\n'"  Swap: $CFG_SWAP_SIZE (existing swap is left unchanged)"
  sel autoupdate && PLAN_TEXT+=$'\n'"  Automatic updates: $CFG_AUTO_UPDATE    Automatic reboot: $CFG_AUTO_REBOOT"
  if sel docker; then
    case "$CFG_LIVE_RESTORE" in
      yes) PLAN_TEXT+=$'\n'"  Docker live-restore: on" ;;
      no) PLAN_TEXT+=$'\n'"  Docker live-restore: off" ;;
      *) PLAN_TEXT+=$'\n'"  Docker live-restore: unchanged (currently $(live_restore_current))" ;;
    esac
  fi
  if (( ${#PLAN_NOTES[@]} )); then
    PLAN_TEXT+=$'\n\n'"Notes:"
    for n in "${PLAN_NOTES[@]}"; do PLAN_TEXT+=$'\n'"  ! $n"; done
  fi
}

confirm_plan() {
  CONFIRM_BACK=0
  (( ASSUME_YES )) && return 0
  if (( INTERACTIVE )); then
    local rc=0
    ui_confirm_run "Confirm" "$PLAN_TEXT" || rc=$?
    case "$rc" in
      0) return 0 ;;
      2) CONFIRM_BACK=1; return 0 ;;
      *) cancelled ;;
    esac
  fi
  (( HAVE_TTY )) || die "Non-interactive runs require -y/--yes."
  UI_MODE=text
  ui_yesno "Confirm" "$PLAN_TEXT" "Run" "Cancel" || cancelled
}

start_logging() {
  touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
  exec 5>&1 6>&2
  # tee/sed ignore Ctrl-C and terminal hangups so final output such as a rollback is written in full without SIGPIPE
  exec > >(trap '' INT HUP TERM; exec tee -i >(trap '' INT HUP TERM; exec sed -u 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE")) 2>&1
  TEE_PID=$!
  printf '\n===== server-init.sh %s started at %s =====\n' "$SCRIPT_VERSION" "$(ts)" >> "$LOG_FILE"
}

# Run a module in a subshell: fail/exit only ends that module.
# Never write ( ... ) || true: that disables set -e inside the subshell.
# Instead the EXIT trap records the exit code and exits 0; the parent reads it. The result goes to MODULE_RC.
MODULE_RC=0
run_in_subshell() {
  local fn="$1"
  rm -f -- "$RUN_DIR/rc"
  (
    trap 'printf "%s" "$?" > "$RUN_DIR/rc"; exit 0' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    "$fn"
  )
  MODULE_RC="$(cat "$RUN_DIR/rc" 2>/dev/null || true)"
  MODULE_RC="${MODULE_RC:-1}"
}

run_modules() {
  local m rc stop=0
  for m in "${MODULE_ORDER[@]}"; do
    sel "$m" || continue
    if (( stop )); then STATUS[$m]="notrun"; continue; fi
    CURRENT_MODULE="$m"
    section "${MODULE_TITLE[$m]}"
    run_in_subshell "mod_$m"
    rc="$MODULE_RC"
    case "$rc" in
      0) if [[ -f "$RUN_DIR/changed.$m" ]]; then STATUS[$m]="changed"; else STATUS[$m]="ok"; fi ;;
      10) STATUS[$m]="skipped" ;;
      *) STATUS[$m]="failed"; stop=1
         printf '%sModule %s failed (exit code %s); remaining modules were not run.%s\n' "$C_RED" "$m" "$rc" "$C_RST" ;;
    esac
  done
  CURRENT_MODULE="main"
}

run_checks() {
  local m rc
  printf '%sCheck mode: reads the current state only, changes nothing%s\n' "$C_BLD" "$C_RST"
  printf 'System: %s (virtualization: %s)\n' "$OS_PRETTY" "$VIRT_DESC"
  for m in "${MODULE_ORDER[@]}"; do
    sel "$m" || continue
    CURRENT_MODULE="$m"
    printf '\n  %s[%s]%s %s\n' "$C_BLD" "$m" "$C_RST" "${MODULE_TITLE[$m]}"
    run_in_subshell "check_$m"
    rc="$MODULE_RC"
    case "$rc" in
      0) if [[ -f "$RUN_DIR/need.$m" ]]; then STATUS[$m]="need"; else STATUS[$m]="ok"; fi ;;
      10) STATUS[$m]="skipped" ;;
      *) STATUS[$m]="failed" ;;
    esac
  done
  CURRENT_MODULE="main"
  local needs="" fails=""
  for m in "${MODULE_ORDER[@]}"; do
    [[ "${STATUS[$m]:-}" == need ]] && needs+="$m "
    [[ "${STATUS[$m]:-}" == failed ]] && fails+="$m "
  done
  printf '\n'
  [[ -n "$fails" ]] && printf '%sCheck errors in:%s %s\n' "$C_RED" "$C_RST" "$fails"
  if [[ -n "$needs" ]]; then
    printf 'Modules needing changes: %s\nTo apply them, run: %s --only %s\n' "$needs" "$SELF" "$(tr ' ' ',' <<< "${needs% }")"
  else
    printf '%sAll checked modules comply.%s\n' "$C_GRN" "$C_RST"
  fi
  if (( ${#PLAN_NOTES[@]} )); then
    printf '\nNotes:\n'; printf '  ! %s\n' "${PLAN_NOTES[@]}"
  fi
  # Exit codes: 0 = everything complies, 1 = check errors, 2 = changes needed
  [[ -z "$fails" ]] || return 1
  [[ -z "$needs" ]] || return 2
  return 0
}

print_summary() {
  local m s label any_fail=0
  section "Results"
  for m in "${MODULE_ORDER[@]}"; do
    sel "$m" || continue
    s="${STATUS[$m]:-notrun}"
    case "$s" in
      changed) label="${C_GRN}changed${C_RST}" ;;
      ok) label="${C_GRN}compliant${C_RST}" ;;
      skipped) label="${C_YLW}skipped${C_RST}" ;;
      failed) label="${C_RED}FAILED${C_RST}"; any_fail=1 ;;
      *) label="not run" ;;
    esac
    printf '  %-11s %-26s %s\n' "$m" "${MODULE_TITLE[$m]}" "$label"
  done
  printf '\n'
  if sel ssh || sel users; then
    if [[ "${STATUS[ssh]:-}" == changed || "${STATUS[ssh]:-}" == ok || "${STATUS[users]:-}" == changed ]]; then
      printf 'Log in with: ssh %sroot@%s (key only)\n' "$( [[ "$TARGET_SSH_PORT" != 22 ]] && printf -- '-p %s ' "$TARGET_SSH_PORT")" "$(primary_ip)"
    fi
  fi
  if [[ "$SSH_LISTEN_PORTS" != "$TARGET_SSH_PORT" ]] && { sel ssh || sel firewall; }; then
    printf '%sSSH still keeps the old port(s) (%s). Once you can log in on new port %s, run:\n    %s --only ssh,firewall --close-old-ssh-port -y%s\n' \
      "$C_YLW" "$SSH_OLD_PORTS" "$TARGET_SSH_PORT" "$SELF" "$C_RST"
  fi
  (( LR_ALL_WARN )) && printf '%sWARNING: %s%s\n' "$C_YLW" "$LR_ALL_WARNING" "$C_RST"
  [[ -f "$RUN_DIR/reboot" ]] && printf '%sA new kernel or an update requiring a reboot was installed; reboot when convenient.%s\n' "$C_YLW" "$C_RST"
  [[ -d "$BACKUP_DIR" ]] && printf 'Files were backed up before changes to: %s\n' "$BACKUP_DIR"
  printf 'Settings saved to %s; log: %s\n' "$STATE_FILE" "$LOG_FILE"
  return "$any_fail"
}

on_exit() {
  local rc=$?
  [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]] && rm -rf -- "$RUN_DIR"
  if [[ -n "$TEE_PID" ]]; then
    exec 1>&5 2>&6
    wait "$TEE_PID" 2>/dev/null || true
  fi
  exit "$rc"
}

main() {
  parse_args "$@"
  exec </dev/null
  ensure_root
  detect_os
  detect_env

  [[ -f "$STATE_FILE" ]] && load_kv_file "$STATE_FILE" 0
  [[ -n "$CONFIG_FILE" ]] && load_kv_file "$CONFIG_FILE" 1
  local k
  for k in "${!CLI_KV[@]}"; do set_setting "$k" "${CLI_KV[$k]}"; done
  validate_settings

  acquire_lock
  RUN_DIR="$(mktemp -d /run/server-init.XXXXXX)"
  BACKUP_DIR="$BACKUP_BASE/$(date +%Y%m%d-%H%M%S)"
  trap on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # The interactive menu needs the current SSH port as a default
  CURRENT_SSH_PORTS="$(sshd_current_ports)"
  ROOT_KEYS_CLI=("${ROOT_KEYS_TO_ADD[@]}")
  CLOSE_OLD_CLI="$CLOSE_OLD_SSH_PORT"
  resolve_selection

  local sel_saved m
  while true; do
    validate_settings
    sel_saved="${!SELECTED[*]}"
    compute_plan
    if (( ! PLAN_BACK )); then
      build_plan_text
      if (( CHECK_MODE )); then
        local crc=0
        run_checks || crc=$?
        exit "$crc"
      fi
      confirm_plan
      (( CONFIRM_BACK )) || break
    fi
    # Back: undo modules the plan added automatically and reopen the wizard at its last screen
    SELECTED=()
    for m in $sel_saved; do SELECTED[$m]=1; done
    interactive_setup last
  done
  # From here on the system is modified: on a terminal hangup (network drop) keep running to the end instead of being
  # killed in the middle of apt/dpkg or an SSH change; confirmation prompts that cannot read the terminal count as "no" and roll back.
  # Nothing has been changed during the selection menus, so a hangup there just exits (whiptail never hangs on a dead terminal).
  trap '' HUP
  start_logging
  printf '%s\n' "$PLAN_TEXT"

  if sel ssh || sel users; then
    CURRENT_MODULE="rootkey"
    apply_root_keys
    CURRENT_MODULE="main"
  fi
  run_modules
  save_state
  print_summary
}

if [[ "${SERVER_INIT_SOURCE_ONLY:-0}" != 1 ]]; then
  main "$@"
fi
