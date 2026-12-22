#!/usr/bin/env bash
# Idempotent installer for the MeshVPN Linux client package.
# Supports --dry-run and DESTDIR (or --destdir) for isolated testing without
# touching the host or running systemctl/ip/nft/resolvectl.
set -euo pipefail
umask 027

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

DESTDIR="${DESTDIR:-}"
BINARY_SRC="${SCRIPT_DIR}/meshvpn"
UNIT_SRC="${SCRIPT_DIR}/meshvpn.service"
BOOT_UNIT_SRC="${SCRIPT_DIR}/meshvpn-boot.service"
BIN_DEST="/usr/bin/meshvpn"
UNIT_DEST="/etc/systemd/system/meshvpn.service"
BOOT_UNIT_NAME="meshvpn-boot.service"
CONFIG_DIR="/etc/meshvpn"
STATE_DIR="/var/lib/meshvpn"
# Group whose members may use the local API socket (/run/meshvpn/agent.sock).
IPC_GROUP="meshvpn"
SYSUSERS_DEST="/etc/sysusers.d/meshvpn.conf"

PATHS_SRC=""
BUNDLE_SRC=""
TUN="mvtun0"
MARK="19798"
LAN="auto"
DNS="1.1.1.1"
GEO_SPLIT=1
GEO_DIR=""
GEO_DNS=""
GEO_MARK=""
INBOUND_REPLIES=1
MONITOR_MARK=""
LOG_LEVEL="warn"
EXPLAIN_LOG=""
DO_ENABLE=1
NO_START=0
FORCE_START=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  install.sh [options]

Installs the meshvpn binary, hardened systemd unit (CAP_NET_ADMIN + CAP_NET_RAW),
config/state directories, and optional ExecStart drop-in based on real
`meshvpn up` flags. Safe to re-run (idempotent).

When neither --paths nor --bundle is given, the installed service runs
`meshvpn up`, which uses the active enrolled bundle in the state directory
and falls back to /etc/meshvpn/paths.json if not enrolled.

Options:
  --destdir DIR          Stage files under fake root DIR (same as DESTDIR env);
                         does not run systemctl or touch host networking
  --binary PATH          Path to meshvpn binary (default: ./meshvpn next to script)
  --bin-dest PATH        Installed binary path inside DESTDIR (default: /usr/bin/meshvpn)
  --unit-dest PATH       Installed unit path inside DESTDIR (default: /etc/systemd/system/meshvpn.service)
  --config-dir DIR       Config dir inside DESTDIR (default: /etc/meshvpn)
  --state-dir DIR        State dir inside DESTDIR (default: /var/lib/meshvpn)
  --paths FILE           Copy v0 paths.json to <config-dir>/paths.json (0600) and pass --paths
  --bundle FILE          Copy signed NetworkBundle to <config-dir>/bundle.cbor (0600) and pass --bundle
  --tun NAME             TUN interface name (default: mvtun0)
  --mark VALUE           Outer-socket fwmark, decimal or 0x hex (default: 19798 / 0x4d56)
  --lan SPEC             LAN bypass: auto, off, or comma-separated CIDRs (default: auto)
  --dns HOST[:PORT]      In-tunnel DNS resolver (default: 1.1.1.1)
  --geo-split            Enable geo-split (default)
  --no-geo-split         Disable geo-split (passes --geo-split=false)
  --geo-dir DIR          Geo-split override directory (default: <config-dir>/geo)
  --geo-dns IP           Domestic IPv4 DNS resolver for geo-split (meshvpn default: 77.88.8.8)
  --geo-mark VALUE       Direct-socket fwmark, decimal or 0x hex (meshvpn default: 19799 / 0x4d57)
  --no-inbound-replies   Disable replies to inbound connections (passes --inbound-replies=false)
  --monitor-mark VALUE   Optional measurement-service fwmark (0 = disabled)
  --log-level LEVEL      Log level: trace, debug, info, warn, error (default: warn)
  --explain-log PATH     Write kernel explain snapshots to PATH
  --no-enable            Do not enable meshvpn.service
  --no-start             Do not start/restart meshvpn.service
  --start                Force start/restart even if no config is detected yet
  --dry-run              Print actions without modifying anything
  -h, --help             Show this help
EOF
}

log() { printf '%s\n' "$*"; }
die() { printf 'install.sh: ERROR: %s\n' "$*" >&2; exit 1; }

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

normalize_root() {
  local p="$1"
  if [[ "$p" == "/" ]]; then
    printf ''
  else
    printf '%s' "${p%/}"
  fi
}

require_abs_path() {
  local name="$1" val="$2"
  [[ -n "$val" && "$val" == /* ]] || die "$name must be an absolute path: $val"
  [[ "$val" != "/" ]] || die "$name must not be /"
  [[ "$val" != *"/../"* && "$val" != *"/.." && "$val" != *"/./"* && "$val" != *"/." ]] || \
    die "$name must not contain . or .. segments: $val"
  [[ "$val" != *$'\n'* && "$val" != *$'\r'* && "$val" != *$'\t'* ]] || die "$name contains control characters"
}

detect_flag_from_file() {
  local file="$1" flag="$2"
  [[ -f "$file" ]] || return 0
  sed -n -E "s/.*[[:space:]]--${flag}([[:space:]]+|=)([^[:space:]\"';]+).*/\2/p" "$file" | tail -n1
}

check_no_ctrl_or_space() {
  local name="$1" val="$2"
  [[ -n "$val" && "$val" != *[[:space:]]* && "$val" != *'"'* && "$val" != *'\'* && "$val" != *'%'* ]] || \
    die "$name contains unsupported whitespace or special characters: $val"
}

check_bin_dest() {
  local val="$1" LC_ALL=C
  [[ "$val" =~ ^[A-Za-z0-9/._-]+$ ]] || \
    die "--bin-dest must contain only [A-Za-z0-9/._-]: $val"
}

parse_uint32() {
  local name="$1" raw="$2" val
  if [[ "$raw" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
    val=$(( raw ))
  elif [[ "$raw" =~ ^[0-9]+$ ]]; then
    val=$(( 10#$raw ))
  else
    die "$name must be a non-negative 32-bit integer (decimal or 0x hex): $raw"
  fi
  (( val >= 0 && val <= 4294967295 )) || die "$name out of 32-bit range: $raw"
  printf '%s' "$val"
}

write_file_atomic() {
  local dest="$1" mode="$2" content="$3"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] write %s (mode %s)\n' "$dest" "$mode"
    return 0
  fi
  local dir tmp
  dir="$(dirname "$dest")"
  tmp="$(mktemp "${dir}/.tmp.XXXXXX")"
  if ! printf '%s' "$content" > "$tmp" || ! chmod "$mode" "$tmp" || ! mv -f "$tmp" "$dest"; then
    rm -f "$tmp"
    die "failed to write $dest"
  fi
}

install_file_atomic() {
  local src="$1" dest="$2" mode="$3"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] install -m %s %q %q\n' "$mode" "$src" "$dest"
    return 0
  fi
  local dir tmp
  dir="$(dirname "$dest")"
  tmp="$(mktemp "${dir}/.tmp.XXXXXX")"
  if ! install -m "$mode" "$src" "$tmp" || ! mv -f "$tmp" "$dest"; then
    rm -f "$tmp"
    die "failed to install $dest"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --destdir) [[ $# -ge 2 ]] || die "--destdir requires a value"; DESTDIR="$2"; shift 2 ;;
    --binary) [[ $# -ge 2 ]] || die "--binary requires a value"; BINARY_SRC="$2"; shift 2 ;;
    --bin-dest) [[ $# -ge 2 ]] || die "--bin-dest requires a value"; BIN_DEST="$2"; shift 2 ;;
    --unit-dest) [[ $# -ge 2 ]] || die "--unit-dest requires a value"; UNIT_DEST="$2"; shift 2 ;;
    --config-dir) [[ $# -ge 2 ]] || die "--config-dir requires a value"; CONFIG_DIR="$2"; shift 2 ;;
    --state-dir) [[ $# -ge 2 ]] || die "--state-dir requires a value"; STATE_DIR="$2"; shift 2 ;;
    --paths) [[ $# -ge 2 ]] || die "--paths requires a value"; PATHS_SRC="$2"; shift 2 ;;
    --bundle) [[ $# -ge 2 ]] || die "--bundle requires a value"; BUNDLE_SRC="$2"; shift 2 ;;
    --tun) [[ $# -ge 2 ]] || die "--tun requires a value"; TUN="$2"; shift 2 ;;
    --mark) [[ $# -ge 2 ]] || die "--mark requires a value"; MARK="$2"; shift 2 ;;
    --lan) [[ $# -ge 2 ]] || die "--lan requires a value"; LAN="$2"; shift 2 ;;
    --dns) [[ $# -ge 2 ]] || die "--dns requires a value"; DNS="$2"; shift 2 ;;
    --geo-split) GEO_SPLIT=1; shift ;;
    --no-geo-split) GEO_SPLIT=0; shift ;;
    --geo-dir) [[ $# -ge 2 ]] || die "--geo-dir requires a value"; GEO_DIR="$2"; shift 2 ;;
    --geo-dns) [[ $# -ge 2 ]] || die "--geo-dns requires a value"; GEO_DNS="$2"; shift 2 ;;
    --geo-mark) [[ $# -ge 2 ]] || die "--geo-mark requires a value"; GEO_MARK="$2"; shift 2 ;;
    --no-inbound-replies) INBOUND_REPLIES=0; shift ;;
    --monitor-mark) [[ $# -ge 2 ]] || die "--monitor-mark requires a value"; MONITOR_MARK="$2"; shift 2 ;;
    --log-level) [[ $# -ge 2 ]] || die "--log-level requires a value"; LOG_LEVEL="$2"; shift 2 ;;
    --explain-log) [[ $# -ge 2 ]] || die "--explain-log requires a value"; EXPLAIN_LOG="$2"; shift 2 ;;
    --no-enable) DO_ENABLE=0; shift ;;
    --no-start) NO_START=1; shift ;;
    --start) FORCE_START=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

DESTDIR="$(normalize_root "$DESTDIR")"
require_abs_path "--bin-dest" "$BIN_DEST"
require_abs_path "--unit-dest" "$UNIT_DEST"
require_abs_path "--config-dir" "$CONFIG_DIR"
require_abs_path "--state-dir" "$STATE_DIR"
CONFIG_DIR="${CONFIG_DIR%/}"
STATE_DIR="${STATE_DIR%/}"

check_bin_dest "$BIN_DEST"
check_no_ctrl_or_space "--config-dir" "$CONFIG_DIR"
check_no_ctrl_or_space "--state-dir" "$STATE_DIR"
check_no_ctrl_or_space "--lan" "$LAN"
check_no_ctrl_or_space "--dns" "$DNS"

[[ -z "$PATHS_SRC" || -z "$BUNDLE_SRC" ]] || die "--paths and --bundle are mutually exclusive"
[[ "$NO_START" -eq 0 || "$FORCE_START" -eq 0 ]] || die "--no-start and --start are mutually exclusive"
[[ "$TUN" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || die "--tun must match ^[a-zA-Z0-9_.-]{1,15}$: $TUN"

MARK_NUM="$(parse_uint32 "--mark" "$MARK")"
(( MARK_NUM != 0 )) || die "--mark must be non-zero"

GEO_MARK_NUM=19799
if [[ -n "$GEO_MARK" ]]; then
  GEO_MARK_NUM="$(parse_uint32 "--geo-mark" "$GEO_MARK")"
  (( GEO_MARK_NUM != 0 )) || die "--geo-mark must be non-zero"
fi
if [[ "$GEO_SPLIT" -eq 1 && "$GEO_MARK_NUM" -eq "$MARK_NUM" ]]; then
  die "--geo-mark must differ from --mark"
fi

MONITOR_MARK_NUM=0
if [[ -n "$MONITOR_MARK" ]]; then
  MONITOR_MARK_NUM="$(parse_uint32 "--monitor-mark" "$MONITOR_MARK")"
  if (( MONITOR_MARK_NUM != 0 )); then
    (( MONITOR_MARK_NUM != MARK_NUM )) || die "--monitor-mark must differ from --mark"
    if [[ "$GEO_SPLIT" -eq 1 && "$MONITOR_MARK_NUM" -eq "$GEO_MARK_NUM" ]]; then
      die "--monitor-mark must differ from --geo-mark"
    fi
  fi
fi

case "$LOG_LEVEL" in
  trace|debug|info|warn|error) ;;
  *) die "--log-level must be one of trace, debug, info, warn, error: $LOG_LEVEL" ;;
esac

if [[ -n "$GEO_DIR" ]]; then
  require_abs_path "--geo-dir" "$GEO_DIR"
  check_no_ctrl_or_space "--geo-dir" "$GEO_DIR"
  GEO_DIR="${GEO_DIR%/}"
fi
if [[ -n "$GEO_DNS" ]]; then
  check_no_ctrl_or_space "--geo-dns" "$GEO_DNS"
fi
EXPLAIN_DIR=""
if [[ -n "$EXPLAIN_LOG" ]]; then
  require_abs_path "--explain-log" "$EXPLAIN_LOG"
  check_no_ctrl_or_space "--explain-log" "$EXPLAIN_LOG"
  [[ "$EXPLAIN_LOG" != */ ]] || die "--explain-log must be a file path, not a directory: $EXPLAIN_LOG"
  EXPLAIN_DIR="$(dirname "$EXPLAIN_LOG")"
  case "$EXPLAIN_DIR" in
    /|/etc|/usr|/bin|/sbin|/lib|/lib64|/boot|/dev|/proc|/sys)
      die "--explain-log must not reside directly in system directory: $EXPLAIN_DIR"
      ;;
  esac
fi

[[ -f "$BINARY_SRC" && -r "$BINARY_SRC" ]] || die "missing meshvpn binary: $BINARY_SRC"
[[ -f "$UNIT_SRC" && -r "$UNIT_SRC" ]] || die "missing systemd unit: $UNIT_SRC"
[[ -f "$BOOT_UNIT_SRC" && -r "$BOOT_UNIT_SRC" ]] || die "missing systemd boot unit: $BOOT_UNIT_SRC"
if [[ -n "$PATHS_SRC" ]]; then
  [[ -f "$PATHS_SRC" && -r "$PATHS_SRC" ]] || die "missing --paths file: $PATHS_SRC"
fi
if [[ -n "$BUNDLE_SRC" ]]; then
  [[ -f "$BUNDLE_SRC" && -r "$BUNDLE_SRC" ]] || die "missing --bundle file: $BUNDLE_SRC"
fi

if [[ -z "$DESTDIR" && "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  die "root privileges are required for a live install (use DESTDIR=... or --dry-run to test)"
fi

TARGET_BIN="${DESTDIR}${BIN_DEST}"
TARGET_UNIT="${DESTDIR}${UNIT_DEST}"
TARGET_BOOT_UNIT="${DESTDIR}$(dirname "$UNIT_DEST")/${BOOT_UNIT_NAME}"
BOOT_UNIT_DEST="$(dirname "$UNIT_DEST")/${BOOT_UNIT_NAME}"
TARGET_DROPIN_DIR="${TARGET_UNIT}.d"
TARGET_DROPIN="${TARGET_DROPIN_DIR}/10-meshvpn.conf"
TARGET_CONFIG_DIR="${DESTDIR}${CONFIG_DIR}"
TARGET_GEO_DIR="${DESTDIR}${GEO_DIR:-${CONFIG_DIR}/geo}"
TARGET_STATE_DIR="${DESTDIR}${STATE_DIR}"
UNIT_NAME="$(basename "$UNIT_DEST")"
WANTS_DIR="${DESTDIR}$(dirname "$UNIT_DEST")/multi-user.target.wants"
WANTS_LINK="${WANTS_DIR}/${UNIT_NAME}"
SYSINIT_WANTS_DIR="${DESTDIR}$(dirname "$UNIT_DEST")/sysinit.target.wants"
SYSINIT_WANTS_LINK="${SYSINIT_WANTS_DIR}/${BOOT_UNIT_NAME}"

# Build the real `meshvpn up` command line.
UP_ARGS=("$BIN_DEST" "up")
if [[ -n "$PATHS_SRC" ]]; then
  UP_ARGS+=("--paths" "${CONFIG_DIR}/paths.json")
elif [[ -n "$BUNDLE_SRC" ]]; then
  UP_ARGS+=("--bundle" "${CONFIG_DIR}/bundle.cbor")
fi
if [[ "$STATE_DIR" != "/var/lib/meshvpn" ]]; then
  UP_ARGS+=("--state-dir" "$STATE_DIR")
fi
if [[ "$TUN" != "mvtun0" ]]; then
  UP_ARGS+=("--tun" "$TUN")
fi
if (( MARK_NUM != 19798 )); then
  UP_ARGS+=("--mark" "$MARK_NUM")
fi
if [[ "$LAN" != "auto" ]]; then
  UP_ARGS+=("--lan" "$LAN")
fi
if [[ "$DNS" != "1.1.1.1" ]]; then
  UP_ARGS+=("--dns" "$DNS")
fi
if [[ "$GEO_SPLIT" -eq 0 ]]; then
  UP_ARGS+=("--geo-split=false")
else
  if [[ -n "$GEO_DIR" && "$GEO_DIR" != "/etc/meshvpn/geo" ]]; then
    UP_ARGS+=("--geo-dir" "$GEO_DIR")
  fi
  if [[ -n "$GEO_DNS" ]]; then
    UP_ARGS+=("--geo-dns" "$GEO_DNS")
  fi
  if [[ -n "$GEO_MARK" && "$GEO_MARK_NUM" -ne 19799 ]]; then
    UP_ARGS+=("--geo-mark" "$GEO_MARK_NUM")
  fi
fi
if [[ "$INBOUND_REPLIES" -eq 0 ]]; then
  UP_ARGS+=("--inbound-replies=false")
fi
if (( MONITOR_MARK_NUM != 0 )); then
  UP_ARGS+=("--monitor-mark" "$MONITOR_MARK_NUM")
fi
if [[ "$LOG_LEVEL" != "warn" ]]; then
  UP_ARGS+=("--log-level" "$LOG_LEVEL")
fi
if [[ -n "$EXPLAIN_LOG" ]]; then
  UP_ARGS+=("--explain-log" "$EXPLAIN_LOG")
fi

# Build matching `meshvpn down` command for ExecStopPost.
DOWN_ARGS=("$BIN_DEST" "down")
if [[ "$STATE_DIR" != "/var/lib/meshvpn" ]]; then
  DOWN_ARGS+=("--state-dir" "$STATE_DIR")
fi
if [[ "$TUN" != "mvtun0" ]]; then
  DOWN_ARGS+=("--tun" "$TUN")
fi
if (( MARK_NUM != 19798 )); then
  DOWN_ARGS+=("--mark" "$MARK_NUM")
fi

# Collect ReadWritePaths needed under ProtectSystem=strict.
RW_PATHS=()
if [[ "$STATE_DIR" != "/var/lib/meshvpn" ]]; then
  RW_PATHS+=("$STATE_DIR")
fi
if [[ -n "$EXPLAIN_DIR" && "$EXPLAIN_DIR" != "/var/lib/meshvpn" && "$EXPLAIN_DIR" != "/run/meshvpn" && "$EXPLAIN_DIR" != "$STATE_DIR" ]]; then
  RW_PATHS+=("$EXPLAIN_DIR")
fi

# Capture previously configured tun/mark before rewriting the unit and drop-in
# so an active upgrade can use SIGKILL to keep the kill switch armed when safe.
OLD_TUN="mvtun0"
OLD_MARK="19798"
for f in "$TARGET_UNIT" "$TARGET_DROPIN"; do
  val="$(detect_flag_from_file "$f" "tun")"
  if [[ -n "$val" && "$val" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
    OLD_TUN="$val"
  fi
  val="$(detect_flag_from_file "$f" "mark")"
  if [[ -n "$val" && ( "$val" =~ ^[0-9]+$ || "$val" =~ ^0[xX][0-9a-fA-F]+$ ) ]]; then
    OLD_MARK="$(( val ))"
  fi
done

run_cmd install -d -m 0755 "$(dirname "$TARGET_BIN")"
run_cmd install -d -m 0755 "$(dirname "$TARGET_UNIT")"
run_cmd install -d -m 0700 "$TARGET_CONFIG_DIR"
run_cmd install -d -m 0700 "$TARGET_GEO_DIR"
run_cmd install -d -m 0700 "$TARGET_STATE_DIR"
if [[ -n "$EXPLAIN_DIR" && ! -d "${DESTDIR}${EXPLAIN_DIR}" ]]; then
  run_cmd install -d -m 0700 "${DESTDIR}${EXPLAIN_DIR}"
fi

install_file_atomic "$BINARY_SRC" "$TARGET_BIN" 0755

# The local API group (ADR-0039 §12 D1). Users are never added to it here.
# A staged image gets it from systemd-sysusers at boot.
TARGET_SYSUSERS="${DESTDIR}${SYSUSERS_DEST}"
run_cmd install -d -m 0755 "$(dirname "$TARGET_SYSUSERS")"
write_file_atomic "$TARGET_SYSUSERS" 0644 "g ${IPC_GROUP} -"$'\n'
# SupplementaryGroups= lets the agent hand the socket to the group without
# CAP_CHOWN. Naming a missing group would keep the service from starting, so
# the line is written only once the group is certain to exist.
group_line="SupplementaryGroups=${IPC_GROUP}"$'\n'
if [[ -z "$DESTDIR" && "$DRY_RUN" -eq 0 ]]; then
  if ! getent group "$IPC_GROUP" >/dev/null 2>&1; then
    groupadd --system "$IPC_GROUP" || true
  fi
  if ! getent group "$IPC_GROUP" >/dev/null 2>&1; then
    log "WARNING: could not create group ${IPC_GROUP}; the local API will be unavailable"
    group_line=""
  fi
fi

if [[ -n "$PATHS_SRC" ]]; then
  install_file_atomic "$PATHS_SRC" "${TARGET_CONFIG_DIR}/paths.json" 0600
fi
if [[ -n "$BUNDLE_SRC" ]]; then
  install_file_atomic "$BUNDLE_SRC" "${TARGET_CONFIG_DIR}/bundle.cbor" 0600
fi

# Install the base unit file unmodified when binary path matches /usr/bin/meshvpn,
# otherwise rewrite the binary path in ExecStart/ExecStopPost.
unit_content="$(sed \
  -e "s#/usr/bin/meshvpn#${BIN_DEST}#g" \
  "$UNIT_SRC")"
write_file_atomic "$TARGET_UNIT" 0644 "${unit_content}"$'\n'

boot_unit_content="$(cat "$BOOT_UNIT_SRC")"
boot_unit_content="${boot_unit_content//\/var\/lib\/meshvpn\/killswitch.nft/${STATE_DIR}/killswitch.nft}"
boot_unit_content="${boot_unit_content//\/usr\/bin\/meshvpn/${BIN_DEST}}"
boot_unit_content="${boot_unit_content//\/etc\/meshvpn\/no-boot-lock/${CONFIG_DIR}/no-boot-lock}"
boot_unit_content="${boot_unit_content//multi-user.target.wants\/meshvpn.service/multi-user.target.wants/${UNIT_NAME}}"
write_file_atomic "$TARGET_BOOT_UNIT" 0644 "${boot_unit_content}"$'\n'

# Write a deterministic drop-in that overrides ExecStart/ExecStopPost with the
# chosen flags (and removes any hard-coded --paths so enrolled bundles work by
# default). Always regenerated so re-running install.sh updates flags cleanly.
run_cmd install -d -m 0755 "$TARGET_DROPIN_DIR"
exec_start_cmd="${UP_ARGS[*]}"
exec_stop_cmd="${DOWN_ARGS[*]}"
rw_line=""
if (( ${#RW_PATHS[@]} > 0 )); then
  rw_line="ReadWritePaths=${RW_PATHS[*]}"$'\n'
fi
dropin_content="# Managed by MeshVPN install.sh. Re-run install.sh to update flags.
[Service]
ExecStart=
ExecStart=${exec_start_cmd}
ExecStopPost=
ExecStopPost=/bin/sh -c '[ \"\$SERVICE_RESULT\" = success ] && [ \"\$(systemctl is-system-running 2>/dev/null)\" != stopping ] && exec ${exec_stop_cmd}; exit 0'
${group_line}${rw_line}"
write_file_atomic "$TARGET_DROPIN" 0644 "$dropin_content"

if [[ -n "$DESTDIR" ]]; then
  if [[ "$DO_ENABLE" -eq 1 ]]; then
    run_cmd install -d -m 0755 "$WANTS_DIR"
    run_cmd ln -sfn "$UNIT_DEST" "$WANTS_LINK"
    run_cmd install -d -m 0755 "$SYSINIT_WANTS_DIR"
    run_cmd ln -sfn "$BOOT_UNIT_DEST" "$SYSINIT_WANTS_LINK"
  else
    if [[ -L "$WANTS_LINK" ]]; then
      run_cmd rm -f "$WANTS_LINK"
    fi
    if [[ -L "$SYSINIT_WANTS_LINK" ]]; then
      run_cmd rm -f "$SYSINIT_WANTS_LINK"
    fi
  fi
  log "staged MeshVPN client under ${DESTDIR}:"
  log "  binary:    ${TARGET_BIN}"
  log "  unit:      ${TARGET_UNIT}"
  log "  boot unit: ${TARGET_BOOT_UNIT}"
  log "  drop-in:   ${TARGET_DROPIN}"
  log "  sysusers:  ${TARGET_SYSUSERS}"
  log "  config:    ${TARGET_CONFIG_DIR}"
  log "  state:     ${TARGET_STATE_DIR}"
  exit 0
fi

if ! command -v systemctl >/dev/null 2>&1; then
  log "installed files (systemctl not found; skipping service reload/enable/start)"
  exit 0
fi

run_cmd systemctl daemon-reload
if [[ "$DO_ENABLE" -eq 1 ]]; then
  run_cmd systemctl enable "$UNIT_NAME" "$BOOT_UNIT_NAME"
fi

has_config=0
if [[ -n "$PATHS_SRC" || -n "$BUNDLE_SRC" ]]; then
  has_config=1
elif [[ -f "${TARGET_CONFIG_DIR}/paths.json" ]]; then
  has_config=1
elif [[ -f "${TARGET_STATE_DIR}/bundle.cbor" || -f "${TARGET_STATE_DIR}/state.json" ]]; then
  has_config=1
fi

if [[ "$NO_START" -eq 1 ]]; then
  log "installed ${UNIT_NAME} (not started due to --no-start)"
elif [[ "$has_config" -eq 1 || "$FORCE_START" -eq 1 ]]; then
  restart_policy="$(systemctl show -p Restart --value "$UNIT_NAME" 2>/dev/null || true)"
  if systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null && \
     [[ "$OLD_TUN" == "$TUN" && "$OLD_MARK" == "$MARK_NUM" ]] && \
     [[ "$restart_policy" == "on-failure" || "$restart_policy" == "always" ]]; then
    # Fail-closed upgrade: SIGKILL leaves the nftables kill switch and policy
    # rules in place (SERVICE_RESULT=signal, so ExecStopPost skips `down`), and
    # systemd auto-restarts the new binary which re-adopts them atomically.
    run_cmd systemctl kill --signal=SIGKILL --kill-who=main "$UNIT_NAME"
    log "installed and triggered fail-closed restart of ${UNIT_NAME} (SIGKILL keeps kill switch armed)"
  else
    run_cmd systemctl restart "$UNIT_NAME"
    log "installed and started ${UNIT_NAME} (note: systemctl restart sends SIGTERM, which briefly removes the kill switch if it was running)"
  fi
else
  log "installed ${UNIT_NAME} (not started: no enrollment or paths.json found yet)"
  log "next steps:"
  log "  ${BIN_DEST} keygen"
  log "  ${BIN_DEST} enroll <invite.json | meshvpn-invite:...>"
  log "  systemctl start ${UNIT_NAME}"
  log "or place a legacy v0 paths.json at ${CONFIG_DIR}/paths.json (mode 0600) and start ${UNIT_NAME}."
fi
if [[ -n "$group_line" ]]; then
  log "to let a user control the agent without root: usermod -aG ${IPC_GROUP} <user>"
fi
