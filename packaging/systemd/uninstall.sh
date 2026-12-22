#!/usr/bin/env bash
# Idempotent uninstaller for the MeshVPN Linux client package.
# Stops/disables the service and removes TUN, policy routes, nftables kill
# switch, and systemd-resolved settings. Use --purge to also delete config
# and state directories.
#
# Supports --dry-run and DESTDIR (or --destdir) for isolated testing without
# touching the host or running systemctl/ip/nft/resolvectl.
set -euo pipefail

DESTDIR="${DESTDIR:-}"
BIN_DEST="/usr/bin/meshvpn"
UNIT_DEST="/etc/systemd/system/meshvpn.service"
CONFIG_DIR="/etc/meshvpn"
STATE_DIR="/var/lib/meshvpn"
RUN_DIR="/run/meshvpn"
TUN_OVERRIDE=""
MARK_OVERRIDE=""
PURGE=0
DRY_RUN=0

NFT_TABLE="meshvpn_client"

usage() {
  cat <<'EOF'
Usage:
  uninstall.sh [options]

Stops and disables meshvpn.service, runs `meshvpn down` (with direct ip/nft/
resolvectl fallback if needed) so no routes, nftables kill switch table, TUN
interface, or DNS rules remain, and removes the binary and systemd unit.
Safe to re-run (idempotent).

Options:
  --destdir DIR       Uninstall from fake root DIR (same as DESTDIR env);
                      does not run systemctl or touch host networking
  --bin-dest PATH     Installed binary path inside DESTDIR (default: /usr/bin/meshvpn)
  --unit-dest PATH    Installed unit path inside DESTDIR (default: /etc/systemd/system/meshvpn.service)
  --config-dir DIR    Config dir inside DESTDIR (default: /etc/meshvpn)
  --state-dir DIR     State dir inside DESTDIR (default: /var/lib/meshvpn)
  --run-dir DIR       Runtime dir inside DESTDIR (default: /run/meshvpn)
  --tun NAME          Override TUN interface name for cleanup (auto-detected from unit)
  --mark VALUE        Override fwmark/table/priority for cleanup (auto-detected from unit)
  --purge             Also delete config and state directories (keys, enrollment, paths.json)
  --dry-run           Print actions without modifying anything
  -h, --help          Show this help
EOF
}

log() { printf '%s\n' "$*"; }
warn() { printf 'uninstall.sh: WARNING: %s\n' "$*" >&2; }
die() { printf 'uninstall.sh: ERROR: %s\n' "$*" >&2; exit 1; }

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
}

assert_safe_purge_dir() {
  local label="$1" target="$2"
  [[ -n "$target" && "$target" != "/" ]] || die "refusing to purge unsafe ${label} path: $target"
  [[ "$target" != *"/../"* && "$target" != *"/.." && "$target" != *"/./"* && "$target" != *"/." ]] || \
    die "refusing to purge path containing . or .. segments: $target"
  local base
  base="$(basename -- "$target")"
  [[ "$base" == "meshvpn" ]] || \
    die "refusing to purge ${label} directory '$target': basename must be 'meshvpn' (got '$base')"
  case "$target" in
    /|/etc|/var|/var/lib|/usr|/bin|/sbin|/lib|/lib64|/boot|/dev|/proc|/sys|/run|/tmp|/home|/root|/opt|/srv|/mnt|/media)
      die "refusing to purge system directory: $target"
      ;;
  esac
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
  (( val > 0 && val <= 4294967295 )) || die "$name out of valid range: $raw"
  printf '%s' "$val"
}

detect_flag_from_file() {
  local file="$1" flag="$2"
  [[ -f "$file" ]] || return 0
  sed -n -E "s/.*[[:space:]]--${flag}([[:space:]]+|=)([^[:space:]\"';]+).*/\2/p" "$file" | tail -n1
}

detect_tun_and_mark() {
  local tun="mvtun0" mark="19798" val f
  for f in "$TARGET_UNIT" "$TARGET_DROPIN"; do
    val="$(detect_flag_from_file "$f" "tun")"
    if [[ -n "$val" && "$val" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
      tun="$val"
    fi
    val="$(detect_flag_from_file "$f" "mark")"
    if [[ -n "$val" && ( "$val" =~ ^[0-9]+$ || "$val" =~ ^0[xX][0-9a-fA-F]+$ ) ]]; then
      mark="$(( val ))"
    fi
  done
  if [[ -n "$TUN_OVERRIDE" ]]; then
    [[ "$TUN_OVERRIDE" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || die "--tun invalid: $TUN_OVERRIDE"
    tun="$TUN_OVERRIDE"
  fi
  if [[ -n "$MARK_OVERRIDE" ]]; then
    mark="$(parse_uint32 "--mark" "$MARK_OVERRIDE")"
  fi
  DETECTED_TUN="$tun"
  DETECTED_MARK="$mark"
}

fallback_net_cleanup() {
  local tun="$1" mark="$2"
  local rc=0
  if command -v ip >/dev/null 2>&1; then
    if ip link show dev "$tun" >/dev/null 2>&1; then
      if command -v resolvectl >/dev/null 2>&1; then
        run_cmd resolvectl revert "$tun" || true
      fi
      run_cmd ip link del dev "$tun" || rc=1
    fi
    local fam script
    script="$(printf 'rule del priority %d\nrule del priority %d\nrule del priority %d\nrule del priority %d\nroute flush table %d\n' \
      "$mark" "$(( mark - 1 ))" "$(( mark - 2 ))" "$(( mark - 3 ))" "$mark")"
    for fam in -4 -6; do
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] ip %s -force -batch - (priorities %d..%d, table %d)\n' \
          "$fam" "$(( mark - 3 ))" "$mark" "$mark"
      else
        ip "$fam" -force -batch - <<< "$script" >/dev/null 2>&1 || true
      fi
    done
  fi
  if command -v nft >/dev/null 2>&1; then
    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
      run_cmd nft delete table inet "$NFT_TABLE" || rc=1
    fi
  fi
  return "$rc"
}

verify_net_clean() {
  local tun="$1" mark="$2"
  local dirty=0
  if command -v nft >/dev/null 2>&1; then
    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
      warn "nftables table inet ${NFT_TABLE} is still present"
      dirty=1
    fi
  fi
  if command -v ip >/dev/null 2>&1; then
    if ip link show dev "$tun" >/dev/null 2>&1; then
      warn "TUN interface ${tun} is still present"
      dirty=1
    fi
    local fam p
    for fam in -4 -6; do
      for p in "$mark" "$(( mark - 1 ))" "$(( mark - 2 ))" "$(( mark - 3 ))"; do
        if ip "$fam" rule show priority "$p" 2>/dev/null | grep -q .; then
          warn "policy rule (${fam}) at priority ${p} is still present"
          dirty=1
        fi
      done
    done
  fi
  return "$dirty"
}

safe_rm_rf() {
  local target="$1"
  assert_safe_purge_dir "target" "$target"
  if [[ -L "$target" ]]; then
    die "refusing to recursively remove symlink: $target"
  fi
  if [[ -e "$target" ]]; then
    run_cmd rm -rf "$target"
  fi
}

remove_if_file_or_link() {
  local target="$1"
  if [[ -f "$target" || -L "$target" ]]; then
    run_cmd rm -f "$target"
  fi
}

rmdir_if_empty() {
  local dir="$1"
  if [[ -d "$dir" && ! -L "$dir" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] rmdir --ignore-fail-on-non-empty %q\n' "$dir"
    else
      rmdir --ignore-fail-on-non-empty "$dir"
    fi
  fi
}

remove_run_dir() {
  local run_dir="$1"
  [[ -n "$run_dir" && "$run_dir" != "/" ]] || die "refusing to clean unsafe path: $run_dir"
  if [[ -L "$run_dir" ]]; then
    warn "refusing to traverse symlink runtime dir: ${run_dir}"
    return 0
  fi
  if [[ ! -d "$run_dir" ]]; then
    return 0
  fi
  # A socket is left behind when the agent was killed.
  if [[ -S "${run_dir}/agent.sock" ]]; then
    run_cmd rm -f "${run_dir}/agent.sock"
  fi
  local geo_dir="${run_dir}/geo"
  if [[ -L "$geo_dir" ]]; then
    warn "refusing to traverse symlink runtime geo dir: ${geo_dir}"
  elif [[ -d "$geo_dir" ]]; then
    remove_if_file_or_link "${geo_dir}/geo-ip.json"
    remove_if_file_or_link "${geo_dir}/geo-domain.json"
    rmdir_if_empty "$geo_dir"
  fi
  rmdir_if_empty "$run_dir"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --destdir) [[ $# -ge 2 ]] || die "--destdir requires a value"; DESTDIR="$2"; shift 2 ;;
    --bin-dest) [[ $# -ge 2 ]] || die "--bin-dest requires a value"; BIN_DEST="$2"; shift 2 ;;
    --unit-dest) [[ $# -ge 2 ]] || die "--unit-dest requires a value"; UNIT_DEST="$2"; shift 2 ;;
    --config-dir) [[ $# -ge 2 ]] || die "--config-dir requires a value"; CONFIG_DIR="$2"; shift 2 ;;
    --state-dir) [[ $# -ge 2 ]] || die "--state-dir requires a value"; STATE_DIR="$2"; shift 2 ;;
    --run-dir) [[ $# -ge 2 ]] || die "--run-dir requires a value"; RUN_DIR="$2"; shift 2 ;;
    --tun) [[ $# -ge 2 ]] || die "--tun requires a value"; TUN_OVERRIDE="$2"; shift 2 ;;
    --mark) [[ $# -ge 2 ]] || die "--mark requires a value"; MARK_OVERRIDE="$2"; shift 2 ;;
    --purge) PURGE=1; shift ;;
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
require_abs_path "--run-dir" "$RUN_DIR"
CONFIG_DIR="${CONFIG_DIR%/}"
STATE_DIR="${STATE_DIR%/}"
RUN_DIR="${RUN_DIR%/}"

if [[ -z "$DESTDIR" && "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  die "root privileges are required for a live uninstall (use DESTDIR=... or --dry-run to test)"
fi

TARGET_BIN="${DESTDIR}${BIN_DEST}"
TARGET_UNIT="${DESTDIR}${UNIT_DEST}"
BOOT_UNIT_NAME="meshvpn-boot.service"
TARGET_BOOT_UNIT="${DESTDIR}$(dirname "$UNIT_DEST")/${BOOT_UNIT_NAME}"
TARGET_DROPIN_DIR="${TARGET_UNIT}.d"
TARGET_DROPIN="${TARGET_DROPIN_DIR}/10-meshvpn.conf"
TARGET_CONFIG_DIR="${DESTDIR}${CONFIG_DIR}"
TARGET_STATE_DIR="${DESTDIR}${STATE_DIR}"
TARGET_RUN_DIR="${DESTDIR}${RUN_DIR}"
UNIT_NAME="$(basename "$UNIT_DEST")"
WANTS_LINK="${DESTDIR}$(dirname "$UNIT_DEST")/multi-user.target.wants/${UNIT_NAME}"
SYSINIT_WANTS_LINK="${DESTDIR}$(dirname "$UNIT_DEST")/sysinit.target.wants/${BOOT_UNIT_NAME}"

if [[ "$PURGE" -eq 1 ]]; then
  assert_safe_purge_dir "--config-dir" "$CONFIG_DIR"
  assert_safe_purge_dir "--state-dir" "$STATE_DIR"
  assert_safe_purge_dir "--config-dir" "$TARGET_CONFIG_DIR"
  assert_safe_purge_dir "--state-dir" "$TARGET_STATE_DIR"
fi

DETECTED_TUN="mvtun0"
DETECTED_MARK="19798"
detect_tun_and_mark

net_err=0
if [[ -z "$DESTDIR" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
    run_cmd systemctl disable "$UNIT_NAME" "$BOOT_UNIT_NAME" >/dev/null 2>&1 || true
    run_cmd systemctl reset-failed "$UNIT_NAME" "$BOOT_UNIT_NAME" >/dev/null 2>&1 || true
  fi

  if [[ -x "$TARGET_BIN" ]]; then
    if ! run_cmd "$TARGET_BIN" down --state-dir "$STATE_DIR" --tun "$DETECTED_TUN" --mark "$DETECTED_MARK"; then
      warn "meshvpn down returned non-zero; attempting direct fallback cleanup"
      fallback_net_cleanup "$DETECTED_TUN" "$DETECTED_MARK" || net_err=1
    fi
  else
    fallback_net_cleanup "$DETECTED_TUN" "$DETECTED_MARK" || net_err=1
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    verify_net_clean "$DETECTED_TUN" "$DETECTED_MARK" || net_err=1
  fi

  # Abort BEFORE deleting the binary, unit, or state so recovery stays possible.
  if [[ "$net_err" -ne 0 ]]; then
    die "aborting uninstall before removing ${TARGET_BIN}, unit, or state because network/kill switch cleanup failed (see warnings above)"
  fi
fi

# Remove enablement symlinks, drop-in, units, boot kill switch file, binary, and runtime directory.
if [[ -L "$SYSINIT_WANTS_LINK" || -e "$SYSINIT_WANTS_LINK" ]]; then
  run_cmd rm -f "$SYSINIT_WANTS_LINK"
fi
if [[ -L "$WANTS_LINK" || -e "$WANTS_LINK" ]]; then
  run_cmd rm -f "$WANTS_LINK"
fi
if [[ -e "$TARGET_DROPIN" || -L "$TARGET_DROPIN" ]]; then
  run_cmd rm -f "$TARGET_DROPIN"
fi
rmdir_if_empty "$TARGET_DROPIN_DIR"
if [[ -e "$TARGET_BOOT_UNIT" || -L "$TARGET_BOOT_UNIT" ]]; then
  run_cmd rm -f "$TARGET_BOOT_UNIT"
fi
if [[ -e "$TARGET_UNIT" || -L "$TARGET_UNIT" ]]; then
  run_cmd rm -f "$TARGET_UNIT"
fi
if [[ ! -L "$TARGET_STATE_DIR" ]]; then
  remove_if_file_or_link "${TARGET_STATE_DIR}/killswitch.nft"
fi
if [[ -e "$TARGET_BIN" || -L "$TARGET_BIN" ]]; then
  run_cmd rm -f "$TARGET_BIN"
fi
remove_run_dir "$TARGET_RUN_DIR"
# The meshvpn group is kept: removing it could leave files owned by a bare gid
# that a later, unrelated group would reuse.
remove_if_file_or_link "${DESTDIR}/etc/sysusers.d/meshvpn.conf"

if [[ "$PURGE" -eq 1 ]]; then
  safe_rm_rf "$TARGET_CONFIG_DIR"
  safe_rm_rf "$TARGET_STATE_DIR"
fi

if [[ -z "$DESTDIR" ]] && command -v systemctl >/dev/null 2>&1; then
  run_cmd systemctl daemon-reload
fi

if [[ -n "$DESTDIR" ]]; then
  log "uninstalled MeshVPN client from ${DESTDIR}"
else
  log "uninstalled MeshVPN client (no routes, nftables table, TUN, or DNS rules left)"
fi
if [[ "$PURGE" -eq 0 ]]; then
  log "kept ${TARGET_CONFIG_DIR} and ${TARGET_STATE_DIR} (pass --purge to remove them)"
fi
