#!/usr/bin/env bash
set -euo pipefail

# Build the MeshVPN Android AAR (via gomobile bind) and APK (via Gradle).
# Requires Go, gomobile/gobind, Android SDK, Android NDK, JDK 17+, and Gradle
# (or a generated ./gradlew wrapper inside client/android/).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLIENT_DIR="$(cd "${ANDROID_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${CLIENT_DIR}/.." && pwd)"

OUT_AAR="${OUT_AAR:-${ANDROID_DIR}/app/libs/meshvpn-core.aar}"
GO_TARGETS="${GO_TARGETS:-android/arm64}"
ANDROID_API="${ANDROID_API:-24}"
JAVA_PKG="${JAVA_PKG:-org.meshvpn.core}"
# Matches CLIENT_TAGS in the umbrella Makefile.
CLIENT_TAGS="${CLIENT_TAGS:-with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor}"
BUILD_TYPE="debug"
DO_AAR=1
DO_APK=1

usage() {
  cat <<'EOF'
Usage: build.sh [options]

Options:
  --aar-only    Build only app/libs/meshvpn-core.aar via gomobile bind
  --apk-only    Build only the APK via Gradle (expects AAR to already exist)
  --debug       Build debug APK (default)
  --release     Build release APK (unsigned unless signing is configured)
  -h, --help    Show this help

Environment overrides:
  GO_TARGETS    gomobile targets (default: android/arm64)
  ANDROID_API   Android API level for gomobile (default: 24)
  JAVA_PKG      Java package prefix for gomobile (default: org.meshvpn.core)
  CLIENT_TAGS   Go build tags (default: umbrella Makefile CLIENT_TAGS)
  OUT_AAR       Output AAR path (default: android/app/libs/meshvpn-core.aar)
  ANDROID_HOME  Path to Android SDK (or ANDROID_SDK_ROOT)
  ANDROID_NDK_HOME Path to Android NDK
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --aar-only) DO_APK=0 ;;
    --apk-only) DO_AAR=0 ;;
    --debug) BUILD_TYPE="debug" ;;
    --release) BUILD_TYPE="release" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required tool '$1' not found in PATH" >&2
    exit 1
  fi
}

check_android_sdk() {
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [[ -z "$sdk" || ! -d "$sdk" ]]; then
    echo "error: set ANDROID_HOME (or ANDROID_SDK_ROOT) to your Android SDK directory" >&2
    exit 1
  fi
  export ANDROID_HOME="$sdk"
  export ANDROID_SDK_ROOT="$sdk"
}

if [[ "$DO_AAR" -eq 1 ]]; then
  need_cmd go
  need_cmd gomobile
  check_android_sdk

  if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
    echo "error: set ANDROID_NDK_HOME to your Android NDK directory (required by gomobile bind)" >&2
    exit 1
  fi
  export ANDROID_NDK_HOME

  if [[ ! -d "${REPO_ROOT}/engine/third_party/sing-box-lx" ]]; then
    echo "error: missing ${REPO_ROOT}/engine/third_party/sing-box-lx (run 'make engine-src' in umbrella repo)" >&2
    exit 1
  fi

  mkdir -p "$(dirname "${OUT_AAR}")"
  echo "Building AAR: ${OUT_AAR} (targets=${GO_TARGETS}, api=${ANDROID_API}, tags=${CLIENT_TAGS})"
  (
    cd "${CLIENT_DIR}"
    gomobile bind \
      -target="${GO_TARGETS}" \
      -androidapi="${ANDROID_API}" \
      -javapkg="${JAVA_PKG}" \
      -tags="${CLIENT_TAGS}" \
      -ldflags="-s -w" \
      -o "${OUT_AAR}" \
      ./androidvpn
  )
fi

if [[ "$DO_APK" -eq 1 ]]; then
  check_android_sdk
  if [[ ! -f "${OUT_AAR}" ]]; then
    echo "error: missing AAR at ${OUT_AAR}; run without --apk-only or with --aar-only first" >&2
    exit 1
  fi

  local_gradle=""
  if [[ -x "${ANDROID_DIR}/gradlew" ]]; then
    local_gradle="${ANDROID_DIR}/gradlew"
  elif command -v gradle >/dev/null 2>&1; then
    local_gradle="gradle"
  else
    echo "error: neither ./gradlew nor 'gradle' found; install Gradle 8.9+ or run 'gradle wrapper' in ${ANDROID_DIR}" >&2
    exit 1
  fi

  task="assembleDebug"
  if [[ "$BUILD_TYPE" == "release" ]]; then
    task="assembleRelease"
  fi

  # Map GO_TARGETS (e.g. android/arm64,android/arm) to Android ABI filters.
  abis=""
  IFS=',' read -ra targets <<< "${GO_TARGETS}"
  for t in "${targets[@]}"; do
    case "$t" in
      android/arm64) abis="${abis:+${abis},}arm64-v8a" ;;
      android/arm)   abis="${abis:+${abis},}armeabi-v7a" ;;
      android/amd64) abis="${abis:+${abis},}x86_64" ;;
      android/386)   abis="${abis:+${abis},}x86" ;;
    esac
  done
  abi_prop=()
  if [[ -n "$abis" ]]; then
    abi_prop=("-PmeshvpnAbis=${abis}")
  fi

  echo "Running ${local_gradle} testDebugUnitTest ${task} ${abi_prop[*]:-}"
  (
    cd "${ANDROID_DIR}"
    "${local_gradle}" testDebugUnitTest "${task}" "${abi_prop[@]}"
  )
fi
