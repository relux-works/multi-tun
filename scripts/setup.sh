#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST_OS="$(uname -s)"
HOST_ARCH_RAW="$(uname -m)"

PROJECT_NAME="wave-tun"
VLESS_CLI_NAME="wave-tun"
CONFIGURATOR_CLI_NAME="wave-tun-configurator"
TUN_WAVE_COMPAT_NAME="tun-wave"
TUN_WAVE_CONFIGURATOR_COMPAT_NAME="tun-wave-configurator"
VLESS_COMPAT_NAME="vless-tun"
SSH_PROXY_CLI_NAME="ssh-proxy"
OPENCONNECT_CLI_NAME="openconnect-tun"
DUMP_CLI_NAME="dump"
CISCO_DUMP_COMPAT_NAME="cisco-dump"
VPN_CORE_CLI_NAME="vpn-core"
ANDROID_RELEASE_CLI_NAME="android-release"
VPN_AUTH_CLI_NAME="vpn-auth"
VPN_AUTH_PACKAGE_DIR="$PROJECT_ROOT/desktop/cmd/vpn-auth"

BIN_DIR="$HOME/.local/bin"
GLOBAL_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/wave-tun"
GLOBAL_CONFIG_PATH="$GLOBAL_CONFIG_DIR/config.json"
LEGACY_TUN_WAVE_CONFIG_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/tun-wave/config.json"
LEGACY_GLOBAL_CONFIG_PATH="${XDG_CONFIG_HOME:-$HOME/.config}/vless-tun/config.json"
if [[ ! -f "$GLOBAL_CONFIG_PATH" && -f "$LEGACY_TUN_WAVE_CONFIG_PATH" ]]; then
  GLOBAL_CONFIG_PATH="$LEGACY_TUN_WAVE_CONFIG_PATH"
  GLOBAL_CONFIG_DIR="$(dirname "$GLOBAL_CONFIG_PATH")"
elif [[ ! -f "$GLOBAL_CONFIG_PATH" && -f "$LEGACY_GLOBAL_CONFIG_PATH" ]]; then
  GLOBAL_CONFIG_PATH="$LEGACY_GLOBAL_CONFIG_PATH"
  GLOBAL_CONFIG_DIR="$(dirname "$GLOBAL_CONFIG_PATH")"
fi
SSH_PROXY_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ssh-proxy"
SSH_PROXY_CONFIG_PATH="$SSH_PROXY_CONFIG_DIR/config.json"
LEGACY_CONFIG_PATH="$PROJECT_ROOT/configs/local.json"
EXAMPLE_CONFIG_PATH="$PROJECT_ROOT/configs/local.example.json"
SSH_PROXY_EXAMPLE_CONFIG_PATH="$PROJECT_ROOT/configs/ssh-proxy.example.json"
RELEASES_DIR="$PROJECT_ROOT/artifacts/releases"
CHECK_HOMEBREW_OPENCONNECT_ONLY=0
INSTALL_VPN_CONFIG_SKILL_ONLY=0

usage() {
  cat <<'EOF'
Usage: ./scripts/setup.sh [--mac-arch host|arm64|amd64]
       ./scripts/setup.sh --install-vpn-config-skill

Defaults to a full host-native setup on macOS.

Options:
  --mac-arch host     Build for the current macOS host architecture (default)
  --mac-arch arm64    Build macOS Apple Silicon artifacts
  --mac-arch amd64    Build macOS Intel artifacts
  --check-homebrew-openconnect
                      Verify the Homebrew-owned openconnect launch linkage and
                      reinstall it only when the launch check fails
  --install-vpn-config-skill
                      Install only the bundled vpn-config skill and agent links

When a non-host macOS architecture is requested, setup switches to artifact-only
cross-build mode:
  - desktop binaries are written to artifacts/releases/
  - ~/.local/bin links are not changed
  - tool installation and config wiring are skipped
EOF
}

normalize_mac_arch() {
  local value="$1"
  case "$value" in
    host|auto)
      printf '%s\n' "$HOST_MAC_ARCH"
      ;;
    arm64|aarch64)
      printf 'arm64\n'
      ;;
    amd64|x86_64)
      printf 'amd64\n'
      ;;
    *)
      return 1
      ;;
  esac
}

build_output_path() {
  local binary_name="$1"
  if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
    printf '%s/%s-%s\n' "$RELEASES_DIR" "$binary_name" "$TARGET_TRIPLE"
  else
    printf '%s/%s\n' "$PROJECT_ROOT" "$binary_name"
  fi
}

go_build_desktop_binary() {
  local output_path="$1"
  local package_path="$2"
  if [[ "$HOST_OS" == "Darwin" && -n "${TARGET_GOARCH:-}" ]]; then
    if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
      CGO_ENABLED=0 GOOS=darwin GOARCH="$TARGET_GOARCH" go build -o "$output_path" "$package_path"
    else
      GOOS=darwin GOARCH="$TARGET_GOARCH" go build -o "$output_path" "$package_path"
    fi
  else
    go build -o "$output_path" "$package_path"
  fi
}

HOST_MAC_ARCH=""
if [[ "$HOST_OS" == "Darwin" ]]; then
  case "$HOST_ARCH_RAW" in
    arm64|aarch64)
      HOST_MAC_ARCH="arm64"
      ;;
    x86_64|amd64)
      HOST_MAC_ARCH="amd64"
      ;;
    *)
      echo "  ERROR: unsupported macOS host architecture: $HOST_ARCH_RAW"
      exit 1
      ;;
  esac
fi

REQUESTED_MAC_ARCH="host"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mac-arch)
      if [[ $# -lt 2 ]]; then
        echo "  ERROR: --mac-arch requires one of: host, arm64, amd64"
        usage
        exit 1
      fi
      REQUESTED_MAC_ARCH="$2"
      shift 2
      ;;
    --check-homebrew-openconnect)
      CHECK_HOMEBREW_OPENCONNECT_ONLY=1
      shift
      ;;
    --install-vpn-config-skill)
      INSTALL_VPN_CONFIG_SKILL_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "  ERROR: unknown argument: $1"
      usage
      exit 1
      ;;
  esac
done

TARGET_MAC_ARCH=""
TARGET_GOARCH=""
TARGET_TRIPLE=""
CROSS_BUILD_ONLY="0"
if [[ "$HOST_OS" == "Darwin" ]]; then
  TARGET_MAC_ARCH="$(normalize_mac_arch "$REQUESTED_MAC_ARCH")" || {
    echo "  ERROR: unsupported --mac-arch value: $REQUESTED_MAC_ARCH"
    usage
    exit 1
  }
  TARGET_GOARCH="$TARGET_MAC_ARCH"
  TARGET_TRIPLE="darwin-$TARGET_GOARCH"
  if [[ "$TARGET_MAC_ARCH" != "$HOST_MAC_ARCH" ]]; then
    CROSS_BUILD_ONLY="1"
  fi
elif [[ "$REQUESTED_MAC_ARCH" != "host" && "$REQUESTED_MAC_ARCH" != "auto" ]]; then
  echo "  ERROR: --mac-arch is only supported on macOS hosts for now"
  exit 1
fi

echo "=== $PROJECT_NAME Setup ==="
if [[ "$HOST_OS" == "Darwin" ]]; then
  echo "  Host macOS arch   -> $HOST_MAC_ARCH"
  echo "  Target macOS arch -> $TARGET_MAC_ARCH"
  if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
    echo "  Mode              -> cross-build artifacts only"
  else
    echo "  Mode              -> full host-native setup"
  fi
fi

ensure_brew_formula() {
  local formula="$1"
  local binary="${2:-$1}"
  if command -v "$binary" >/dev/null 2>&1; then
    return 0
  fi
  if command -v brew >/dev/null 2>&1; then
    echo "Installing $formula..."
    brew install "$formula"
  else
    echo "  WARNING: $binary is not installed and Homebrew was not found"
  fi
}

repair_stale_homebrew_openconnect() {
  if ! command -v brew >/dev/null 2>&1; then
    return 0
  fi

  local active_openconnect
  active_openconnect="$(command -v openconnect 2>/dev/null || true)"
  [[ -n "$active_openconnect" ]] || return 0

  local brew_openconnect_prefix
  brew_openconnect_prefix="$(brew --prefix openconnect 2>/dev/null || true)"
  [[ -n "$brew_openconnect_prefix" ]] || return 0

  local brew_openconnect
  brew_openconnect="$brew_openconnect_prefix/bin/openconnect"
  [[ -x "$brew_openconnect" ]] || return 0
  [[ "$active_openconnect" -ef "$brew_openconnect" ]] || return 0

  if "$brew_openconnect" --version >/dev/null 2>&1; then
    echo "Homebrew openconnect launch check passed."
    return 0
  fi

  echo "Homebrew openconnect did not launch; reinstalling it to repair linked libraries..."
  brew reinstall openconnect
  if ! "$brew_openconnect" --version; then
    echo "  ERROR: Homebrew openconnect is still not launchable after reinstall"
    exit 1
  fi
  echo "Homebrew openconnect launch check passed after reinstall."
}

ensure_pipx_package() {
  local package="$1"
  local binary="${2:-$1}"
  if command -v "$binary" >/dev/null 2>&1; then
    return 0
  fi
  if command -v pipx >/dev/null 2>&1; then
    echo "Installing $package..."
    pipx install "$package" || pipx upgrade "$package" || true
  else
    echo "  WARNING: $binary is not installed because pipx is unavailable"
  fi
}

require_swift() {
  if command -v swift >/dev/null 2>&1; then
    return 0
  fi
  echo "  ERROR: swift is not installed; install Xcode Command Line Tools before running setup so vpn-auth can be built"
  exit 1
}

resolve_swift_release_binary() {
  local package_dir="$1"
  local binary_name="$2"
  local release_path="$package_dir/.build/release/$binary_name"
  if [[ -x "$release_path" ]]; then
    printf '%s\n' "$release_path"
    return 0
  fi

  release_path="$(find "$package_dir/.build" -path "*/release/$binary_name" -type f -perm -111 2>/dev/null | head -n 1 || true)"
  if [[ -n "$release_path" ]]; then
    printf '%s\n' "$release_path"
    return 0
  fi

  return 1
}

if [[ "$CHECK_HOMEBREW_OPENCONNECT_ONLY" == "1" ]]; then
  if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
    echo "Skipping Homebrew openconnect launch check in cross-build mode."
  else
    repair_stale_homebrew_openconnect
  fi
  exit 0
fi

if [[ "$INSTALL_VPN_CONFIG_SKILL_ONLY" == "1" ]]; then
  exec "$PROJECT_ROOT/scripts/install-vpn-config-skill.sh"
fi

if [[ "$CROSS_BUILD_ONLY" != "1" ]]; then
  ensure_brew_formula ripgrep rg
  ensure_brew_formula pipx pipx
  ensure_brew_formula sing-box sing-box
  ensure_brew_formula openconnect openconnect
  ensure_brew_formula oath-toolkit oathtool
  ensure_brew_formula totp-cli totp-cli
  ensure_brew_formula zbar zbarimg

  require_swift

  if ! command -v python3 >/dev/null 2>&1; then
    ensure_brew_formula python python3
  fi

  ensure_pipx_package vpn-slice vpn-slice

  if ! command -v security >/dev/null 2>&1; then
    echo "  WARNING: macOS security CLI is not available; keychain-backed openconnect setup will not work"
  fi

  repair_stale_homebrew_openconnect
fi

echo "Building $VLESS_CLI_NAME binary..."
cd "$PROJECT_ROOT"
VLESS_OUTPUT_PATH="$(build_output_path "$VLESS_CLI_NAME")"
SSH_PROXY_OUTPUT_PATH="$(build_output_path "$SSH_PROXY_CLI_NAME")"
OPENCONNECT_OUTPUT_PATH="$(build_output_path "$OPENCONNECT_CLI_NAME")"
DUMP_OUTPUT_PATH="$(build_output_path "$DUMP_CLI_NAME")"
VPN_CORE_OUTPUT_PATH="$(build_output_path "$VPN_CORE_CLI_NAME")"
ANDROID_RELEASE_OUTPUT_PATH="$(build_output_path "$ANDROID_RELEASE_CLI_NAME")"
VPN_AUTH_OUTPUT_PATH="$(build_output_path "$VPN_AUTH_CLI_NAME")"
if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
  mkdir -p "$RELEASES_DIR"
fi

go_build_desktop_binary "$VLESS_OUTPUT_PATH" ./desktop/cmd/wave-tun/
echo "Building $SSH_PROXY_CLI_NAME binary..."
go_build_desktop_binary "$SSH_PROXY_OUTPUT_PATH" ./desktop/cmd/ssh-proxy/
if [[ -d "$PROJECT_ROOT/desktop/cmd/openconnect-tun" ]]; then
  echo "Building $OPENCONNECT_CLI_NAME binary..."
  go_build_desktop_binary "$OPENCONNECT_OUTPUT_PATH" ./desktop/cmd/openconnect-tun/
fi
echo "Building $DUMP_CLI_NAME binary..."
go_build_desktop_binary "$DUMP_OUTPUT_PATH" ./desktop/cmd/dump/
echo "Building $VPN_CORE_CLI_NAME binary..."
go_build_desktop_binary "$VPN_CORE_OUTPUT_PATH" ./desktop/cmd/vpn-core/
echo "Building $ANDROID_RELEASE_CLI_NAME binary..."
go_build_desktop_binary "$ANDROID_RELEASE_OUTPUT_PATH" ./android/ops/cmd/android-release/

if [[ "$CROSS_BUILD_ONLY" == "1" ]]; then
  cp "$VLESS_OUTPUT_PATH" "$(build_output_path "$TUN_WAVE_COMPAT_NAME")"
  cp "$VLESS_OUTPUT_PATH" "$(build_output_path "$VLESS_COMPAT_NAME")"
  cp "$DUMP_OUTPUT_PATH" "$(build_output_path "$CISCO_DUMP_COMPAT_NAME")"
  echo "Cross-build artifacts:"
  echo "  $VLESS_OUTPUT_PATH"
  echo "  $(build_output_path "$TUN_WAVE_COMPAT_NAME")"
  echo "  $(build_output_path "$VLESS_COMPAT_NAME")"
  echo "  $SSH_PROXY_OUTPUT_PATH"
  if [[ -f "$OPENCONNECT_OUTPUT_PATH" ]]; then
    echo "  $OPENCONNECT_OUTPUT_PATH"
  fi
  echo "  $DUMP_OUTPUT_PATH"
  echo "  $(build_output_path "$CISCO_DUMP_COMPAT_NAME")"
  echo "  $VPN_CORE_OUTPUT_PATH"
  echo "  $ANDROID_RELEASE_OUTPUT_PATH"
  echo
  echo "Cross-arch mode intentionally skips:"
  echo "  ~/.local/bin installation"
  echo "  config wiring"
  echo "  vpn-auth Swift helper build"
  echo
  echo "Use host-native setup on the destination Mac to install the full toolchain there."
  exit 0
fi

echo "Building $VPN_AUTH_CLI_NAME binary..."
if ! swift build -c release --package-path "$VPN_AUTH_PACKAGE_DIR"; then
  echo "  Retrying $VPN_AUTH_CLI_NAME build after cleaning stale SwiftPM cache..."
  swift package --package-path "$VPN_AUTH_PACKAGE_DIR" clean >/dev/null 2>&1 || rm -rf "$VPN_AUTH_PACKAGE_DIR/.build"
  swift build -c release --package-path "$VPN_AUTH_PACKAGE_DIR"
fi
VPN_AUTH_RELEASE_BIN="$(resolve_swift_release_binary "$VPN_AUTH_PACKAGE_DIR" "$VPN_AUTH_CLI_NAME")" || {
  echo "  ERROR: built $VPN_AUTH_CLI_NAME binary was not found under $VPN_AUTH_PACKAGE_DIR/.build"
  exit 1
}
cp "$VPN_AUTH_RELEASE_BIN" "$VPN_AUTH_OUTPUT_PATH"
chmod +x "$VPN_AUTH_OUTPUT_PATH"

install_standalone_binary() {
  local src_path="$1"
  local dest_name="$2"
  local stage_dir="$BIN_DIR/.${dest_name}.stage.$$"
  mkdir -p "$stage_dir"
  cp "$src_path" "$stage_dir/$dest_name"
  chmod 0755 "$stage_dir/$dest_name"
  if [[ "$HOST_OS" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
    codesign -f -s - -i "$dest_name" "$stage_dir/$dest_name" >/dev/null 2>&1 || true
  fi
  mv -f "$stage_dir/$dest_name" "$BIN_DIR/$dest_name"
  rmdir "$stage_dir" 2>/dev/null || rm -rf "$stage_dir"
}

install_relative_alias() {
  local target_name="$1"
  local alias_name="$2"
  local tmp_link="$BIN_DIR/.${alias_name}.link.$$"
  rm -f "$tmp_link"
  ln -s "$target_name" "$tmp_link"
  mv -f "$tmp_link" "$BIN_DIR/$alias_name"
}

mkdir -p "$BIN_DIR"
install_standalone_binary "$VLESS_OUTPUT_PATH" "$VLESS_CLI_NAME"
install_relative_alias "$VLESS_CLI_NAME" "$CONFIGURATOR_CLI_NAME"
install_relative_alias "$VLESS_CLI_NAME" "$TUN_WAVE_COMPAT_NAME"
install_relative_alias "$VLESS_CLI_NAME" "$TUN_WAVE_CONFIGURATOR_COMPAT_NAME"
install_relative_alias "$VLESS_CLI_NAME" "$VLESS_COMPAT_NAME"
ln -sf "$VLESS_CLI_NAME" "$PROJECT_ROOT/$TUN_WAVE_COMPAT_NAME"
ln -sf "$VLESS_CLI_NAME" "$PROJECT_ROOT/$VLESS_COMPAT_NAME"
install_standalone_binary "$SSH_PROXY_OUTPUT_PATH" "$SSH_PROXY_CLI_NAME"
if [[ -f "$OPENCONNECT_OUTPUT_PATH" ]]; then
  install_standalone_binary "$OPENCONNECT_OUTPUT_PATH" "$OPENCONNECT_CLI_NAME"
fi
install_standalone_binary "$DUMP_OUTPUT_PATH" "$DUMP_CLI_NAME"
install_relative_alias "$DUMP_CLI_NAME" "$CISCO_DUMP_COMPAT_NAME"
install_standalone_binary "$VPN_CORE_OUTPUT_PATH" "$VPN_CORE_CLI_NAME"
install_standalone_binary "$ANDROID_RELEASE_OUTPUT_PATH" "$ANDROID_RELEASE_CLI_NAME"
install_standalone_binary "$VPN_AUTH_OUTPUT_PATH" "$VPN_AUTH_CLI_NAME"
echo "  Binary -> $BIN_DIR/$VLESS_CLI_NAME"
echo "  Alias  -> $BIN_DIR/$CONFIGURATOR_CLI_NAME"
echo "  Alias  -> $BIN_DIR/$TUN_WAVE_COMPAT_NAME"
echo "  Alias  -> $BIN_DIR/$TUN_WAVE_CONFIGURATOR_COMPAT_NAME"
echo "  Alias  -> $BIN_DIR/$VLESS_COMPAT_NAME"
echo "  Binary -> $BIN_DIR/$SSH_PROXY_CLI_NAME"
if [[ -f "$OPENCONNECT_OUTPUT_PATH" ]]; then
  echo "  Binary -> $BIN_DIR/$OPENCONNECT_CLI_NAME"
fi
echo "  Binary -> $BIN_DIR/$DUMP_CLI_NAME"
echo "  Alias  -> $BIN_DIR/$CISCO_DUMP_COMPAT_NAME"
echo "  Binary -> $BIN_DIR/$VPN_CORE_CLI_NAME"
echo "  Binary -> $BIN_DIR/$ANDROID_RELEASE_CLI_NAME"
echo "  Binary -> $BIN_DIR/$VPN_AUTH_CLI_NAME"

if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "  WARNING: $BIN_DIR is not in your PATH"
fi

mkdir -p "$GLOBAL_CONFIG_DIR"
if [[ -f "$LEGACY_CONFIG_PATH" && ! -f "$GLOBAL_CONFIG_PATH" ]]; then
  mv "$LEGACY_CONFIG_PATH" "$GLOBAL_CONFIG_PATH"
  echo "  Moved config -> $GLOBAL_CONFIG_PATH"
elif [[ ! -f "$GLOBAL_CONFIG_PATH" ]]; then
  cp "$EXAMPLE_CONFIG_PATH" "$GLOBAL_CONFIG_PATH"
  echo "  Created example config -> $GLOBAL_CONFIG_PATH"
else
  echo "  Config -> $GLOBAL_CONFIG_PATH"
fi

mkdir -p "$SSH_PROXY_CONFIG_DIR"
if [[ ! -f "$SSH_PROXY_CONFIG_PATH" ]]; then
  cp "$SSH_PROXY_EXAMPLE_CONFIG_PATH" "$SSH_PROXY_CONFIG_PATH"
  echo "  Created SSH proxy example config -> $SSH_PROXY_CONFIG_PATH"
else
  echo "  SSH proxy config -> $SSH_PROXY_CONFIG_PATH"
fi

"$PROJECT_ROOT/scripts/install-vpn-config-skill.sh"

echo
echo "Done. Installed $(git -C "$PROJECT_ROOT" describe --tags --always 2>/dev/null || echo 'unknown')"
echo
echo "Next steps:"
echo "  edit $GLOBAL_CONFIG_PATH"
echo "  $VLESS_CLI_NAME setup --source-url 'vless://...'"
echo "  $VLESS_CLI_NAME refresh"
echo "  $VLESS_CLI_NAME render"
echo "  $SSH_PROXY_CLI_NAME setup --host 'ssh-alias' --server dedicated --force"
echo "  $VPN_CORE_CLI_NAME install"
echo "  $ANDROID_RELEASE_CLI_NAME setup"
echo "  $OPENCONNECT_CLI_NAME setup --vpn-name 'Corp VPN'"
echo "  $OPENCONNECT_CLI_NAME inspect-profiles"
echo "  $DUMP_CLI_NAME start"
