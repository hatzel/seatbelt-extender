#!/bin/bash
# Install Seatbelt-Extender and its example into macOS system OpenCode config.
# This writes /usr/local/lib/seatbelt-extender and
# /Library/Application Support/opencode, and requires administrator
# authorization. It never overwrites an existing managed opencode.json(c).
set -euo pipefail

readonly MANAGED_DIR="/Library/Application Support/opencode"
readonly TARGET_CONFIG="$MANAGED_DIR/opencode.jsonc"
readonly ALTERNATE_CONFIG="$MANAGED_DIR/opencode.json"

usage() {
  cat <<'EOF'
Usage: ./scripts/install-managed-config.sh [--dry-run | --upgrade-runtime]

Build and install the native helper and TypeScript plugin system-wide:
  /usr/local/lib/seatbelt-extender/sbx
  /usr/local/lib/seatbelt-extender/plugin/

Then install managed OpenCode configuration:
  /Library/Application Support/opencode/opencode.jsonc

The system paths are root-owned and outside every project, preventing the
"sbx binary is inside sandbox-writable root" error and agent tampering.
The plugin's per-user state defaults to {env:HOME}/.local/state/seatbelt-extender.

Run the installer from an ordinary macOS Terminal, not an agent's Seatbelted
shell: compiler and npm paths may intentionally be unavailable inside a sandbox.

Options:
  --dry-run          Print the rendered system config without building or installing.
  --upgrade-runtime  Rebuild and replace the installed sbx binary and plugin without
                     modifying /Library/Application Support/opencode/opencode.json(c).
  -h, --help         Show this help.

Optional environment overrides:
  SBX_BINARY       Source native helper (default: <checkout>/target/release/sbx)
  SBX_PLUGIN_DIR   Source plugin package (default: <checkout>/plugin)
  SBX_INSTALL_ROOT System install root (default: /usr/local/lib/seatbelt-extender)
  SBX_STATE_DIR    Per-user state path (default: {env:HOME}/.local/state/seatbelt-extender)
  SBX_CACHE_DIR    Per-user sandbox home/tmp cache (default: {env:HOME}/.cache/seatbelt-extender)
  SBX_REAL_SHELL   Shell under sbx (default: /bin/sh)

This script never overwrites an existing managed opencode.json(c). If one is
present, merge the example manually. The installed managed file contains the
non-overridable security floor and trusted agent guide; put workflow permissions
and MCP/skill/plugin policies in ~/.config/opencode/opencode.jsonc (see
plugin/examples/user-opencode.jsonc).
EOF
}

if [[ $# -gt 1 ]]; then
  usage >&2
  exit 64
fi

mode="install"
case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --dry-run)
    mode="dry-run"
    ;;
  --upgrade-runtime)
    mode="upgrade-runtime"
    ;;
  "")
    ;;
  *)
    usage >&2
    exit 64
    ;;
esac
readonly mode

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly repo_root
readonly example="$repo_root/plugin/examples/managed-opencode.jsonc"
readonly binary_source="${SBX_BINARY:-$repo_root/target/release/sbx}"
readonly plugin_source="${SBX_PLUGIN_DIR:-$repo_root/plugin}"
readonly install_root="${SBX_INSTALL_ROOT:-/usr/local/lib/seatbelt-extender}"
readonly binary="$install_root/sbx"
readonly plugin_dir="$install_root/plugin"
if [[ -z "${SBX_STATE_DIR+x}" ]]; then
  state_dir='{env:HOME}/.local/state/seatbelt-extender'
else
  state_dir="$SBX_STATE_DIR"
fi
readonly state_dir
if [[ -z "${SBX_CACHE_DIR+x}" ]]; then
  cache_dir='{env:HOME}/.cache/seatbelt-extender'
else
  cache_dir="$SBX_CACHE_DIR"
fi
readonly cache_dir
readonly real_shell="${SBX_REAL_SHELL:-/bin/sh}"
readonly stage="$repo_root/target/install-stage.$$"
readonly rendered="$stage/opencode.jsonc"
readonly binary_new="$install_root/sbx.new.$$"
readonly plugin_new="$install_root/plugin.new.$$"
readonly plugin_old="$install_root/plugin.old.$$"
staged_root_files=0

cleanup() {
  rm -rf "$stage"
  if [[ "$staged_root_files" -eq 1 ]]; then
    "${sudo_cmd[@]}" rm -rf "$binary_new" "$plugin_new" || true
  fi
}
trap cleanup EXIT

mkdir -p "$repo_root/target"
mkdir -m 700 "$stage"

if [[ "$mode" != "upgrade-runtime" ]]; then
  if [[ ! -f "$example" ]]; then
    echo "Managed example not found: $example" >&2
    exit 66
  fi
  if [[ ! -x /usr/bin/python3 ]]; then
    echo "macOS /usr/bin/python3 is required to render the managed config." >&2
    exit 69
  fi

  /usr/bin/python3 - "$example" "$rendered" "$binary" "$plugin_dir" "$state_dir" "$cache_dir" "$real_shell" <<'PY'
import os
from pathlib import Path
import sys

source, output, binary, plugin, state, cache, real_shell = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
replacements = [
    ("/absolute/trusted/path/outside/the/project/sbx", binary),
    ("/absolute/path/to/seatbelt-extender/plugin", plugin),
    ("/absolute/private/state/outside/the/project", state),
    ("/absolute/private/cache/outside/the/project", cache),
    ("/bin/sh", real_shell),
]
for placeholder, value in replacements:
    if not value or "\0" in value:
        raise ValueError(f"invalid replacement for {placeholder}")
    text = text.replace(placeholder, value)
if "/absolute/" in text:
    raise ValueError("an example path placeholder was not replaced")
Path(output).write_text(text, encoding="utf-8")
os.chmod(output, 0o600)
PY

  if [[ "$mode" == "dry-run" ]]; then
    cat "$rendered"
    exit 0
  fi
fi

if ! command -v cargo >/dev/null 2>&1; then
  toolchain="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin"
  if [[ -x "$toolchain/cargo" ]]; then
    export PATH="$toolchain:$PATH"
  fi
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "Cargo is required to build sbx. See README.md for the toolchain path." >&2
  exit 69
fi
if ! command -v npm >/dev/null 2>&1; then
  echo "npm is required to install the plugin dependencies." >&2
  exit 69
fi
if [[ $EUID -eq 0 ]]; then
  sudo_cmd=()
else
  sudo_cmd=(sudo)
fi

if [[ "$mode" == "upgrade-runtime" ]]; then
  if ! "${sudo_cmd[@]}" test -d "$install_root" || { ! "${sudo_cmd[@]}" test -e "$binary" && ! "${sudo_cmd[@]}" test -e "$plugin_dir"; }; then
    cat >&2 <<EOF
No existing system installation found at: $install_root
Run ./scripts/install-managed-config.sh without --upgrade-runtime for a fresh install.
EOF
    exit 66
  fi
else
  # Refuse to replace existing configuration or installation content. In
  # particular, do not delete providers, credentials, or unrelated policies.
  if "${sudo_cmd[@]}" test -e "$TARGET_CONFIG" || "${sudo_cmd[@]}" test -e "$ALTERNATE_CONFIG"; then
    cat >&2 <<EOF
An OpenCode managed config already exists; no managed configuration was changed.
Merge $example manually instead of overwriting it.
EOF
    exit 73
  fi
  if "${sudo_cmd[@]}" test -e "$binary" || "${sudo_cmd[@]}" test -e "$plugin_dir"; then
    cat >&2 <<EOF
The system installation already exists: $install_root
Nothing was overwritten. Use --upgrade-runtime to rebuild and replace the
runtime, or remove that installation explicitly first.
EOF
    exit 73
  fi
fi

export CARGO_HOME="${CARGO_HOME:-$repo_root/target/cargo-home}"
cargo build --release --manifest-path "$repo_root/Cargo.toml"

if [[ ! -x "$binary_source" ]]; then
  echo "Native helper is not executable: $binary_source" >&2
  exit 65
fi
if [[ ! -f "$plugin_source/package.json" ]]; then
  echo "Plugin package.json not found in: $plugin_source" >&2
  exit 66
fi
if [[ "$mode" != "upgrade-runtime" && ! -x "$real_shell" ]]; then
  echo "Configured real shell is not executable: $real_shell" >&2
  exit 65
fi

# Stage a clean copy of the plugin, excluding the checkout's node_modules.
mkdir "$stage/plugin"
cp "$plugin_source/package.json" "$plugin_source/package-lock.json" \
  "$plugin_source/tsconfig.json" "$plugin_source/.npmrc" \
  "$plugin_source/README.md" "$stage/plugin/"
cp -R "$plugin_source/src" "$plugin_source/test" \
  "$plugin_source/scripts" "$plugin_source/examples" "$stage/plugin/"
npm_config_cache="$repo_root/target/npm-cache" \
  npm --prefix "$stage/plugin" ci --ignore-scripts

if [[ "$mode" == "upgrade-runtime" ]]; then
  staged_root_files=1
  "${sudo_cmd[@]}" install -m 0755 -o root -g wheel "$binary_source" "$binary_new"
  "${sudo_cmd[@]}" install -d -m 0755 "$plugin_new"
  "${sudo_cmd[@]}" cp -R "$stage/plugin/." "$plugin_new/"
  "${sudo_cmd[@]}" chown -R root:wheel "$plugin_new"
  "${sudo_cmd[@]}" chmod -R a=rX,u+w "$plugin_new"

  "${sudo_cmd[@]}" mv -f "$binary_new" "$binary"
  if "${sudo_cmd[@]}" test -e "$plugin_dir"; then
    "${sudo_cmd[@]}" mv "$plugin_dir" "$plugin_old"
    if ! "${sudo_cmd[@]}" mv "$plugin_new" "$plugin_dir"; then
      "${sudo_cmd[@]}" mv "$plugin_old" "$plugin_dir" || true
      exit 73
    fi
    "${sudo_cmd[@]}" rm -rf "$plugin_old"
  else
    "${sudo_cmd[@]}" mv "$plugin_new" "$plugin_dir"
  fi
  staged_root_files=0

  cat <<EOF
Upgraded system runtime files (root-owned):
  $binary
  $plugin_dir/

Managed OpenCode configuration was not modified:
  $TARGET_CONFIG

Run /reload in the OpenCode TUI (or restart OpenCode) to load the upgraded
plugin. If configuration options changed in this version, compare
  ./scripts/install-managed-config.sh --dry-run
against your managed config and merge any needed updates manually.
EOF
  exit 0
fi

case "$state_dir" in
  /*) state_dir_actual="$state_dir" ;;
  \{env:HOME\}/*) state_dir_actual="$HOME${state_dir#\{env:HOME\}}" ;;
  *)
    echo "SBX_STATE_DIR must be absolute or start with {env:HOME}/" >&2
    exit 65
    ;;
esac
mkdir -p "$state_dir_actual"
chmod 700 "$state_dir_actual"
case "$cache_dir" in
  /*) cache_dir_actual="$cache_dir" ;;
  \{env:HOME\}/*) cache_dir_actual="$HOME${cache_dir#\{env:HOME\}}" ;;
  *)
    echo "SBX_CACHE_DIR must be absolute or start with {env:HOME}/" >&2
    exit 65
    ;;
esac
mkdir -p "$cache_dir_actual"
chmod 700 "$cache_dir_actual"

"${sudo_cmd[@]}" install -d -m 0755 "$install_root" "$plugin_dir"
"${sudo_cmd[@]}" install -m 0755 "$binary_source" "$binary"
"${sudo_cmd[@]}" cp -R "$stage/plugin/." "$plugin_dir/"
"${sudo_cmd[@]}" chown -R root:wheel "$install_root"
"${sudo_cmd[@]}" chmod -R a=rX,u+w "$install_root"

"${sudo_cmd[@]}" install -d -m 0755 "$MANAGED_DIR"
"${sudo_cmd[@]}" install -m 0644 "$rendered" "$TARGET_CONFIG"

cat <<EOF
Installed system files (root-owned):
  $binary
  $plugin_dir/

Installed managed OpenCode configuration:
  $TARGET_CONFIG

Per-user state and sandbox cache (OpenCode expands {env:HOME}):
  $state_dir
  $cache_dir

OpenCode reloads configuration automatically; use /reload in the TUI to force
one. The installed managed file sets the non-overridable security floor and
loads the trusted agent guide; configure workflow permissions and
MCP/skill/plugin policies in ~/.config/opencode/opencode.jsonc (see
plugin/examples/user-opencode.jsonc).
No global npm package or OpenCode plugin CLI installation was performed.
EOF
