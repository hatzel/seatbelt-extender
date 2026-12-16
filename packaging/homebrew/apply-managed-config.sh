#!/bin/bash
# Separately and explicitly apply managed OpenCode config for a Homebrew install.
# This never builds/upgrades runtime files and never overwrites opencode.json(c).
set -euo pipefail

readonly MANAGED_DIR="/Library/Application Support/opencode"
readonly TARGET_CONFIG="$MANAGED_DIR/opencode.jsonc"
readonly ALTERNATE_CONFIG="$MANAGED_DIR/opencode.json"

usage() {
  cat <<'EOF'
Usage: seatbelt-extender-managed-config [--dry-run]

Apply the current managed OpenCode example against the already-installed
Homebrew runtime. This writes only:
  /Library/Application Support/opencode/opencode.jsonc

It also creates/chmods the per-user request state directory when applying.
The formula installation and upgrades never run this script.

Options:
  --dry-run  Print the rendered system config; do not create state or use sudo.
  -h, --help Show this help.

Optional environment overrides (same meanings as the system installer):
  SBX_STATE_DIR   Default: {env:HOME}/.local/state/seatbelt-extender
  SBX_CACHE_DIR   Default: {env:HOME}/.cache/seatbelt-extender
  SBX_REAL_SHELL Default: /bin/sh

Development override:
  SBX_HOMEBREW_RUNTIME_DIR
      Runtime root containing bin/sbx and plugin/ (the formula replaces its
      default with Homebrew's stable opt_libexec path).

Existing /Library/Application Support/opencode/opencode.json(c) is never
modified. Merge reviewed changes manually from an administrative account.
EOF
}

if [[ $# -gt 1 ]]; then
  usage >&2
  exit 64
fi
case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --dry-run|"")
    ;;
  *)
    usage >&2
    exit 64
    ;;
esac

runtime_dir="${SBX_HOMEBREW_RUNTIME_DIR:-@@HOMEBREW_RUNTIME_DIR@@}"
case "$runtime_dir" in
  /*) ;;
  *)
    echo "The Homebrew runtime path is missing or not absolute: $runtime_dir" >&2
    exit 65
    ;;
esac
readonly runtime_dir
readonly binary="$runtime_dir/bin/sbx"
readonly plugin_dir="$runtime_dir/plugin"
readonly example="$plugin_dir/examples/managed-opencode.jsonc"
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

if [[ ! -x "$binary" ]]; then
  echo "Installed Homebrew native helper is not executable: $binary" >&2
  exit 65
fi
if [[ ! -f "$plugin_dir/package.json" || ! -f "$example" ]]; then
  echo "Installed Homebrew plugin or managed example is missing: $plugin_dir" >&2
  exit 66
fi
if [[ ! -x "$real_shell" ]]; then
  echo "Configured real shell is not executable: $real_shell" >&2
  exit 65
fi
if [[ ! -x /usr/bin/python3 ]]; then
  echo "macOS /usr/bin/python3 is required to render the managed config." >&2
  exit 69
fi

stage="$(mktemp -d "${TMPDIR:-/tmp}/seatbelt-extender-homebrew.XXXXXX")"
readonly stage
readonly rendered="$stage/opencode.jsonc"
trap 'rm -rf "$stage"' EXIT
chmod 700 "$stage"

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

if [[ "${1:-}" == "--dry-run" ]]; then
  cat "$rendered"
  exit 0
fi

if [[ $EUID -eq 0 ]]; then
  sudo_cmd=()
else
  sudo_cmd=(sudo)
fi

# Do not create state before discovering an existing managed configuration.
if "${sudo_cmd[@]}" test -e "$TARGET_CONFIG" || "${sudo_cmd[@]}" test -e "$ALTERNATE_CONFIG"; then
  cat >&2 <<EOF
An OpenCode managed config already exists; no managed configuration was changed.
Compare the --dry-run output and merge any desired changes manually instead.
EOF
  exit 73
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

"${sudo_cmd[@]}" install -d -m 0755 "$MANAGED_DIR"
"${sudo_cmd[@]}" install -m 0644 "$rendered" "$TARGET_CONFIG"

cat <<EOF
Installed managed OpenCode configuration (without changing runtime files):
  $TARGET_CONFIG

Homebrew runtime selected by that configuration:
  $binary
  $plugin_dir/

Per-user state and sandbox cache (OpenCode expands {env:HOME}):
  $state_dir
  $cache_dir

OpenCode reloads configuration automatically; use /reload in the TUI to force
one. The installed managed file sets the non-overridable security floor and
loads the trusted agent guide; configure workflow permissions and
MCP/skill/plugin policies in ~/.config/opencode/opencode.jsonc (see
plugin/examples/user-opencode.jsonc).
EOF
