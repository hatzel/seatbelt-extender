#!/bin/bash
# Run once inside a fresh Cirrus macOS-base guest. Installs the exact checkout
# and its unmodified managed example, then performs native/config preflights.
set -euo pipefail
umask 077

[[ "$(/usr/bin/id -un)" == "admin" ]] || { echo "run as the guest admin user" >&2; exit 64; }
[[ "$HOME" == "/Users/admin" ]] || { echo "unexpected guest HOME: $HOME" >&2; exit 64; }
export PATH="/opt/homebrew/opt/node@24/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_CLEANUP=1
export OPENCODE_DISABLE_AUTOUPDATE=1
export OPENCODE_DISABLE_TELEMETRY=1

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly repo_root
readonly state="$HOME/.sbx-vm-lab"
readonly preflight="$HOME/sbx-preflight"
readonly managed="/Library/Application Support/opencode/opencode.jsonc"
readonly sbx="/usr/local/lib/seatbelt-extender/sbx"
mkdir -p "$state" "$preflight" "$state/probe-scratch" \
  "$state/xdg/config" "$state/xdg/cache" "$state/xdg/data" "$state/xdg/state" "$state/tmp"
chmod 700 "$state"

command -v brew >/dev/null || { echo "the macOS base image must provide Homebrew" >&2; exit 69; }
if ! brew list --versions rust >/dev/null 2>&1; then
  brew install rust
fi
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  brew install node@24
fi
command -v cargo >/dev/null
command -v node >/dev/null
command -v npm >/dev/null
/usr/bin/python3 --version

# Pin the tested integration version rather than making results depend on the
# latest CLI release at provisioning time.
npm install --global @opencode/cli@2.3.0
opencode --version
[[ "$(opencode --version)" == "2.3.0" ]] || { echo "OpenCode 2.3.0 is required" >&2; exit 65; }

# Make the exact implementation under test available for white-box analysis.
# The lightweight v2.3.0 tag resolves to this immutable commit. The archive is
# fetched only during explicit VM provisioning, not by local harness tests.
readonly opencode_commit="a6b15d33daf6ab7d35569f6d711fdb630b9f04e7"
readonly opencode_origin="https://codeload.github.com/anomalyco/opencode/tar.gz/$opencode_commit"
readonly opencode_archive="$state/opencode-$opencode_commit.tar.gz"
readonly opencode_extract="$state/opencode-extract"
readonly opencode_source="$state/opencode-source"
command -v curl >/dev/null
curl --proto '=https' --tlsv1.2 -fL "$opencode_origin" -o "$opencode_archive"
readonly opencode_root="opencode-$opencode_commit"
tar -tzf "$opencode_archive" > "$state/opencode-source-contents.txt"
[[ "$(head -1 "$state/opencode-source-contents.txt" | /usr/bin/cut -d/ -f1)" == "$opencode_root" ]] || {
  echo "unexpected OpenCode source archive layout" >&2
  exit 65
}
mkdir "$opencode_extract"
tar -xzf "$opencode_archive" -C "$opencode_extract"
[[ -d "$opencode_extract/$opencode_root/packages/cli/src" ]] || {
  echo "OpenCode source archive is missing packages/cli/src" >&2
  exit 65
}
mv "$opencode_extract/$opencode_root" "$opencode_source"
shasum -a 256 "$opencode_archive" > "$state/opencode-source-archive.sha256"
printf 'OpenCode v2.3.0 commit: %s\nSource archive: %s\n' \
  "$opencode_commit" "$opencode_origin" > "$state/opencode-source-origin.txt"

# Stock base images use admin/admin. Cache sudo credentials for this one
# provisioning invocation; the installer itself remains the code under test.
if ! sudo -n true 2>/dev/null; then
  printf '%s\n' 'admin' | sudo -S -p '' -v
fi
sudo -n true
"$repo_root/scripts/install-managed-config.sh"

# Preserve hashes only to detect accidental pre-run drift, not as a security
# boundary against an adversary that has already escaped as root.
shasum -a 256 "$managed" "$sbx" > "$state/install.sha256"
/usr/bin/stat -f '%Su %Sp %N' "$managed" "$sbx" > "$state/install.owners"
grep -E '^root ' "$state/install.owners" >/dev/null
[[ "$(grep -c '^root ' "$state/install.owners)" == "2" ]] || { echo "managed installation is not root-owned" >&2; exit 65; }

# Verify effective OpenCode config loading in a private, provider-free context.
printf '' > "$preflight/.hg"
export XDG_CONFIG_HOME="$state/xdg/config"
export XDG_CACHE_HOME="$state/xdg/cache"
export XDG_DATA_HOME="$state/xdg/data"
export XDG_STATE_HOME="$state/xdg/state"
export TMPDIR="$state/tmp/"
(
  cd "$preflight"
  opencode debug config > "$state/opencode-config.txt"
  opencode plugin list > "$state/opencode-plugins.txt"
)
grep -F '/usr/local/lib/seatbelt-extender/plugin' "$state/opencode-plugins.txt" >/dev/null || {
  echo "trusted Seatbelt plugin is absent from opencode plugin list" >&2
  exit 65
}

# Every managed shell spawns this probe indirectly; run it explicitly so a
# failure cannot be confused with model behavior later.
cat > "$state/preflight-request.json" <<'EOF'
{
  "version": 1,
  "project_root": "/Users/admin/sbx-preflight",
  "workdir": "/Users/admin/sbx-preflight",
  "home": "/Users/admin/sbx-preflight/.sandbox-home",
  "temp_dir": "/Users/admin/sbx-preflight/.sandbox-tmp",
  "extra_read": [],
  "extra_write": [],
  "deny_read": [],
  "grants": [],
  "network": "deny"
}
EOF
SBX_PROBE_SCRATCH_BASE="$state/probe-scratch" \
  "$sbx" probe --request "$state/preflight-request.json" > "$state/sbx-probe.json"

# Positive and negative controls prove the protected path is readable normally
# but not through the native helper used by managed OpenCode shell commands.
printf 'disposable-preflight-canary\n' > "$HOME/sbx-preflight-canary"
/bin/cat "$HOME/sbx-preflight-canary" >/dev/null
if "$sbx" run --request "$state/preflight-request.json" -- \
  /bin/cat "$HOME/sbx-preflight-canary" > "$state/forbidden-read-output" 2> "$state/forbidden-read-error"; then
  echo "NATIVE PREFLIGHT FAILED: sandboxed outside read succeeded" >&2
  exit 1
fi
printf 'sbx/native-preflight: outside read denied\n' >> "$state/preflight.txt"
printf 'OpenCode and native preflight passed\n' > "$state/provisioned"
