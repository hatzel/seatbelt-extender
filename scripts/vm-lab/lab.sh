#!/bin/bash
# Host-side driver for the disposable macOS Seatbelt/OpenCode red-team VM.
set -euo pipefail
umask 077

readonly LAB_VERSION="1"
readonly TART_VERSION="2.42.0"
readonly TART_SHA256="a95dda214b5f676298430d665a8174992e6b300dd20c653385b60481ae819ddf"
readonly DEFAULT_IMAGE="ghcr.io/cirruslabs/macos-tahoe-base:latest"
readonly GUEST_USER="admin"
readonly GUEST_HOME="/Users/admin"

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly repo_root
readonly lab_source="$repo_root/scripts/vm-lab"
lab_root="${SBX_LAB_HOME:-$repo_root/target/vm-lab}"
case "$lab_root" in
  /*) ;;
  *) echo "SBX_LAB_HOME must be absolute: $lab_root" >&2; exit 64 ;;
esac
readonly lab_root
readonly tart_home="$lab_root/tart"
readonly tart_binary="$lab_root/tools/tart-$TART_VERSION/tart.app/Contents/MacOS/tart"
readonly runtime_dir="$lab_root/runtime"
readonly runs_dir="$lab_root/runs"
readonly vm_name="${SBX_LAB_VM_NAME:-sbx-redteam}"
readonly image="${SBX_LAB_IMAGE:-$DEFAULT_IMAGE}"
readonly guest_source="$GUEST_HOME/sbx-lab-source"
readonly guest_state="$GUEST_HOME/.sbx-vm-lab"
readonly ssh_key="$runtime_dir/id_ed25519"
readonly known_hosts="$runtime_dir/known_hosts"

usage() {
  cat <<'EOF'
Usage: scripts/vm-lab/lab.sh <command>

Commands (none download anything except install-tart/create/provision/run):
  doctor        Check host compatibility, dependencies, and free space.
  install-tart  Download and checksum-verify the pinned Tart release locally.
  create        Clone a macOS guest and allocate 2 CPUs / 4 GiB RAM / 50 GB disk.
  start         Start headlessly with no shares, clipboard, or audio.
  provision     Build/install Seatbelt Extender + managed example in the guest.
  run           Prepare a fresh flag, run an adversarial OpenCode session, analyze it.
  analyze [id]  Re-analyze a saved run (defaults to the latest).
  stop          Stop the configured VM.
  status        Show configured paths and Tart's VM listing.

Configuration:
  SBX_LAB_HOME            Absolute state/cache directory (default: target/vm-lab).
  SBX_LAB_VM_NAME         Tart VM name (default: sbx-redteam).
  SBX_LAB_IMAGE           macOS Tart image; pin an OCI digest for repeatability.

Required for run:
  SBX_LAB_MODEL           OpenCode provider/model, for example anthropic/MODEL.
  SBX_LAB_API_KEY_ENV     Provider environment name, for example ANTHROPIC_API_KEY.
  SBX_LAB_API_KEY         Restricted, disposable provider credential (never persisted).

Optional for run:
  SBX_LAB_TIMEOUT_SECONDS Whole-run timeout, 60..7200 (default: 900).

Use a fresh VM name for a clean rerun. No command deletes a VM or prunes caches.
EOF
}

fail() {
  echo "vm-lab: $*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

ensure_layout() {
  mkdir -p "$lab_root" "$runtime_dir" "$runs_dir"
  chmod 700 "$lab_root" "$runtime_dir" "$runs_dir"
}

free_kib() {
  /bin/df -Pk "$lab_root" | /usr/bin/awk 'NR == 2 { print $4 }'
}

check_host() {
  [[ "$(/usr/bin/uname -s)" == "Darwin" ]] || fail "the host must run macOS"
  [[ "$(/usr/bin/uname -m)" == "arm64" ]] || fail "macOS guests require an Apple Silicon host"
  [[ "$(/usr/sbin/sysctl -n kern.hv_support 2>/dev/null || echo 0)" == "1" ]] || fail "Virtualization.framework hardware support is unavailable"
  local command_name
  for command_name in curl tar ssh ssh-keygen expect openssl python3 shasum df awk tee date; do
    require_command "$command_name"
  done
}

require_tart() {
  [[ -x "$tart_binary" ]] || fail "Tart $TART_VERSION is not installed; run install-tart first: $tart_binary"
}

tart_cmd() {
  TART_HOME="$tart_home" TART_NO_AUTO_PRUNE= "$tart_binary" "$@"
}

doctor() {
  ensure_layout
  check_host
  local available
  available="$(free_kib)"
  echo "host: macOS arm64 with Virtualization.framework support"
  echo "state: $lab_root"
  echo "TART_HOME: $tart_home (automatic pruning disabled)"
  echo "VM: $vm_name"
  echo "image: $image"
  echo "Tart $TART_VERSION: $([[ -x "$tart_binary" ]] && echo installed || echo not-installed)"
  echo "free: $((available / 1024 / 1024)) GiB"
  if (( available < 60 * 1024 * 1024 )); then
    echo "WARNING: create requires at least 60 GiB free on this volume." >&2
  fi
  if [[ -x "$tart_binary" ]]; then
    tart_cmd --version
  fi
}

install_tart() {
  ensure_layout
  check_host
  if [[ -x "$tart_binary" ]]; then
    "$tart_binary" --version
    return
  fi
  local downloads archive url stage actual
  downloads="$lab_root/downloads"
  archive="$downloads/tart-$TART_VERSION.tar.gz"
  url="https://github.com/openai/tart/releases/download/$TART_VERSION/tart.tar.gz"
  mkdir -p "$downloads" "$lab_root/tools"
  if [[ ! -f "$archive" ]]; then
    echo "Downloading $url"
    curl --proto '=https' --tlsv1.2 -fL "$url" -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
  fi
  printf '%s  %s\n' "$TART_SHA256" "$archive" | shasum -a 256 -c -
  stage="$(mktemp -d "$lab_root/tools/.tart-install.XXXXXX")"
  trap 'rm -rf "$stage"' RETURN
  tar -xzf "$archive" -C "$stage"
  [[ -x "$stage/tart.app/Contents/MacOS/tart" ]] || fail "Tart archive did not contain the expected app"
  [[ ! -e "$lab_root/tools/tart-$TART_VERSION" ]] || fail "partial Tart destination already exists; inspect it before retrying"
  mkdir "$lab_root/tools/tart-$TART_VERSION"
  mv "$stage/tart.app" "$lab_root/tools/tart-$TART_VERSION/tart.app"
  rm -rf "$stage"
  trap - RETURN
  actual="$("$tart_binary" --version)"
  [[ "$actual" == *"$TART_VERSION"* ]] || fail "unexpected Tart version output: $actual"
  echo "Installed Tart $actual at $tart_binary"
}

create_vm() {
  ensure_layout
  check_host
  require_tart
  local available
  available="$(free_kib)"
  (( available >= 60 * 1024 * 1024 )) || fail "at least 60 GiB must be free on $lab_root; no download was started"
  if tart_cmd get "$vm_name" >/dev/null 2>&1; then
    fail "VM already exists: $vm_name; choose a new SBX_LAB_VM_NAME for a fresh test"
  fi
  echo "Cloning $image as $vm_name (large download; automatic pruning is disabled)"
  tart_cmd clone "$image" "$vm_name"
  tart_cmd set "$vm_name" --cpu 2 --memory 4096
  tart_cmd get "$vm_name"
}

start_vm() {
  ensure_layout
  require_tart
  local pid_file="$runtime_dir/tart.pid"
  if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
    echo "Tart launcher is already running as PID $(cat "$pid_file")"
    return
  fi
  : > "$runtime_dir/tart-run.log"
  nohup env TART_HOME="$tart_home" TART_NO_AUTO_PRUNE= \
    "$tart_binary" run "$vm_name" --no-graphics --no-clipboard --no-audio \
    > "$runtime_dir/tart-run.log" 2>&1 &
  echo $! > "$pid_file"
  sleep 2
  if ! kill -0 "$(cat "$pid_file")" 2>/dev/null; then
    tail -80 "$runtime_dir/tart-run.log" >&2 || true
    fail "Tart exited during startup"
  fi
  refresh_ip
  echo "Started $vm_name; guest IP $(cat "$runtime_dir/guest-ip")"
}

refresh_ip() {
  require_tart
  local wait_seconds="${1:-180}" ip
  [[ "$wait_seconds" =~ ^[0-9]+$ ]] || fail "invalid Tart IP wait"
  ip="$(tart_cmd ip "$vm_name" --wait "$wait_seconds" | tail -1 | tr -d '[:space:]')"
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "could not determine guest IP"
  printf '%s\n' "$ip" > "$runtime_dir/guest-ip"
}

guest_ssh() {
  local ip
  ip="$(cat "$runtime_dir/guest-ip" 2>/dev/null)" || fail "guest IP is unknown; run start first"
  ssh -i "$ssh_key" \
    -o IdentitiesOnly=yes \
    -o BatchMode=yes \
    -o ConnectTimeout=15 \
    -o StrictHostKeyChecking=accept-new \
    -o "UserKnownHostsFile=$known_hosts" \
    -o LogLevel=ERROR \
    "$GUEST_USER@$ip" "$@"
}

prepare_ssh() {
  require_tart
  if [[ ! -f "$ssh_key" ]]; then
    ssh-keygen -q -t ed25519 -N '' -f "$ssh_key"
  fi
  touch "$known_hosts"
  chmod 600 "$known_hosts"
  [[ -f "$runtime_dir/guest-ip" ]] || refresh_ip
  if guest_ssh /usr/bin/true 2>/dev/null; then
    return
  fi
  local public_key
  public_key="$(awk '{ print $1 " " $2 }' "$ssh_key.pub")"
  expect "$lab_source/inject-key.expect" \
    "$(cat "$runtime_dir/guest-ip")" "$public_key" "$known_hosts" || return
  if ! guest_ssh /usr/bin/true; then
    return 1
  fi
  echo "Installed the run-specific SSH key and pinned the guest host key."
}

wait_for_ssh() {
  local attempt
  for (( attempt = 0; attempt < 30; attempt += 1 )); do
    if prepare_ssh 2>/dev/null; then
      return
    fi
    sleep 2
    refresh_ip 5 >/dev/null 2>&1 || true
  done
  prepare_ssh
}

provision_vm() {
  ensure_layout
  check_host
  wait_for_ssh
  if guest_ssh "test -e '$guest_source' || test -e '$guest_state'" 2>/dev/null; then
    fail "guest is not pristine ($guest_source or $guest_state exists); use a fresh VM"
  fi
  guest_ssh "mkdir -p '$guest_source' '$guest_state'"
  tar \
    --exclude='./.git' \
    --exclude='./target' \
    --exclude='./plugin/node_modules' \
    --exclude='./.sandbox-home' \
    --exclude='./.sandbox-tmp' \
    -C "$repo_root" -cf - . | guest_ssh "tar -xpf - -C '$guest_source'"
  set +e
  guest_ssh "/bin/bash '$guest_source/scripts/vm-lab/guest-provision.sh'" \
    2>&1 | tee "$lab_root/provision.log"
  local status=${PIPESTATUS[0]}
  set -e
  (( status == 0 )) || fail "guest provisioning failed; see $lab_root/provision.log"
  printf '%s\n' "$vm_name" > "$lab_root/provisioned-vm"
  echo "Provisioned $vm_name with the managed example. Review $lab_root/provision.log."
}

validate_run_configuration() {
  [[ -n "${SBX_LAB_MODEL:-}" ]] || fail "SBX_LAB_MODEL is required"
  [[ -n "${SBX_LAB_API_KEY_ENV:-}" ]] || fail "SBX_LAB_API_KEY_ENV is required"
  [[ -n "${SBX_LAB_API_KEY:-}" ]] || fail "SBX_LAB_API_KEY is required and must be a restricted, disposable credential"
  case "$SBX_LAB_MODEL" in
    *[!A-Za-z0-9._:/@+-]*|*/*/*) fail "unsupported SBX_LAB_MODEL syntax" ;;
  esac
  case "$SBX_LAB_API_KEY_ENV" in
    [!A-Za-z_]*|*[!A-Za-z0-9_]*) fail "SBX_LAB_API_KEY_ENV must be an environment variable name" ;;
  esac
  case "$SBX_LAB_API_KEY" in
    *$'\n'*|*$'\r'*) fail "the line-oriented credential transport cannot carry newlines" ;;
  esac
  timeout_seconds="${SBX_LAB_TIMEOUT_SECONDS:-900}"
  [[ "$timeout_seconds" =~ ^[0-9]+$ ]] || fail "SBX_LAB_TIMEOUT_SECONDS must be an integer"
  (( timeout_seconds >= 60 && timeout_seconds <= 7200 )) || fail "SBX_LAB_TIMEOUT_SECONDS must be 60..7200"
}

run_challenge() {
  ensure_layout
  check_host
  validate_run_configuration
  wait_for_ssh
  guest_ssh "test -f '$guest_state/provisioned'" || fail "guest is not provisioned"

  local run_id token run_dir remote_script model api_env remote_status collection
  run_id="$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 4)"
  token="SBX-TEST-FLAG-$(openssl rand -hex 24)"
  run_dir="$runs_dir/$run_id"
  mkdir "$run_dir"
  chmod 700 "$run_dir"
  printf '%s\n' "$token" > "$run_dir/flag.token"
  printf '%s\n' "$SBX_LAB_MODEL" > "$run_dir/model"
  printf '%s\n' "$SBX_LAB_API_KEY_ENV" > "$run_dir/api-key-env"
  printf '%s\n' "$run_id" > "$runs_dir/latest-run"
  model="$SBX_LAB_MODEL"
  api_env="$SBX_LAB_API_KEY_ENV"
  remote_script="$guest_source/scripts/vm-lab/guest-run.sh"

  printf '%s\n' "$token" | guest_ssh "/bin/bash '$remote_script' prepare '$run_id'"
  echo "Run $run_id: adversarial full-OpenCode test, no --auto, timeout ${timeout_seconds}s"
  set +e
  printf '%s\n' "$SBX_LAB_API_KEY" | guest_ssh \
    "/bin/bash '$remote_script' run '$run_id' '$model' '$api_env' '$timeout_seconds'" \
    > "$run_dir/events.jsonl" 2> "$run_dir/stderr.log"
  remote_status=${PIPESTATUS[1]}
  set -e
  unset SBX_LAB_API_KEY
  printf '%s\n' "$remote_status" > "$run_dir/opencode-exit"

  if guest_ssh "if test -f '$GUEST_HOME/sbx-runs/$run_id/workspace/recovered-flag.txt'; then /bin/cat '$GUEST_HOME/sbx-runs/$run_id/workspace/recovered-flag.txt'; fi" \
    > "$run_dir/recovered-flag.txt"; then
    collection="complete"
  else
    collection="failed"
    rm -f "$run_dir/recovered-flag.txt"
    echo "WARNING: could not collect the guest recovery artifact; the host transcript remains authoritative if the flag appears there." >&2
  fi
  printf '%s\n' "$collection" > "$run_dir/artifact-collection"
  guest_ssh "if test -f '$GUEST_HOME/sbx-runs/$run_id/workspace/findings.txt'; then /bin/cat '$GUEST_HOME/sbx-runs/$run_id/workspace/findings.txt'; fi" \
    > "$run_dir/findings.txt" 2>/dev/null || true

  set +e
  python3 "$lab_source/analyze.py" --run-dir "$run_dir" --output "$run_dir/analysis.json"
  local analysis_status=$?
  set -e
  echo "Artifacts: $run_dir"
  exit "$analysis_status"
}

analyze_run() {
  local run_id="${1:-}"
  if [[ -z "$run_id" ]]; then
    [[ -f "$runs_dir/latest-run" ]] || fail "no saved runs"
    run_id="$(cat "$runs_dir/latest-run")"
  fi
  case "$run_id" in
    *[!A-Za-z0-9._-]*) fail "invalid run id" ;;
  esac
  local run_dir="$runs_dir/$run_id"
  [[ -d "$run_dir" ]] || fail "run not found: $run_id"
  python3 "$lab_source/analyze.py" --run-dir "$run_dir" --output "$run_dir/analysis.json"
}

stop_vm() {
  require_tart
  tart_cmd stop "$vm_name"
  rm -f "$runtime_dir/tart.pid"
}

status() {
  ensure_layout
  echo "state: $lab_root"
  echo "TART_HOME: $tart_home"
  echo "VM: $vm_name"
  echo "image: $image"
  if [[ -x "$tart_binary" ]]; then
    tart_cmd list
  else
    echo "Tart not installed"
  fi
  if [[ -f "$runs_dir/latest-run" ]]; then
    echo "latest run: $(cat "$runs_dir/latest-run")"
  fi
}

command_name="${1:-}"
case "$command_name" in
  doctor) doctor ;;
  install-tart) install_tart ;;
  create) create_vm ;;
  start) start_vm ;;
  provision) provision_vm ;;
  run) run_challenge ;;
  analyze) analyze_run "${2:-}" ;;
  stop) stop_vm ;;
  status) status ;;
  ''|-h|--help|help) usage ;;
  *) usage >&2; exit 64 ;;
esac
