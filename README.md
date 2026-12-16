<div align="center">
  <img src="assets/logo.svg" alt="seatbelt-extender logo" width="180" />
  <h1>seatbelt-extender</h1>
  <p><strong>Per-project OpenCode shell sandboxing for macOS</strong></p>
</div>

`seatbelt-extender` helps contain OpenCode shell commands to the project you are
working in. It uses macOS Seatbelt to limit file access and networking without
requiring a VM or container. A small native helper applies the sandbox, and an
OpenCode plugin enables it for managed shell commands and their child processes.

> [!WARNING]
> **Best-effort protection, not a security guarantee.**
>
> Running LLM-generated code means executing untrusted code on your machine. If
> you run it manually outside the sandbox, these protections do not apply.
> Configuration mistakes and uncovered execution paths can also let a model
> escape the intended containment.
>
> If you need strong isolation for an untrusted model or repository, **use a
> disposable VM**, without sensitive host folders or credentials, rather than
> relying on this harness alone. Read [Security Risks](#security-risks) before
> installing.

## What you get

- **Project-scoped shell commands.** Managed commands can work in the current
  project or worktree, while their access to your real home directory and other
  projects is denied by default.
- **Protection for child processes.** Scripts, build tools, tests, and other
  descendants inherit the same sandbox.
- **Sandbox-specific home and temporary directories.** Commands do not need to
  write caches into your real home directory.
- **Deny-by-default networking.** The model can request temporary or permanent
  network and filesystem exceptions through OpenCode's approval flow.
- **Fail-closed startup.** If the helper, policy, or enforcement check fails,
  the command does not run; there is no silent unsandboxed fallback.

The integration was verified on **macOS 26.2 (arm64)** with **OpenCode 2.3.0**.
Treat other macOS and OpenCode versions as unverified until the integration and
enforcement tests have passed there. See [VERIFIED.md](VERIFIED.md) for the
actual test results and caveats.

## What it does not cover

Seatbelt protects the **managed shell path only**. OpenCode's in-process file
and web tools, MCP servers, LSP processes, other plugins, and TUI-only shell
paths run outside that kernel sandbox. OpenCode permission rules can restrict
some of these features, but that is not the same protection as Seatbelt.

Keep this distinction in mind when enabling extensions or approving permissions.
The [OpenCode plugin guide](plugin/README.md) has the complete coverage details.

## Install for OpenCode

### Requirements

- macOS and OpenCode V2.
- Rust/Cargo and Node.js 22.18 or later with npm for a source installation.
- An administrator account for the managed installation.

### Recommended: managed installation

Coding agents should start with the [single-page agent setup checklist](AGENTS.md).
It covers prerequisites, exact install paths, existing-config handling, reloads,
and verification in one place.

Run these commands from an ordinary macOS Terminal, **not from an agent's
sandboxed shell**:

```sh
# Preview the configuration without installing anything.
./scripts/install-managed-config.sh --dry-run

# Build and install; this step may ask for your administrator password.
./scripts/install-managed-config.sh
```

The installer:

- builds the native helper and installs it with the plugin under
  `/usr/local/lib/seatbelt-extender/`;
- installs the managed OpenCode policy at
  `/Library/Application Support/opencode/opencode.jsonc`; and
- creates per-user state and sandbox cache locations outside your projects.

It uses `sudo`, does not install a global npm package, and **refuses to overwrite
an existing installation or managed OpenCode configuration**. If you already
have managed configuration, review
[`plugin/examples/managed-opencode.jsonc`](plugin/examples/managed-opencode.jsonc)
and merge it manually instead.

To rebuild and upgrade an existing `/usr/local/lib/seatbelt-extender/` runtime
in place without touching `/Library/Application Support/opencode/opencode.jsonc`:

```sh
./scripts/install-managed-config.sh --upgrade-runtime
```

After upgrading, run `/reload` in OpenCode (or restart it) and compare
`./scripts/install-managed-config.sh --dry-run` against your managed config if
any options changed.

Next, review
[`plugin/examples/user-opencode.jsonc`](plugin/examples/user-opencode.jsonc) for
normal workflow permissions and your MCP, skill, and plugin policies. Merge the
settings you need into `~/.config/opencode/opencode.jsonc`; do not overwrite an
existing user configuration. Reload OpenCode with `/reload` or restart it.

The first managed shell command automatically checks the helper and verifies
that Seatbelt is enforcing the policy. A failed check blocks the command.

### Homebrew packaging

A custom-tap Homebrew route is also available for source builds and upgrades.
It is not a claim that a public tap, release, or homebrew-core formula exists.
Homebrew installs the runtime only; managed OpenCode configuration remains a
separate step. See [the Homebrew guide](packaging/homebrew/README.md), and choose
one installation route rather than mixing system and Homebrew paths.

## Everyday use

Use OpenCode normally. Managed shell commands receive these defaults:

| Resource or action | Default for managed shell commands |
| --- | --- |
| Read and write inside the project/worktree | Allowed |
| Read or write your real home directory | Denied |
| Read project `.env`, `.ssh`, `.aws`, or `.gnupg` files | Denied |
| Change project OpenCode configuration | Denied |
| Network access | Denied until approved |
| Use a sandbox-specific home and temporary directory | Allowed |

Explicit grants can widen these defaults. OpenCode's separate permission system
still controls whether a command or tool call is allowed to start.

### Approving extra access

The model can ask for a **filesystem grant** for a specific file or directory,
or a **network grant** for new commands in the current worktree. The managed
example requires your approval first.

- Prefer a single file over a directory, read access over read-write access,
  and a short lifetime over a permanent grant.
- Grants are shared by sessions in the same project/worktree.
- Expiring or revoking a grant affects new commands. It does not remove access
  from a process that is already running.
- Network grants are unrestricted; they are not domain allowlists.

See the plugin guide for the exact
[network](plugin/README.md#worktree-network-grants) and
[filesystem](plugin/README.md#worktree-filesystem-grants) grant tools.

An optional break-glass tool, `seatbelt_run_unsandboxed`, can execute a command
with full host-user privileges. It is **disabled by default**. Leave
`allowUnsandboxedTool` set to `false` unless you explicitly accept that risk.

## Security Risks

These issues can give a model access outside the intended boundary without
requiring a Seatbelt kernel escape:

- **MCP servers and other extensions.** MCP servers run outside the managed
  shell sandbox and may have their own filesystem, network, and credential
  access. Enabling one can give the model that server's authority. Keep
  unnecessary MCP servers, plugins, and skills disabled, audit their tools, and
  use narrowly scoped credentials.
- **Tool and permission mistakes.** Broad `allow` rules, incorrect resource
  patterns, or incorrect assumptions about configuration precedence can expose
  in-process tools or other unguarded paths even when shell confinement works.
  Keep security rules in trusted managed configuration and inspect OpenCode's
  effective configuration.
- **OpenCode updates.** Updates can change configuration merging, permission
  matching, plugin hooks, tool actions, or process-launch paths. Pin and review
  versions. After an upgrade, recheck the effective configuration and rerun the
  native and managed integration tests before relying on the setup again.
- **Network access and local services.** Network access includes loopback and
  other reachable sockets, not just Internet sites. A command may be able to ask
  an unsandboxed local service to read files, write files, or perform operations
  with that service's host privileges. Do not expose privileged local control
  APIs to the sandbox, and remember that grants do not cut off running processes.
- **Excess filesystem access and later execution.** Read grants can expose
  secrets. Write grants to shared caches, startup files, or scripts can lead to
  host code execution when an unsandboxed program later loads those files. The
  same applies when you manually run LLM-generated project code outside the
  sandbox. Treat shared writable paths as potential code-execution channels.
- **Break-glass execution.** Enabling `allowUnsandboxedTool` intentionally
  creates a path around Seatbelt. Its approval prompt is the boundary; a one-time
  approval still grants full host-user execution for that command.
- **macOS and Seatbelt limitations.** Seatbelt uses private Apple APIs here, and
  the baseline permits communication with Mach/XPC services outside the sandbox.
  Reverify after macOS upgrades. See the
  [technical limitations](docs/technical-reference.md#security-assumptions-and-known-limitations)
  for details.

## Troubleshooting

### A command fails with `Operation not permitted` or `EPERM`

This usually means the sandbox denied access deliberately. Check which file or
network operation caused it. Request the smallest necessary filesystem grant or
a network grant when appropriate. Do not respond by disabling the entire policy
or routinely running the command unsandboxed.

### A development tool cannot use its normal home or cache directory

The real home directory is intentionally unavailable to managed shell commands.
The plugin supplies a sandbox-specific home, temporary directory, and common
cache environment variables. The managed installer configures a per-user cache
outside the project; local setups can use the plugin's `cacheDir` option. Some
tools may still need a carefully scoped explicit exception.

### Xcode tools print cache warnings

Tools that use macOS per-user temporary directories directly may print
non-fatal `/var/folders` cache warnings. This is a known limitation; ordinary
`python3` and `git` were verified to work on the test host.

### Something changed after an upgrade

Reload or restart OpenCode after upgrading the helper or plugin. Review the new
managed example and effective configuration, then rerun the integration tests.
After a macOS upgrade, repeat the real enforcement checks before trusting the
setup. Never bypass a failed probe just to keep working.

## Build and test from source

```sh
export CARGO_HOME="$PWD/target/cargo-home"  # keep Cargo state in this checkout

cargo build
cargo test
cargo test --features test-overrides       # development failure-injection tests
cargo build --release

npm --prefix plugin ci --ignore-scripts
npm --prefix plugin run check
npm --prefix plugin run smoke:opencode
npm --prefix plugin run smoke:opencode:native
npm --prefix plugin run smoke:opencode:managed
```

Never distribute a binary built with `test-overrides`. See
[VERIFIED.md](VERIFIED.md) for what has actually been tested, including checks
that are still pending on a particular host.

## More documentation

- [OpenCode setup, grants, and coverage](plugin/README.md)
- [Native helper, CLI, policy schema, and internals](docs/technical-reference.md)
- [Design notes and threat model](design.md)
- [Verified behavior and known test gaps](VERIFIED.md)
- [Disposable macOS VM red-team lab](scripts/vm-lab/README.md)
