# Seatbelt Extender agent guide

This is the concise setup checklist for coding agents. The [README](README.md)
is the authoritative user guide; read its **Security Risks** section before a
real installation. Seatbelt Extender protects managed shell commands only, not
every OpenCode tool or extension.

## Install on macOS

Requirements: macOS, OpenCode V2, Rust/Cargo, Node.js 22.18 or later with npm,
and an administrator account for the managed installation.

**Do not run the real installer or use `sudo` from an agent's Seatbelted shell.**
The sandbox intentionally hides the normal toolchain and blocks system paths.
Ask the user to run the installation commands in an ordinary macOS Terminal.
An agent may inspect files and run `--dry-run`, which only renders configuration
inside the checkout and does not install anything.

From the repository root:

```sh
# Preflight: Node must report v22.18.0 or later.
cargo --version
node --version
npm --version

# Preview the fully rendered managed configuration; nothing is installed.
./scripts/install-managed-config.sh --dry-run

# User action in an ordinary Terminal; may prompt for an administrator password.
./scripts/install-managed-config.sh
```

The default installation uses these exact paths:

| Item | Path |
| --- | --- |
| Native helper | `/usr/local/lib/seatbelt-extender/sbx` |
| Plugin and installed guide | `/usr/local/lib/seatbelt-extender/plugin/` |
| Managed OpenCode config | `/Library/Application Support/opencode/opencode.jsonc` |
| Per-user state | `{env:HOME}/.local/state/seatbelt-extender` |
| Per-user sandbox cache | `{env:HOME}/.cache/seatbelt-extender` |

OpenCode expands `{env:HOME}` for each user. The installer renders all absolute
paths automatically; do not copy placeholder paths from the example into the
installed config. It does not install a global npm package.

The installer deliberately refuses to overwrite an existing runtime or either
managed `opencode.jsonc`/`opencode.json`. If managed configuration already
exists, preserve it and manually merge only the required settings from
`plugin/examples/managed-opencode.jsonc`. For an existing default runtime, use:

```sh
# Also a user action in an ordinary Terminal.
./scripts/install-managed-config.sh --upgrade-runtime
```

This upgrades only the helper and plugin. Compare `--dry-run` with the existing
managed config and merge any changed options manually.

## Finish and verify

1. Review `plugin/examples/user-opencode.jsonc` and merge only the desired
   workflow/extension settings into `~/.config/opencode/opencode.jsonc`; never
   replace an existing user config. Keep security invariants in managed config,
   day-to-day preferences in user config, and do not use a project config for
   the mandatory security floor.
2. Run `/reload` in the OpenCode TUI, or quit and restart OpenCode.
3. Check the installed helper by its absolute path (it is not installed on
   `PATH`):

   ```sh
   /usr/local/lib/seatbelt-extender/sbx version
   ```

   Success is JSON containing `"name": "sbx"`, a semver `version`,
   `"os": "macos"`, and `libsandbox_api`. This checks helper execution, not
   enforcement by itself.
4. Run a harmless managed shell command in OpenCode. Before the first command,
   the plugin automatically runs the real Seatbelt enforcement probe. Any
   helper, plugin, configuration, or probe failure must block the command; do
   not bypass it with an unsandboxed shell.

Configuration precedence is **user < project < managed**. OpenCode normally
reloads changes automatically; `/reload` forces a reload. The managed example's
`instructions` entry loads the installed plugin guide for agents.

For Homebrew, follow `packaging/homebrew/README.md` instead. Homebrew installs
the runtime only, managed configuration is a separate step, and its paths differ
(`/opt/homebrew` on default Apple Silicon installs). Do not mix Homebrew and
system-installer paths.

## Working with an installed sandbox

Use normal project-relative shell commands. When access is genuinely required,
request the narrowest grant through the model-callable tools rather than trying
to disable containment:

- `seatbelt_request_network_access` for new shell commands in this worktree;
- `seatbelt_request_filesystem_access` for one specific absolute file/directory;
- the matching status and revoke tools to inspect or end grants.

Approval prompts come from OpenCode. Existing processes keep their original
profile; grants, expiry, and revocation affect new commands. Network grants are
unrestricted, not domain allowlists. `seatbelt_run_unsandboxed` is disabled by
default and must not be used as a setup shortcut.

See `plugin/README.md` for exact tool arguments, coverage limits, and
troubleshooting, and `VERIFIED.md` for tested versions and current test gaps.
