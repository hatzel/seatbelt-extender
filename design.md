# Seatbelt Extender: OpenCode Sandboxing — Design Notes

*Working design notes. The Phase 1 native harness, V2 shell containment, and worktree-scoped network grants are implemented; later roadmap items remain open. Last updated: 2026-11-24.*

## 1. Problem

We want to run OpenCode agents directly on macOS without a VM, with the blast
radius of every project contained to that project:

- The agent must not read secrets (`~/.ssh`, API keys, `.env`, …).
- The agent must not write outside the current project.
- The agent must not phone home arbitrarily; egress should be allowlisted.
- Projects differ: one project may legitimately write to, say, Zotero, while
  others only consume it. Policy must be **per project**, not per machine.
- Anything the agent launches (python, pip, npm, a daemonized helper) must be
  just as confined as the command that spawned it.

A Lima VM satisfies isolation but is heavy on RAM and forces mounting
directory after directory, which enlarges the blast radius we were trying to
reduce. Rejected for daily use.

## 2. Decision summary

- **Mechanism: macOS Seatbelt** (SBPL profiles compiled in a separate native
  helper via modern private `sandbox_compile_string` / `sandbox_apply` from
  `/usr/lib/libsandbox.dylib`). Kernel-enforced at syscall time, inherited by
  all child processes, no VM, no mounts, ~zero overhead. The historic
  `sandbox_init` / `sandbox_free_error` API is absent on the verified macOS 26
  host; see VERIFIED.md for symbol/disassembly evidence.
- **Enforcement spine: per-command spawn-time profile composition.** A plugin
  hooks OpenCode V2's shell-creation path and swaps the shell executable for a
  shim that spawns every command under a profile composed for *that session's
  project* plus the current grants table.
- **Dynamic capability grants** (e.g. "allow network in this worktree for 15
  minutes") are a **grants table** consulted when each profile is composed.
  Network grants use canonical project/worktree scope; TTLs expire simply by not
  being included at the next spawn. Running profiles remain immutable.
- **In-process tools** (`read`/`edit`/`glob`/`grep`/`webfetch`) get a
  per-session policy guard in the server process honoring the same grants
  table. Kernel-grade enforcement for them (sandbox extensions) is phase two.
- **MCP servers** are contained per server with static profiles referenced
  from per-project `opencode.json`; server-specific policy lives with the
  server, project differentiation lives in the project config.

## 3. Technology

| Piece | Choice | Notes |
| --- | --- | --- |
| OS sandbox | Seatbelt (`sandbox_compile_string` + `sandbox_apply`, direct FFI) | Profile is immutable once applied; confinement is inherited by every child; a sandboxed process cannot unsandbox itself or spawn an unsandboxed child. These are undocumented/private Apple facilities (the implementation matches the modern imports used by `sandbox-exec`); re-test after macOS upgrades. Nested apply is empirically rejected. |
| Dynamic grants | Grants table + spawn-time composition | Seatbelt cannot change a running profile. Because each command spawns fresh, "dynamic" = read the grants table when composing. Revocation is implicit (expiry) and forward-only by design. |
| Kernel-grade dynamic grants (phase 2) | Sandbox extensions (`sandbox_extension_confer` / `_consume` / `_revoke`, semi-private, declared in `sandbox.h`) | Per-file-path grants that override profile denies while valid. Needed only for the in-process surface; forward-only revocation; already-open FDs stay valid. |
| Plugin API | OpenCode V2 plugins (`plugins` key in `opencode.json`, shell hook `ctx.shell.hook("create.before")`) | V1 (`plugin` key, `tool.execute.before`) is deprecated and its command-string rewriting breaks permission-rule fidelity. |
| Shell path | Shim binary swaps the shell executable; command string untouched | OpenCode's own permission rules, scanner, and directory authorization evaluate the *real* command; history stays intact. |
| In-process tools | Permission hook enforcing the same workspace + grants policy | Policy layer, not kernel boundary. Enforced by the same process that runs the tools. |
| Permission UX | OpenCode's native permission system (`ask` flow) | No MCP server needed for approvals. Once the shell is contained, permission rules on file tools stop being advisory: the `cat` bypass no longer exists. |
| Egress | Deny-by-default plus worktree-scoped temporary/permanent grants, evaluated at each new shell spawn; see `network-grants.md`. Domain allowlists and hard cutoff of running processes require a TLS-intercepting/revocable proxy. | |

## 4. Reference projects

| Project | State (Nov 2026) | What to take / avoid |
| --- | --- | --- |
| [isanchez31/opencode-sandbox-plugin](https://github.com/isanchez31/opencode-sandbox-plugin) (npm: `opencode-sandbox`) | V1-only; OpenCode 2 rejects it ([issue #91](https://github.com/isanchez31/opencode-sandbox-plugin/issues/91), open) | The three-layer defaults (write containment, credential deny-read, network allowlist via `@anthropic-ai/sandbox-runtime`). Avoid: V1 hooks, command rewriting. |
| [nikaro/opencode-sandbox-plugin @ `feat/v2-compat`](https://github.com/nikaro/opencode-sandbox-plugin/tree/feat/v2-compat) (tip `e8d84bb`, not on npm) | V2 rewrite of the above; unmaintained by intent | Best current shape: shim-based shell swap, per-project config, fail-closed on bad config, **per-session enforcement probe** (a forbidden write and read must actually fail before the first command), TUI status/toggle. Borrow the probe idea wholesale. |
| [Hamza-Abili/opencode-sandbox](https://github.com/Hamza-Abili/opencode-sandbox) (npm: `@hamzaabili/opencode-sandbox`) | V1+V2 in one package, zero runtime deps | Native (non-SRT) profile generation; in-process tool guard for file tools + webfetch incl. redirect checks; honest "what is not sandboxed" list. Borrow the tool-guard scope and the options-validation-strictness. |
| [ssmirr/opencode-seatbelt](https://github.com/ssmirr/opencode-seatbelt) (npm: `opencode-seatbelt`) | Whole-process secrets sandbox, `.ocignore` policy, kernel-enforced for *all* tools | Historic proof that applying Seatbelt to the server process works, and that pattern-compiled profiles beat command matching. Its `sandbox_init` mechanism is not available on our macOS 26 host. Avoid: whole-process model (first project wins on the shared service), no write containment, no network control. |
| [nono](https://nono.sh/docs/cli/clients/opencode) | Whole-process containment via launch model | Avoid: wraps all of OpenCode → all projects share one boundary. Its `--standalone` note is relevant: a *fresh daemon inside the sandbox* is how whole-process containment becomes per-project — an alternative we deliberately did not choose (process per project, launch wrappers, no shared service). |
| [@anthropic-ai/sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) / [Claude Code sandboxing](https://docs.claude.com/en/docs/claude-code/sandboxing) | Upstream engine used by the first two plugins | Broker + composed profiles + network proxy. We start dependency-free; SRT remains a fallback if hand-rolled profiles get too fiddly. |
| OpenShell | Container + gateway + credential policy | Heavier alternative when a task genuinely needs full isolation; complementary, not a competitor. |

## 5. Architecture

```
┌ OpenCode server (unsandboxed, trusted) ─────────────────────────┐
│  plugin:                                                        │
│   • shell hook  → spawn via shim → broker composes profile      │
│   • permission hook → policy guard for read/edit/glob/webfetch  │
│   • grants broker (grants table, TTLs, approval UX)             │
└──────────┬──────────────────────────────────────────────────────┘
           │ 1. shell command
           ▼
      native shim (exec) ── profile = f(project policy, grants table)
           │ 2. sandbox_compile_string → sandbox_apply → exec real shell
           ▼
   confined command ──▶ python ──▶ pip ──▶ daemon   (all inherit)
```

Components:

1. **Per-project policy** in project `opencode.json` (writable paths, deny-read
   patterns, egress mode, extra mounts). Global defaults in
   `~/.config/opencode/`; config files live *outside* every sandboxed path so
   the agent cannot edit its own policy.
2. **Profile composer**: project policy + grants table → Seatbelt profile
   (deny-default; ro system paths `/usr`, `/bin`, `/etc`, CA bundles; writable:
   project dir, detected worktree, temp dirs; deny-read: credential paths;
   network deny-by-default). Composed fresh per command, so project context and
   current grants are always current. The composer **also rebuilds the child
   environment around a synthetic per-project `$HOME`** (inside the workspace
   or a private temp area), redirecting `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`,
   `PIP_CACHE_DIR`, `CARGO_HOME`, `GOMODCACHE`, `HF_HOME`, … so caches,
   pickles, bytecode and model files the agent produces land *inside* the
   sandbox and are never found by unsandboxed user tooling. The real home is
   deny-write: a tool that hardcodes it fails loudly instead of writing
   through.
3. **Shim + hook**: replaces the shell executable on the shell-creation path.
   The hook supplies an absolute request path and original shell path through
   `SBX_REQUEST` / `SBX_REAL_SHELL`; the native helper validates both, applies
   the profile, and execs `[real shell, ...original argv]` without adding or
   rewriting arguments. Command string, arbitrary shell flags, cwd, timeout,
   permission rules, and history stay unchanged. The rebuilt child environment
   allowlist contains no `SBX_*` controls.
4. **Enforcement probe**: once per policy/helper version before the first
   command, run a sandboxed probe (forbidden write and forbidden read must
   fail). Any failure → block commands with the reason. Fail closed everywhere:
   unusable controls/config/request, compile/apply failure, missing private
   libsandbox API, or unsupported platform.
5. **Grants broker**: approves requests through OpenCode's `ask` flow; grants
   carry TTLs; table consulted by composer (shell path) and tool guard
   (in-process path) so there is **one source of truth**.
6. **Tool guard (in-process)**: permission hook applying workspace + grants
   policy to `read`/`edit`/`glob`/`grep`/`webfetch`, symlink-resolution
   included. Policy, not kernel.
7. **MCP containment (user-configured today, plugin-assisted later)**: each
   MCP server's command wrapped with its own static profile in per-project
   `mcp.servers` config. Differentiation by project lives in project config,
   e.g. Zotero MCP profile `zotero-rw.sb` in one project, `zotero-ro.sb` in
   another. Never declare such an MCP globally — a global instance is shared
   and gets one profile for all projects.

### What is covered, and how

| Surface | Mechanism |
| --- | --- |
| Shell command + everything it spawns (python, pip, npm, daemons) | Seatbelt inheritance — free, needs no code |
| Agent file tools (`read`, `edit`, …), `webfetch` | In-process policy guard honoring the grants table (phase 2: extensions) |
| MCP servers | Per-server static profiles via per-project config |
| LSP, formatters, hooks (server-spawned processes) | Same class as MCP; per-server profiles where practical; documented as residual risk |
| OpenCode's own process (config loading, instruction loading) | Out of scope for the plugin; use a whole-process sandbox (`nono`, `--standalone` + wrapper) when that threat is in scope |

## 6. Why this design

- **Why not a VM (Lima)?** RAM-heavy; per-directory mounts multiply the blast
  radius instead of reducing it.
- **Why not command-text wrapping?** Defeated by `tail` vs `cat`, symlinks,
  globbing, `$(...)`, interpreters. Seatbelt enforcement is at the file, at
  `open()` time; there is nothing text-shaped to bypass.
- **Why not whole-process (nono, or applying Seatbelt to the server)?** The
  boundary is drawn around the *shared background service*, so all projects
  share one immutable profile; the first project loaded wins. Per-project
  policy is structurally impossible there without process-per-project, which
  costs the shared service and requires launch wrappers. Whole-process remains
  the escalation path when we need MCP/LSP covered by the kernel too.
- **Why spawn-time composition instead of extensions for the shell?** Each
  command is a new process, so "dynamic" needs no extension machinery at all:
  compose from the current grants table. Extensions are reserved for the
  in-process surface, where processes are not spawned per operation.
- **Why one grants table for both paths?** A single source of truth is a
  better invariant than two mechanisms that can disagree. TTL expiry is
  implicit in spawn-time composition and explicit revoke handles the
  in-process path.
- **Why OpenCode's permission flow for approvals?** It already has the TUI
  `ask` UX, saved approvals, and deny-priority; an MCP approval server would
  be a workaround. Once the shell is contained, permission rules become real
  enforcement (no `cat` bypass), so the existing system and the sandbox
  reinforce each other.

## 7. Known limitations (stated plainly)

### The cache/pickle problem: writable paths and code execution

Non-trivial programs write caches (`~/.cache/pip`, `__pycache__`, HF/torch
caches, ccache, cargo) full of content that *trusted* loaders execute later
(pickles, bytecode, wheels, `.so` files). A writable path shared with
unsandboxed user processes is therefore a **data channel across the
boundary**: agent-controlled bytes + a trusting loader outside the sandbox =
user-level code execution. The invariant the design enforces:

> Every writable path is either inside the workspace or sandbox-private
> (synthetic `$HOME`, private temp). Anything else is an explicit grant that
> must be treated as granting user-level code execution — including in the
> approval UX. There is no "just a cache" grant.

We assume arbitrary code execution *inside* the sandbox from the start
(`pickle.load` of agent-written data is not an escalation); the boundary's
job is that nothing the sandboxed tree writes may alter the trust state of
anything outside it. Cheap hardening on top: deny `process-exec` under
temp/cache paths in composed profiles (blocks direct binary planting, not
interpreter-mediated execution — which is not an escalation per this model).

What this cannot fix: the agent can write a malicious script *into the
project*, and the user may run it unsandboxed later. That is the same trust
model as cloning any repository and is out of scope for a process sandbox.

### Other limitations

- Seatbelt's `sandbox_compile_string`/`sandbox_apply` and sandbox extensions
  are undocumented/private Apple facilities: re-test after macOS upgrades;
  fail-closed behavior is the mitigation. On the verified macOS 26.2 host,
  `sandbox_init` and `sandbox_free_error` are no longer exported. Error strings
  from the modern compiler are copied but not freed because there is no modern
  error-freeing export (matching `sandbox-exec`'s behavior).
- Kernel profiles granularize by **resource, not operation**. "Read-only
  Zotero" is enforceable if access is file-shaped (deny writes to `~/Zotero`);
  if the MCP talks to Zotero's local HTTP API, Seatbelt sees a TCP connection,
  not a GET vs POST — that case needs a protocol-aware read-only proxy or
  scoped credentials. This limitation exists at every layer, including VMs.
- Extension revocation is forward-only; open file descriptors survive it.
- In-process guard is policy enforced by the same process that runs the tools;
  it protects against a prompt-injected agent, not against a compromised
  OpenCode process or a malicious in-process plugin.
- Network egress control without a proxy is binary (deny/allow). Domain
  allowlists come later, with the proxy tradeoff (dependency + a CA to trust).
- The baseline can over-block (`*.key` hides dev TLS keys); policy files are
  the escape hatch, with negations.

## 8. Roadmap

1. **Phase 1 (prototype):** project policy config → profile composer (incl.
   synthetic `$HOME` + env rebuild) → shim → enforcement probe → deny-default
   defaults. Verify on real macOS: inheritance
   (`python script.py` confined), write containment, credential deny-read,
   fail-closed on broken config.
2. **Phase 2:** grants broker + TTL grants + approval UX via OpenCode `ask`;
   tool guard for in-process tools honoring the same table; MCP profile
   helper (emit per-server profile from project config).
3. **Phase 3:** sandbox extensions for kernel-grade in-process grants;
   optional network proxy for domain allowlists; Linux parity via bwrap.

## 9. Open questions

- Exact grants surface: file paths only, or also ports/hosts?
- Network grants are currently worktree-scoped; genuinely session-scoped grants
  need trusted session identity in OpenCode's shell-creation event.
- Whether the shim should also cover TUI interactive shells (spawned outside
  the shell-creation path today — nikaro's plugin documents the same gap).
- Extension consume semantics to verify empirically: does a consumed file
  extension reliably override a profile `deny` on current macOS?
