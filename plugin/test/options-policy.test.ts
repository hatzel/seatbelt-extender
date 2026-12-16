import assert from "node:assert/strict"
import test from "node:test"
import { parseOptions } from "../src/options.js"
import { buildProjectPolicy, effectivePolicyFingerprint, requestForDirectory } from "../src/policy.js"
import { fixture, harness } from "./harness.js"

const valid = { binary: "/trusted/sbx", stateDir: "/trusted/state" }

test("options are absolute, explicit, bounded, and reject unknown fields", () => {
  assert.deepEqual(parseOptions(valid), {
    binary: "/trusted/sbx",
    stateDir: "/trusted/state",
    probeTimeoutMs: 10_000,
    requestTtlMs: 3_600_000,
    allowUnsandboxedTool: false,
    extraRead: [],
  })
  assert.equal(parseOptions({ ...valid, realShell: "/bin/sh" }).realShell, "/bin/sh")
  assert.equal(parseOptions({ ...valid, allowUnsandboxedTool: true }).allowUnsandboxedTool, true)
  assert.deepEqual(
    parseOptions({ ...valid, extraRead: ["/Users/alice/.pyenv", "/Users/alice/.rustup", "/Users/alice/.pyenv"] }).extraRead,
    ["/Users/alice/.pyenv", "/Users/alice/.rustup"],
  )
  assert.deepEqual(parseOptions({ ...valid, extraRead: [] }).extraRead, [])
  for (const value of [
    null,
    [],
    {},
    { binary: "relative/sbx", stateDir: "/trusted/state" },
    { binary: "/trusted/sbx", stateDir: "relative" },
    { binary: "/a/../sbx", stateDir: "/trusted/state" },
    { binary: "/", stateDir: "/trusted/state" },
    { ...valid, extra: true },
    { ...valid, realShell: 42 },
    { ...valid, realShell: "relative/sh" },
    { ...valid, realShell: "/bin/../sh" },
    { ...valid, allowUnsandboxedTool: "yes" },
    { ...valid, extraRead: "/Users/alice/.rustup" },
    { ...valid, extraRead: null },
    { ...valid, extraRead: [123] },
    { ...valid, extraRead: ["relative/path"] },
    { ...valid, extraRead: ["/Users/alice/../.rustup"] },
    { ...valid, extraRead: ["/Users/alice/.rustup/"] },
    { ...valid, extraRead: ["/"] },
    { ...valid, extraRead: [""] },
    { ...valid, probeTimeoutMs: 0 },
    { ...valid, probeTimeoutMs: 1.5 },
    { ...valid, probeTimeoutMs: 60_001 },
    { ...valid, requestTtlMs: 999 },
    { ...valid, requestTtlMs: Number.POSITIVE_INFINITY },
  ]) {
    assert.throws(() => parseOptions(value), /seatbelt-extender/)
  }
})

test("invalid options fail through the already-registered real V2 hook", async (t) => {
  const fake = await fixture(t, "invalid-options")
  const hooks = await harness(fake, { stateDir: "relative/is/unsafe", unexpected: true })
  const event = hooks.event("printf must-not-run")
  await assert.rejects(hooks.invoke(event), /unknown plugin option/)
  assert.equal(event.shell, "/bin/sh")
  assert.equal(event.env.SBX_REAL_SHELL, "must-be-replaced")
  await hooks.dispose()
})

test("policy serializes exactly to the Rust v1 schema and escapes unusual paths", () => {
  const projectRoot = "/work/project \"quoted\""
  const worktreeRoot = "/external/work\ntree λ"
  const workdir = `${worktreeRoot}/child;$(not-command)`
  const roots = { projectRoot, worktreeRoot }
  const first = buildProjectPolicy(roots)
  const second = buildProjectPolicy(roots)
  assert.equal(first.fingerprint, second.fingerprint)
  const request = requestForDirectory(first, workdir)
  assert.deepEqual(request, {
    version: 1,
    project_root: projectRoot,
    workdir,
    home: `${worktreeRoot}/.sandbox-home`,
    temp_dir: `${worktreeRoot}/.sandbox-tmp`,
    extra_read: [worktreeRoot],
    extra_write: [worktreeRoot],
    deny_read: [
      { path: `${projectRoot}/.env`, match: "literal" },
      `${projectRoot}/.ssh`,
      `${projectRoot}/.aws`,
      `${projectRoot}/.gnupg`,
      { path: `${worktreeRoot}/.env`, match: "literal" },
      `${worktreeRoot}/.ssh`,
      `${worktreeRoot}/.aws`,
      `${worktreeRoot}/.gnupg`,
    ],
    deny_write: [
      { path: `${projectRoot}/opencode.json`, match: "literal" },
      { path: `${projectRoot}/opencode.jsonc`, match: "literal" },
      `${projectRoot}/.opencode`,
      { path: `${worktreeRoot}/opencode.json`, match: "literal" },
      { path: `${worktreeRoot}/opencode.jsonc`, match: "literal" },
      `${worktreeRoot}/.opencode`,
    ],
    deny_env_files: true,
    grants: [],
    network: "deny",
  })
  assert.deepEqual(JSON.parse(JSON.stringify(request)), request)
  assert.equal("command" in request, false)
  assert.throws(() => requestForDirectory(first, "/outside"), /out-of-project cwd/)
  assert.notEqual(first.fingerprint, buildProjectPolicy({ projectRoot, worktreeRoot: `${worktreeRoot}-other` }).fingerprint)
})

test("effective network mode changes only the native mode and probe identity", () => {
  const policy = buildProjectPolicy({ projectRoot: "/work/project", worktreeRoot: "/work/project" })
  const denied = requestForDirectory(policy, "/work/project", "deny")
  const allowed = requestForDirectory(policy, "/work/project", "allow")
  assert.deepEqual({ ...allowed, network: denied.network }, denied)
  assert.notEqual(effectivePolicyFingerprint(policy, "deny"), effectivePolicyFingerprint(policy, "allow"))
})

test("same-root worktree does not duplicate broad rules", () => {
  const roots = { projectRoot: "/work/project", worktreeRoot: "/work/project" }
  const policy = buildProjectPolicy(roots)
  const request = requestForDirectory(policy, "/work/project")
  assert.deepEqual(request.extra_read, [])
  assert.deepEqual(request.extra_write, [])
  assert.deepEqual(request.deny_read, [
    { path: "/work/project/.env", match: "literal" },
    "/work/project/.ssh",
    "/work/project/.aws",
    "/work/project/.gnupg",
  ])
  assert.deepEqual(request.deny_write, [
    { path: "/work/project/opencode.json", match: "literal" },
    { path: "/work/project/opencode.jsonc", match: "literal" },
    "/work/project/.opencode",
  ])
})

test("policy merges static extraRead paths without widening extraWrite and updates fingerprint", () => {
  const sameRoots = { projectRoot: "/work/project", worktreeRoot: "/work/project" }
  const baseline = buildProjectPolicy(sameRoots)
  const withToolchains = buildProjectPolicy(sameRoots, undefined, [
    "/Users/alice/.pyenv",
    "/Users/alice/.rustup",
    "/Users/alice/.pyenv",
  ])
  const request = requestForDirectory(withToolchains, "/work/project")
  assert.deepEqual(request.extra_read, ["/Users/alice/.pyenv", "/Users/alice/.rustup"])
  assert.deepEqual(request.extra_write, [])
  assert.notEqual(baseline.fingerprint, withToolchains.fingerprint)
  assert.notEqual(
    withToolchains.fingerprint,
    buildProjectPolicy(sameRoots, undefined, ["/Users/alice/.rustup"]).fingerprint,
  )

  const splitRoots = { projectRoot: "/work/project", worktreeRoot: "/external/wt" }
  const splitPolicy = buildProjectPolicy(splitRoots, undefined, [
    "/external/wt",
    "/Users/alice/.rustup",
  ])
  const splitRequest = requestForDirectory(splitPolicy, "/external/wt")
  assert.deepEqual(splitRequest.extra_read, ["/external/wt", "/Users/alice/.rustup"])
  assert.deepEqual(splitRequest.extra_write, ["/external/wt"])
})
