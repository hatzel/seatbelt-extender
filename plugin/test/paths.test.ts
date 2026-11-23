import assert from "node:assert/strict"
import { mkdir, symlink } from "node:fs/promises"
import path from "node:path"
import test from "node:test"
import { fixture, harness, readRequest } from "./harness.js"

test("cwd is canonicalized while event cwd and command remain untouched", async (t) => {
  const fake = await fixture(t, "canonical-cwd")
  const nested = path.join(fake.project, "one", "two")
  const alias = path.join(fake.project, "alias")
  await mkdir(nested, { recursive: true })
  await symlink(nested, alias, "dir")
  const hooks = await harness(fake)
  const lexical = path.join(alias, "..", "alias", ".")
  const event = hooks.event("  printf unchanged  ", lexical)
  await hooks.invoke(event)
  assert.equal(event.cwd, lexical)
  assert.equal(event.command, "  printf unchanged  ")
  assert.equal((await readRequest(event)).workdir, nested)
  await hooks.dispose()
})

test("an external canonical worktree is explicit; outside and prefix-confusable cwd values fail", async (t) => {
  const canonical = await fixture(t, "canonical-project")
  const worktree = await fixture(t, "external-worktree")
  const shared = { ...worktree, binary: canonical.binary, state: canonical.state, log: canonical.log }
  const nested = path.join(worktree.project, "nested")
  const outside = path.join(worktree.root, "project alpha-evil")
  const escape = path.join(worktree.project, "symlink-escape")
  await mkdir(nested)
  await mkdir(outside)
  await symlink(outside, escape, "dir")
  const hooks = await harness(shared, {}, { canonical: canonical.project, directory: worktree.project })
  const event = hooks.event("printf safe", nested)
  await hooks.invoke(event)
  const request = await readRequest(event)
  assert.equal(request.project_root, canonical.project)
  assert.equal(request.workdir, nested)
  assert.deepEqual(request.extra_read, [worktree.project])
  assert.deepEqual(request.extra_write, [worktree.project])
  assert.equal(request.home, path.join(worktree.project, ".sandbox-home"))
  assert.equal(request.temp_dir, path.join(worktree.project, ".sandbox-tmp"))

  for (const badCwd of [outside, escape, path.dirname(worktree.project), "relative/path", path.join(outside, "missing")]) {
    const rejected = hooks.event("printf blocked", badCwd)
    const originalShell = rejected.shell
    await assert.rejects(hooks.invoke(rejected), /seatbelt-extender/)
    assert.equal(rejected.shell, originalShell)
    assert.equal(rejected.env.SBX_REAL_SHELL, "must-be-replaced")
  }
  await hooks.dispose()
})

test("request state and sbx binary may not live under a sandbox-writable project", async (t) => {
  const insideState = await fixture(t, "inside-state")
  const stateHooks = await harness(insideState, { stateDir: path.join(insideState.project, "state") })
  const stateEvent = stateHooks.event()
  await assert.rejects(stateHooks.invoke(stateEvent), /request state.*sandbox-writable root/)
  assert.equal(stateEvent.shell, "/bin/sh")

  const insideBinary = await fixture(t, "inside-binary")
  // Use a project ancestor that actually contains the fixture binary to prove the guard.
  const broad = await harness(insideBinary, { stateDir: insideBinary.state }, {
    directory: insideBinary.root,
    canonical: insideBinary.root,
  })
  const broadEvent = broad.event("printf blocked", insideBinary.root)
  await assert.rejects(broad.invoke(broadEvent), /sbx binary.*sandbox-writable root/)
  assert.equal(broadEvent.shell, "/bin/sh")
  await Promise.all([stateHooks.dispose(), broad.dispose()])
})
