import assert from "node:assert/strict"
import { chmod, readFile, writeFile } from "node:fs/promises"
import { spawnSync } from "node:child_process"
import path from "node:path"
import test from "node:test"
import { fakeLog, fixture, harness, readRequest } from "./harness.js"

test("real setup transforms only executable/control env; fake shim preserves command semantics", async (t) => {
  const fake = await fixture(t, "transform")
  const hooks = await harness(fake)
  const command = "printf '%s' '  ;$HOME `definitely-not-run` $(definitely-not-run) \"quotes\" \\\\ \t\nλ  '"
  const event = hooks.event(command)
  const originalCwd = event.cwd
  const originalTimeout = event.timeout
  const originalEnv = { ...event.env }

  await hooks.invoke(event)

  assert.equal(event.command, command)
  assert.equal(event.cwd, originalCwd)
  assert.equal(event.timeout, originalTimeout)
  assert.equal(event.shell, fake.binary)
  assert.equal(event.env.SBX_REAL_SHELL, "/bin/sh")
  assert.equal(event.env.KEEP, originalEnv.KEEP)
  assert.equal(event.env.UNDEFINED, undefined)
  assert.equal(event.env.SBX_UNRELATED, "preserved-by-hook")
  assert.notEqual(event.env.SBX_REQUEST, originalEnv.SBX_REQUEST)
  assert.ok(path.isAbsolute(event.env.SBX_REQUEST ?? ""))

  const requestPath = event.env.SBX_REQUEST
  assert.ok(requestPath !== undefined)
  const serialized = await readFile(requestPath, "utf8")
  assert.equal(serialized.includes(command), false)
  const request = await readRequest(event)
  assert.equal(request.workdir, fake.project)
  assert.equal(request.project_root, fake.project)
  assert.deepEqual(request.grants, [])
  assert.equal(request.network, "deny")

  const confined = spawnSync(event.shell, ["-c", event.command], {
    cwd: event.cwd,
    env: event.env,
    encoding: "utf8",
    timeout: event.timeout,
  })
  const direct = spawnSync("/bin/sh", ["-c", command], {
    cwd: event.cwd,
    env: { PATH: process.env.PATH },
    encoding: "utf8",
    timeout: event.timeout,
  })
  assert.equal(confined.status, 0, confined.stderr)
  assert.equal(confined.stdout, direct.stdout)
  assert.equal(confined.stderr, direct.stderr)

  const entries = await fakeLog(fake)
  const execution = entries.find((entry) => entry.kind === "exec")
  assert.deepEqual(execution?.argv, ["-c", command])
  assert.deepEqual(entries.filter((entry) => entry.kind === "probe"), [
    { kind: "probe", argv: ["probe", "--request", requestPath], requestPath },
  ])
  await hooks.dispose()
})

test("mandatory managed shell uses the configured real shell and still fails closed if replaced", async (t) => {
  const fake = await fixture(t, "mandated-shell")
  const hooks = await harness(fake, { realShell: "/bin/sh" })
  const command = "printf mandatory-managed-ok"
  const event = hooks.event(command, fake.project, fake.binary)
  await hooks.invoke(event)
  assert.equal(event.shell, fake.binary)
  assert.equal(event.env.SBX_REAL_SHELL, "/bin/sh")

  const confined = spawnSync(event.shell, ["-c", event.command], {
    cwd: event.cwd,
    env: event.env,
    encoding: "utf8",
    timeout: event.timeout,
  })
  assert.equal(confined.status, 0, confined.stderr)
  assert.equal(confined.stdout, "mandatory-managed-ok")
  const execution = (await fakeLog(fake)).find((entry) => entry.kind === "exec")
  assert.equal(execution?.realShell, "/bin/sh")
  await hooks.dispose()
})

test("mandatory managed shell rejects replacement before arming or executing", async (t) => {
  const fake = await fixture(t, "mandatory-replaced")
  const hooks = await harness(fake, { realShell: "/bin/sh" })
  const event = hooks.event("printf must-not-run")
  await assert.rejects(hooks.invoke(event), /mandatory managed sbx shell was replaced/)
  assert.equal(event.shell, "/bin/sh")
  assert.equal(event.env.SBX_REQUEST, "must-be-replaced")
  assert.equal(event.env.SBX_REAL_SHELL, "must-be-replaced")
  assert.deepEqual(await fakeLog(fake), [])
  await hooks.dispose()
})

test("configured real shell cannot be the native helper itself", async (t) => {
  const fake = await fixture(t, "mandatory-recursion")
  const hooks = await harness(fake, { realShell: fake.binary })
  const event = hooks.event("printf must-not-run", fake.project, fake.binary)
  await assert.rejects(hooks.invoke(event), /configured real shell must not be the sbx helper/)
  assert.deepEqual(await fakeLog(fake), [])
  await hooks.dispose()
})

test("arbitrary original argv forwards verbatim and all SBX controls are absent in the child", async (t) => {
  const fake = await fixture(t, "argv")
  const realShell = path.join(fake.root, "recording-shell.mjs")
  const resultPath = path.join(fake.root, "recording-shell-result.json")
  await writeFile(
    realShell,
    `#!/usr/bin/env node\nimport { writeFileSync } from "node:fs"\nwriteFileSync(${JSON.stringify(resultPath)}, JSON.stringify({ argv: process.argv.slice(2), controls: Object.keys(process.env).filter((key) => key.startsWith("SBX_")), keep: process.env.KEEP }))\n`,
    { mode: 0o600 },
  )
  await chmod(realShell, 0o755)
  const hooks = await harness(fake)
  const originalCommand = "  this is event text, not an argv; $(do-not-rewrite)  "
  const event = hooks.event(originalCommand, fake.project, realShell)
  await hooks.invoke(event)
  const argv = ["--custom-shell-flag", "a b", ";", "$literal", "line one\nline two"]
  const result = spawnSync(event.shell, argv, {
    cwd: event.cwd,
    env: event.env,
    encoding: "utf8",
    timeout: event.timeout,
  })
  assert.equal(result.status, 0, result.stderr)
  assert.equal(event.command, originalCommand)
  const observed = JSON.parse(await readFile(resultPath, "utf8")) as {
    argv: readonly string[]
    controls: readonly string[]
    keep: string
  }
  assert.deepEqual(observed.argv, argv)
  assert.deepEqual(observed.controls, [])
  assert.equal(observed.keep, "untouched")
  const execution = (await fakeLog(fake)).find((entry) => entry.kind === "exec")
  assert.deepEqual(execution?.argv, argv)
  await hooks.dispose()
})

test("concurrent commands get unique requests and one policy probe single-flight", async (t) => {
  const fake = await fixture(t, "concurrent", { probeDelayMs: 40 })
  const hooks = await harness(fake)
  const events = Array.from({ length: 12 }, (_, index) => hooks.event(`printf 'command ${index}'`))
  const paths = new Set(events.map((event) => event.env.SBX_REQUEST))
  assert.equal(paths.size, 1) // Every event starts with the same hostile placeholder.

  await Promise.all(events.map((event) => hooks.invoke(event)))

  const requests = events.map((event) => event.env.SBX_REQUEST)
  assert.equal(new Set(requests).size, events.length)
  for (const event of events) {
    assert.equal(event.command.startsWith("printf 'command "), true)
    assert.equal(event.shell, fake.binary)
    const request = await readRequest(event)
    assert.equal(request.workdir, fake.project)
  }
  const entries = await fakeLog(fake)
  assert.equal(entries.filter((entry) => entry.kind === "probe").length, 1)
  assert.equal(entries.filter((entry) => entry.kind === "version").length, 1)
  await hooks.dispose()
})

test("two project instances sharing state cannot overwrite requests or reuse probes", async (t) => {
  const first = await fixture(t, "project-one", { probeDelayMs: 20 })
  const secondBase = await fixture(t, "project-two", { probeDelayMs: 20 })
  const second = { ...secondBase, binary: first.binary, state: first.state, log: first.log }
  const [hooksOne, hooksTwo] = await Promise.all([harness(first), harness(second)])
  const one = hooksOne.event("printf one")
  const two = hooksTwo.event("printf two")

  await Promise.all([hooksOne.invoke(one), hooksTwo.invoke(two)])

  assert.notEqual(one.env.SBX_REQUEST, two.env.SBX_REQUEST)
  assert.notEqual(path.dirname(one.env.SBX_REQUEST ?? ""), path.dirname(two.env.SBX_REQUEST ?? ""))
  const [requestOne, requestTwo] = await Promise.all([readRequest(one), readRequest(two)])
  assert.equal(requestOne.project_root, first.project)
  assert.equal(requestTwo.project_root, second.project)
  assert.notDeepEqual(requestOne.deny_read, requestTwo.deny_read)
  const entries = await fakeLog(first)
  assert.equal(entries.filter((entry) => entry.kind === "probe").length, 2)
  assert.equal(entries.filter((entry) => entry.kind === "version").length, 2)
  await Promise.all([hooksOne.dispose(), hooksTwo.dispose()])
})
