import assert from "node:assert/strict"
import { writeFile } from "node:fs/promises"
import path from "node:path"
import test from "node:test"
import { fakeLog, fixture, harness } from "./harness.js"

test("a failed probe blocks without command disclosure, then retries instead of caching failure", async (t) => {
  const fake = await fixture(t, "probe-retry", { failProbes: 1, probeDiagnostic: "fake credential canary remained readable" })
  const hooks = await harness(fake)
  const secretCommand = "printf unique-command-text-that-must-not-be-logged"
  const first = hooks.event(secretCommand)
  await assert.rejects(hooks.invoke(first), (error: Error) => {
    assert.match(error.message, /fake credential canary remained readable/)
    assert.doesNotMatch(error.message, /unique-command-text/)
    return true
  })
  assert.equal(first.shell, "/bin/sh")
  assert.equal(first.env.SBX_REAL_SHELL, "must-be-replaced")

  const second = hooks.event("printf retry-ok")
  await hooks.invoke(second)
  assert.equal(second.shell, fake.binary)
  const third = hooks.event("printf cached-ok")
  await hooks.invoke(third)
  const entries = await fakeLog(fake)
  assert.equal(entries.filter((entry) => entry.kind === "probe").length, 2)
  assert.equal(entries.filter((entry) => entry.kind === "version").length, 1)
  await hooks.dispose()
})

test("probe timeout kills the helper and blocks shell creation", async (t) => {
  const fake = await fixture(t, "probe-timeout", { probeDelayMs: 1_000 })
  const hooks = await harness(fake, { probeTimeoutMs: 150 })
  const event = hooks.event()
  const started = Date.now()
  await assert.rejects(hooks.invoke(event), /sbx probe timed out after 150ms/)
  assert.ok(Date.now() - started < 1_500)
  assert.equal(event.shell, "/bin/sh")
  assert.equal(event.env.SBX_REAL_SHELL, "must-be-replaced")
  await hooks.dispose()
})

test("a missing helper and malformed/incompatible version output fail closed", async (t) => {
  const missingBase = await fixture(t, "missing-binary")
  const missingHooks = await harness(missingBase, { binary: path.join(missingBase.root, "does-not-exist") })
  const missingEvent = missingHooks.event()
  await assert.rejects(missingHooks.invoke(missingEvent), /sbx binary.*executable regular file/)
  assert.equal(missingEvent.shell, "/bin/sh")

  for (const [name, output, pattern] of [
    ["version-json", "definitely-not-json\n", /malformed JSON/],
    ["version-identity", { name: "other", version: "1.0.0", os: "macos", libsandbox_api: "modern" }, /incompatible identity/],
    ["version-number", { name: "sbx", version: "one", os: "macos", libsandbox_api: "modern" }, /incompatible identity/],
  ] as const) {
    const fake = await fixture(t, name, { versionOutput: output })
    const hooks = await harness(fake)
    const event = hooks.event("printf not-run")
    await assert.rejects(hooks.invoke(event), pattern)
    assert.equal(event.shell, "/bin/sh")
    assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "probe").length, 0)
    await hooks.dispose()
  }
  await missingHooks.dispose()
})

test("version failure is retryable and does not poison later diagnostics", async (t) => {
  const fake = await fixture(t, "version-retry", { versionOutput: "bad json\n" })
  const hooks = await harness(fake)
  await assert.rejects(hooks.invoke(hooks.event()), /malformed JSON/)
  await writeFile(path.join(path.dirname(fake.binary), "fake-config.json"), JSON.stringify({}), { mode: 0o600 })
  const event = hooks.event()
  await hooks.invoke(event)
  assert.equal(event.shell, fake.binary)
  assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "version").length, 2)
  await hooks.dispose()
})

test("a native spawn error after version validation blocks the shell", async (t) => {
  const fake = await fixture(t, "spawn-error", { deleteOnVersion: true })
  const hooks = await harness(fake)
  const event = hooks.event()
  await assert.rejects(hooks.invoke(event), /could not spawn sbx probe/)
  assert.equal(event.shell, "/bin/sh")
  await hooks.dispose()
})

test("missing and malformed requests are rejected by the contract-checking native fixture", async (t) => {
  for (const action of ["delete", "corrupt"] as const) {
    const fake = await fixture(t, `request-${action}`, { requestAction: action })
    const hooks = await harness(fake)
    const event = hooks.event()
    await assert.rejects(hooks.invoke(event), /enforcement probe failed/)
    assert.equal(event.shell, "/bin/sh")
    assert.equal(event.env.SBX_REAL_SHELL, "must-be-replaced")
    await hooks.dispose()
  }
})
