import assert from "node:assert/strict"
import { realpath } from "node:fs/promises"
import test from "node:test"
import { fakeLog, fixture, harness } from "./harness.js"

test("run_unsandboxed is not registered unless allowUnsandboxedTool is true", async (t) => {
  const fake = await fixture(t, "unsandboxed-disabled")
  const hooks = await harness(fake)
  await assert.rejects(
    hooks.callTool("run_unsandboxed", { command: "printf hi", reason: "test" }),
    /tool not registered: run_unsandboxed/,
  )
  await hooks.dispose()
})

test("run_unsandboxed requires one-time approval (save: []), validates cwd, and runs via host shell", async (t) => {
  const fake = await fixture(t, "unsandboxed-enabled")
  const hooks = await harness(fake, { realShell: "/bin/sh", allowUnsandboxedTool: true })
  const canonicalProject = await realpath(fake.project)

  const response = JSON.parse(
    (
      await hooks.callTool("run_unsandboxed", {
        command: "printf 'hello-host'; printf 'warn' >&2",
        reason: "needs host keychain access",
      })
    ).content,
  ) as {
    sandboxed: boolean
    shell: string
    cwd: string
    exitCode: number | null
    timedOut: boolean
    stdout: string
    stderr: string
  }

  assert.equal(response.sandboxed, false)
  assert.equal(response.cwd, canonicalProject)
  assert.equal(response.exitCode, 0)
  assert.equal(response.timedOut, false)
  assert.equal(response.stdout, "hello-host")
  assert.equal(response.stderr, "warn")

  // Never touched fake-sbx
  assert.deepEqual(await fakeLog(fake), [])

  // Permission assertion used seatbelt.unsandboxed with save: []
  assert.equal(hooks.permissionAssertions.length, 1)
  assert.equal(hooks.permissionAssertions[0]?.action, "seatbelt.unsandboxed")
  assert.deepEqual(hooks.permissionAssertions[0]?.save, [])
  assert.deepEqual(hooks.permissionAssertions[0]?.resources, [
    "printf 'hello-host'; printf 'warn' >&2 — needs host keychain access",
  ])

  // Outside-project cwd fails BEFORE prompting
  await assert.rejects(
    hooks.callTool("run_unsandboxed", {
      command: "printf nope",
      reason: "outside",
      cwd: "/tmp",
    }),
    /outside the canonical project and worktree/,
  )
  assert.equal(hooks.permissionAssertions.length, 1)

  // Permission rejection prevents execution
  hooks.controls.permissionError = new Error("user declined")
  await assert.rejects(
    hooks.callTool("run_unsandboxed", {
      command: "printf must-not-run",
      reason: "declined",
    }),
    /user declined/,
  )

  // Missing reason fails validation
  delete hooks.controls.permissionError
  await assert.rejects(
    hooks.callTool("run_unsandboxed", { command: "printf no-reason" }),
    /requires a non-empty reason/,
  )

  await hooks.dispose()
})
