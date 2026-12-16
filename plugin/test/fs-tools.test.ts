import assert from "node:assert/strict"
import { existsSync } from "node:fs"
import { mkdir, realpath, writeFile } from "node:fs/promises"
import path from "node:path"
import test from "node:test"
import { fakeLog, fixture, harness, readRequest } from "./harness.js"

test("cacheDir places sandbox home and tmp outside the project and rejects overlap with stateDir", async (t) => {
  const fake = await fixture(t, "cache-dir")
  const cacheDir = path.join(fake.root, "sandbox-cache")
  const hooks = await harness(fake, { cacheDir })
  const event = hooks.event("printf ok")
  await hooks.invoke(event)

  const request = await readRequest(event)
  const canonicalCache = await realpath(cacheDir)
  assert.equal(typeof request.home, "string")
  assert.equal(typeof request.temp_dir, "string")
  assert.ok(String(request.home).startsWith(`${canonicalCache}/`), `expected home in cacheDir, got ${String(request.home)}`)
  assert.ok(
    String(request.temp_dir).startsWith(`${canonicalCache}/`),
    `expected temp_dir in cacheDir, got ${String(request.temp_dir)}`,
  )
  assert.equal(existsSync(path.join(fake.project, ".sandbox-home")), false)
  assert.equal(existsSync(path.join(fake.project, ".sandbox-tmp")), false)
  await hooks.dispose()

  // Overlapping stateDir must fail closed
  const overlapping = await harness(fake, { cacheDir: fake.state })
  await assert.rejects(overlapping.invoke(overlapping.event("printf nope")), /must not overlap stateDir/)
  await overlapping.dispose()
})

test("filesystem grant tools assert least-privilege permissions, update shell requests, and partition probes", async (t) => {
  const fake = await fixture(t, "fs-tools")
  const outsideFile = path.join(fake.root, "outside-secret.txt")
  await writeFile(outsideFile, "data\n", { mode: 0o600 })
  const canonicalOutside = await realpath(outsideFile)

  const hooks = await harness(fake)

  // Baseline command has no grants and runs 1 probe
  const firstEvent = hooks.event("printf first")
  await hooks.invoke(firstEvent)
  assert.deepEqual((await readRequest(firstEvent)).grants, [])
  assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "probe").length, 1)

  // Request temporary read access
  const granted = JSON.parse(
    (
      await hooks.callTool("request_filesystem_access", {
        path: outsideFile,
        mode: "read",
        lifetime: { type: "ttl", seconds: 300 },
        reason: "inspect single config file",
      })
    ).content,
  ) as { grantID: string; path: string; mode: string }

  assert.equal(granted.path, canonicalOutside)
  assert.equal(granted.mode, "read")
  assert.equal(hooks.permissionAssertions.length, 1)
  assert.equal(hooks.permissionAssertions[0]?.action, "seatbelt.filesystem")
  assert.deepEqual(hooks.permissionAssertions[0]?.resources, [
    `read [temporary, 5m] ${canonicalOutside} — inspect single config file`,
  ])
  assert.deepEqual(hooks.permissionAssertions[0]?.save, [
    `read [temporary, *] ${canonicalOutside}`,
    `read [temporary, *] ${canonicalOutside} — *`,
  ])

  // Subsequent shell command includes the grant and triggers a fresh probe for the new policy fingerprint
  const secondEvent = hooks.event("printf second")
  await hooks.invoke(secondEvent)
  assert.deepEqual((await readRequest(secondEvent)).grants, [{ path: canonicalOutside, mode: "read" }])
  assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "probe").length, 2)

  // Status reports the grant
  const status = JSON.parse((await hooks.callTool("filesystem_access_status", {})).content) as {
    grants: { id: string; active: boolean }[]
  }
  assert.equal(status.grants.length, 1)
  assert.equal(status.grants[0]?.id, granted.grantID)
  assert.equal(status.grants[0]?.active, true)

  // Revoking removes it from later commands (and reuses the original cached probe!)
  await hooks.callTool("revoke_filesystem_access", { grantID: granted.grantID })
  const thirdEvent = hooks.event("printf third")
  await hooks.invoke(thirdEvent)
  assert.deepEqual((await readRequest(thirdEvent)).grants, [])
  assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "probe").length, 2)

  // Unsafe read-write grant overlapping stateDir fails BEFORE prompting permission.assert
  const assertionsBefore = hooks.permissionAssertions.length
  await mkdir(fake.state, { recursive: true })
  await assert.rejects(
    hooks.callTool("request_filesystem_access", {
      path: fake.state,
      mode: "read-write",
      lifetime: { type: "forever" },
    }),
    /protected seatbelt path/,
  )
  assert.equal(hooks.permissionAssertions.length, assertionsBefore)

  // Permission denial creates no grant
  hooks.controls.permissionError = new Error("user denied")
  await assert.rejects(
    hooks.callTool("request_filesystem_access", {
      path: outsideFile,
      mode: "read-write",
      lifetime: { type: "forever" },
    }),
    /user denied/,
  )
  const fourthEvent = hooks.event("printf fourth")
  await hooks.invoke(fourthEvent)
  assert.deepEqual((await readRequest(fourthEvent)).grants, [])

  await hooks.dispose()
})
