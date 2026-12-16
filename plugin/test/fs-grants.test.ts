import assert from "node:assert/strict"
import test from "node:test"
import { assertSafeWriteGrant, FilesystemGrantBroker } from "../src/fs-grants.js"
import type { FilesystemGrantSource } from "../src/fs-grants.js"

const roots = { projectRoot: "/work/project", worktreeRoot: "/work/project" }
const otherRoots = { projectRoot: "/work/other", worktreeRoot: "/work/other" }
const source: FilesystemGrantSource = {
  sessionID: "session-1",
  agentID: "agent-1",
  messageID: "msg-1",
  toolCallID: "call-1",
}

function memoryStorage() {
  const map = new Map<string, unknown>()
  return {
    map,
    storage: {
      get: async (key: string) => map.get(key) as never,
      set: async (key: string, value: unknown) => {
        map.set(key, structuredClone(value))
      },
    },
  }
}

test("TTL and forever filesystem grants persist, expire at boundary, and revoke", async () => {
  const { storage } = memoryStorage()
  let now = Date.parse("2026-12-16T12:00:00.000Z")
  const broker = await FilesystemGrantBroker.open(storage, roots, ["/trusted/sbx", "/trusted/state"], () => now)

  assert.deepEqual(broker.activeGrants(), [])
  const temp = await broker.request("/opt/tool/config.toml", "read", { type: "ttl", seconds: 120 }, source, "read config")
  const perm = await broker.request("/tmp/out", "read-write", { type: "forever" }, source)

  assert.deepEqual(broker.activeGrants(), [
    { path: "/opt/tool/config.toml", mode: "read" },
    { path: "/tmp/out", mode: "read-write" },
  ])

  // Survives reload
  const reloaded = await FilesystemGrantBroker.open(storage, roots, ["/trusted/sbx", "/trusted/state"], () => now)
  assert.equal((await reloaded.status()).length, 2)
  assert.deepEqual(reloaded.activeGrants(), [
    { path: "/opt/tool/config.toml", mode: "read" },
    { path: "/tmp/out", mode: "read-write" },
  ])

  // Expires at boundary
  now += 120_000
  assert.deepEqual(reloaded.activeGrants(), [{ path: "/tmp/out", mode: "read-write" }])
  const statuses = await reloaded.status()
  assert.equal(statuses.find((g) => g.id === temp.id)?.active, false)
  assert.equal(statuses.find((g) => g.id === perm.id)?.active, true)

  // Revoke permanent grant
  await reloaded.revoke(perm.id)
  assert.deepEqual(reloaded.activeGrants(), [])
  assert.equal((await reloaded.status()).length, 1)
})

test("filesystem grants are isolated per project/worktree", async () => {
  const { storage } = memoryStorage()
  const brokerA = await FilesystemGrantBroker.open(storage, roots)
  const grantA = await brokerA.request("/opt/shared-read", "read", { type: "forever" }, source)

  const brokerB = await FilesystemGrantBroker.open(storage, otherRoots)
  assert.deepEqual(brokerB.activeGrants(), [])
  assert.deepEqual(await brokerB.status(), [])
  await assert.rejects(brokerB.revoke(grantA.id), /not found in this worktree/)
})

test("read-write grants refuse real HOME and protected seatbelt paths", () => {
  assert.throws(() => assertSafeWriteGrant("/Users/alice", [], "/Users/alice"), /real HOME/)
  assert.throws(() => assertSafeWriteGrant("/Users", [], "/Users/alice"), /real HOME/)
  assert.doesNotThrow(() => assertSafeWriteGrant("/Users/alice/notes.txt", [], "/Users/alice"))

  assert.throws(
    () => assertSafeWriteGrant("/trusted/state/sub", ["/trusted/sbx", "/trusted/state"], "/Users/alice"),
    /protected seatbelt path/,
  )
  assert.throws(
    () => assertSafeWriteGrant("/trusted", ["/trusted/sbx", "/trusted/state"], "/Users/alice"),
    /protected seatbelt path/,
  )
})

test("corrupt filesystem grant storage fails closed", async () => {
  const { map, storage } = memoryStorage()
  map.set("fs-grants/v1", { version: 1, grants: [{ bad: true }] })
  const broker = await FilesystemGrantBroker.open(storage, roots)
  assert.ok(broker.problem?.includes("unavailable"))
  assert.deepEqual(broker.activeGrants(), [])
  await assert.rejects(broker.status(), /unavailable/)
})
