import assert from "node:assert/strict"
import test from "node:test"
import type { Schema } from "effect"
import type { StorageDomain } from "@opencode/plugin/promise/storage"
import { NetworkGrantBroker } from "../src/network-grants.js"
import type { NetworkGrantSource } from "../src/network-grants.js"

const roots = { projectRoot: "/work/project", worktreeRoot: "/work/project/tree" }
const source: NetworkGrantSource = {
  sessionID: "ses-one",
  agentID: "build",
  messageID: "msg-one",
  toolCallID: "call-one",
}

type Storage = Pick<StorageDomain, "get" | "set">

function backend(initial?: unknown) {
  const data = new Map<string, unknown>()
  if (initial !== undefined) data.set("network-grants/v1", initial)
  const state = { failWrites: false }
  const storage: Storage = {
    get: async (key) => structuredClone(data.get(key)) as Schema.Json | undefined,
    set: async (key, value) => {
      if (state.failWrites) throw new Error("synthetic write failure")
      data.set(key, structuredClone(value))
    },
  }
  return { data, state, storage }
}

test("TTL grants cover the worktree admission window, expire at the boundary, persist, and revoke", async () => {
  const store = backend()
  let now = Date.UTC(2026, 10, 24, 18, 0, 0)
  const broker = await NetworkGrantBroker.open(store.storage, roots, () => now)
  assert.equal(broker.networkMode(), "deny")

  const grant = await broker.request({ type: "ttl", seconds: 60 }, source)
  assert.equal(grant.issuedAt, new Date(now).toISOString())
  assert.equal(grant.expiresAt, new Date(now + 60_000).toISOString())
  assert.equal(grant.sessionID, source.sessionID)
  assert.equal(grant.worktreeRoot, roots.worktreeRoot)
  assert.equal(broker.networkMode(), "allow")

  // The grant is worktree-scoped, not limited to the requesting session.
  assert.equal(broker.networkMode(), "allow")
  assert.deepEqual((await broker.status()).map((entry) => entry.active), [true])

  const reloaded = await NetworkGrantBroker.open(store.storage, roots, () => now)
  assert.equal(reloaded.networkMode(), "allow")
  assert.equal((await reloaded.status())[0]?.id, grant.id)

  now += 59_999
  assert.equal(reloaded.networkMode(), "allow")
  now = Date.parse(grant.expiresAt ?? "")
  assert.equal(reloaded.networkMode(), "deny")
  assert.deepEqual((await reloaded.status()).map((entry) => entry.active), [false])

  const revoked = await reloaded.revoke(grant.id)
  assert.equal(revoked.revokedAt, new Date(now).toISOString())
  assert.deepEqual(await reloaded.status(), [])
  assert.deepEqual(await reloaded.revoke(grant.id), revoked)
  assert.equal(reloaded.networkMode(), "deny")
})

test("indefinite grants survive restart and are not shortened by later TTL grants", async () => {
  const store = backend()
  let now = Date.UTC(2026, 10, 24, 18, 0, 0)
  const broker = await NetworkGrantBroker.open(store.storage, roots, () => now)
  const permanent = await broker.request({ type: "forever" }, source)
  assert.equal(permanent.expiresAt, null)
  await broker.request({ type: "ttl", seconds: 60 }, { ...source, sessionID: "ses-two" })
  now += 10_000_000

  const reloaded = await NetworkGrantBroker.open(store.storage, roots, () => now)
  assert.equal(reloaded.networkMode(), "allow")
  assert.deepEqual((await reloaded.status()).map((entry) => entry.active), [true, false])
  await reloaded.revoke(permanent.id)
  assert.equal(reloaded.networkMode(), "deny")
})

test("input and persisted schema validation fail closed", async () => {
  const store = backend()
  const broker = await NetworkGrantBroker.open(store.storage, roots)
  for (const lifetime of [
    { type: "ttl", seconds: 59 },
    { type: "ttl", seconds: 604_801 },
    { type: "ttl", seconds: 1.5 },
    { type: "ttl", seconds: Number.NaN },
  ] as const) {
    assert.throws(() => broker.request(lifetime, source), /seatbelt-extender/)
  }
  assert.equal((await broker.status()).length, 0)

  for (const invalid of [
    null,
    { version: 2, grants: [] },
    { version: 1, grants: [{}] },
    { version: 1, grants: [], extra: true },
  ]) {
    const corrupted = backend(invalid)
    const denied = await NetworkGrantBroker.open(corrupted.storage, roots)
    assert.equal(denied.networkMode(), "deny")
    assert.match(denied.problem ?? "", /unavailable/)
    await assert.rejects(denied.status(), /unavailable/)
    await assert.rejects(denied.request({ type: "forever" }, source), /unavailable/)
  }
})

test("write failure leaves no grant and disables dynamic allow", async () => {
  const store = backend()
  store.state.failWrites = true
  const broker = await NetworkGrantBroker.open(store.storage, roots)
  await assert.rejects(broker.request({ type: "forever" }, source), /could not persist/)
  assert.equal(broker.networkMode(), "deny")
  assert.equal(store.data.has("network-grants/v1"), false)
})

test("serialized concurrent issuance loses no grants", async () => {
  const store = backend()
  const broker = await NetworkGrantBroker.open(store.storage, roots)
  const grants = await Promise.all(
    Array.from({ length: 30 }, (_, index) =>
      broker.request({ type: "ttl", seconds: 60 + index }, { ...source, sessionID: `ses-${index}` }),
    ),
  )
  assert.equal(new Set(grants.map((grant) => grant.id)).size, grants.length)
  const status = await broker.status()
  assert.equal(status.length, grants.length)
  const reloaded = await NetworkGrantBroker.open(store.storage, roots)
  assert.equal((await reloaded.status()).length, grants.length)
})

test("records from another project or worktree cannot authorize, appear in status, or be revoked", async () => {
  const store = backend()
  const first = await NetworkGrantBroker.open(store.storage, roots)
  const grant = await first.request({ type: "forever" }, source)
  const other = await NetworkGrantBroker.open(store.storage, { projectRoot: "/work/other", worktreeRoot: roots.worktreeRoot })
  assert.equal(other.networkMode(), "deny")
  assert.deepEqual(await other.status(), [])
  await assert.rejects(other.revoke(grant.id), /not found/)
})
