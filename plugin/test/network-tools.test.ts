import assert from "node:assert/strict"
import test from "node:test"
import { fakeLog, fixture, harness, readRequest } from "./harness.js"

function output(result: { readonly content: string }): Record<string, unknown> {
  return JSON.parse(result.content) as Record<string, unknown>
}

test("approved worktree grant changes later shell requests and partitions network probes", async (t) => {
  const fake = await fixture(t, "network-approved")
  const hooks = await harness(fake)

  const denied = hooks.event("printf before-grant")
  await hooks.invoke(denied)
  assert.equal((await readRequest(denied)).network, "deny")

  const response = await hooks.callTool("request_network_access", {
    lifetime: { type: "ttl", seconds: 900 },
    reason: "install npm dependencies",
  })
  const body = output(response)
  assert.equal(body.scope, "project-worktree")
  assert.equal(body.network, "allow-unrestricted")
  assert.equal(body.duration, "15m")
  assert.equal(body.reason, "install npm dependencies")
  assert.equal(typeof body.grantID, "string")
  assert.equal(hooks.permissionAssertions.length, 1)
  const assertion = hooks.permissionAssertions[0]
  assert.equal(assertion?.action, "seatbelt.network")
  assert.deepEqual(assertion?.resources, ["temporary (15m) — install npm dependencies"])
  assert.deepEqual(assertion?.save, ["temporary*"])
  const metadata = assertion?.metadata as Record<string, unknown> | undefined
  assert.equal(metadata?.lifetimeSeconds, 900)
  assert.equal(metadata?.duration, "15m")
  assert.equal(metadata?.reason, "install npm dependencies")
  assert.equal(metadata?.summary, "Allow unrestricted shell networking (15m): install npm dependencies")

  const allowed = hooks.event("printf after-grant")
  await hooks.invoke(allowed)
  const request = await readRequest(allowed)
  assert.equal(request.network, "allow")
  assert.deepEqual(request.grants, [])
  assert.equal(Object.hasOwn(request, "grantID"), false)
  assert.equal(Object.hasOwn(request, "sessionID"), false)
  assert.equal(allowed.command, "printf after-grant")
  assert.equal(allowed.env.SBX_GRANT_ID, undefined)

  const allowedAgain = hooks.event("printf another-command")
  await hooks.invoke(allowedAgain)
  assert.equal((await readRequest(allowedAgain)).network, "allow")
  const probesBeforeRevoke = (await fakeLog(fake)).filter((entry) => entry.kind === "probe").length
  assert.equal(probesBeforeRevoke, 2, "allow and deny must not share a probe cache entry")

  await hooks.callTool("revoke_network_access", { grantID: body.grantID })
  const deniedAgain = hooks.event("printf after-revoke")
  await hooks.invoke(deniedAgain)
  assert.equal((await readRequest(deniedAgain)).network, "deny")
  assert.equal((await fakeLog(fake)).filter((entry) => entry.kind === "probe").length, 2)
  assert.deepEqual((await hooks.callTool("network_access_status", {})).content, JSON.stringify({ grants: [] }, null, 2))
  await hooks.dispose()
})

test("permanent approval uses a distinct saved resource and status reports all worktree grants", async (t) => {
  const fake = await fixture(t, "network-permanent")
  const hooks = await harness(fake)
  const permanent = output(
    await hooks.callTool("request_network_access", {
      lifetime: { type: "forever" },
      reason: "long-running API integration work",
    }),
  )
  assert.equal(permanent.expiresAt, null)
  assert.equal(permanent.duration, "indefinite")
  assert.equal(permanent.reason, "long-running API integration work")
  assert.deepEqual(hooks.permissionAssertions[0]?.resources, ["permanent — long-running API integration work"])
  assert.deepEqual(hooks.permissionAssertions[0]?.save, ["permanent*"])

  await hooks.callTool(
    "request_network_access",
    { lifetime: { type: "ttl", seconds: 60 }, reason: "fetch crate metadata" },
    { sessionID: "ses-other" },
  )
  const status = output(await hooks.callTool("network_access_status", {}))
  const grants = status.grants as { sessionID: string; active: boolean }[]
  assert.equal(grants.length, 2)
  assert.equal(new Set(grants.map((grant) => grant.sessionID)).has("ses-other"), true)
  assert.ok(grants.every((grant) => grant.active))
  await hooks.dispose()
})

test("permission rejection and invalid lifetimes never create a grant", async (t) => {
  const fake = await fixture(t, "network-rejected")
  const hooks = await harness(fake)
  hooks.controls.permissionError = new Error("synthetic user rejection")
  await assert.rejects(
    hooks.callTool("request_network_access", { lifetime: { type: "forever" }, reason: "rejected test" }),
    /synthetic user rejection/,
  )
  const event = hooks.event("printf still-denied")
  await hooks.invoke(event)
  assert.equal((await readRequest(event)).network, "deny")
  assert.equal(hooks.controls.storage.has("network-grants/v1"), false)

  delete hooks.controls.permissionError
  for (const input of [
    {},
    { lifetime: { type: "forever" } },
    { lifetime: { type: "forever" }, reason: "   " },
    { lifetime: { type: "forever", extra: true }, reason: "bad" },
    { lifetime: { type: "ttl", seconds: 59 }, reason: "too short" },
    { lifetime: { type: "ttl", seconds: 604_801 }, reason: "too long" },
    { lifetime: { type: "ttl", seconds: 1.5 }, reason: "not int" },
  ]) {
    await assert.rejects(hooks.callTool("request_network_access", input), /seatbelt-extender/)
  }
  assert.equal(hooks.permissionAssertions.length, 1)
  await hooks.dispose()
})

test("corrupt grant state denies shell networking and reports tool failure", async (t) => {
  const fake = await fixture(t, "network-corrupt")
  const hooks = await harness(fake)
  hooks.controls.storage.set("network-grants/v1", { version: 1, grants: [{}] })
  const event = hooks.event("printf state-fails-closed")
  await hooks.invoke(event)
  assert.equal((await readRequest(event)).network, "deny")
  await assert.rejects(hooks.callTool("network_access_status", {}), /unavailable/)
  await hooks.dispose()
})
