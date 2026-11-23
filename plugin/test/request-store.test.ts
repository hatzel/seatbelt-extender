import assert from "node:assert/strict"
import { chmod, mkdir, readFile, readdir, stat, symlink, utimes, writeFile } from "node:fs/promises"
import path from "node:path"
import test from "node:test"
import { buildProjectPolicy, requestForDirectory } from "../src/policy.js"
import { RequestStore } from "../src/request-store.js"
import { fixture } from "./harness.js"

const namespace = "a".repeat(64)

async function storeFor(root: string): Promise<RequestStore> {
  return RequestStore.open(path.join(root, "state"), namespace, 1_000)
}

function request() {
  const roots = { projectRoot: "/fixture/project", worktreeRoot: "/fixture/project" }
  return requestForDirectory(buildProjectPolicy(roots), roots.projectRoot)
}

test("atomic request files are unique, valid UTF-8 JSON, and mode 0600 in a private directory", async (t) => {
  const fake = await fixture(t, "atomic-store")
  const store = await storeFor(fake.root)
  const one = await store.create(request())
  const two = await store.create(request())
  assert.notEqual(one.path, two.path)
  assert.equal((await stat(store.directory)).mode & 0o777, 0o700)
  for (const pending of [one, two]) {
    assert.equal((await stat(pending.path)).mode & 0o777, 0o600)
    const contents = await readFile(pending.path, "utf8")
    assert.ok(contents.endsWith("\n"))
    assert.deepEqual(JSON.parse(contents), request())
  }
  assert.equal((await readdir(store.directory)).filter((name) => name.endsWith(".tmp")).length, 0)
  one.release()
  two.release()
})

test("the same project/policy namespace can be reopened without reusing command files", async (t) => {
  const fake = await fixture(t, "reopen-store")
  const firstStore = await storeFor(fake.root)
  const secondStore = await storeFor(fake.root)
  assert.equal(firstStore.directory, secondStore.directory)
  const first = await firstStore.create(request())
  const second = await secondStore.create(request())
  assert.notEqual(first.path, second.path)
  assert.deepEqual(JSON.parse(await readFile(second.path, "utf8")), request())
  first.release()
  second.release()
})

test("stale cleanup excludes active files, fresh files, unrelated files, and symlinks", async (t) => {
  const fake = await fixture(t, "cleanup-store")
  const store = await storeFor(fake.root)
  const stale = await store.create(request())
  const fresh = await store.create(request())
  const old = new Date(Date.now() - 60_000)
  await utimes(stale.path, old, old)
  await utimes(fresh.path, new Date(Date.now() + 60_000), new Date(Date.now() + 60_000))
  const unrelated = path.join(store.directory, "notes.txt")
  await writeFile(unrelated, "keep", { mode: 0o600 })
  const link = path.join(store.directory, `request-old-${"b".repeat(8)}.json`)
  await symlink(unrelated, link)
  const future = Date.now() + 5_000

  assert.deepEqual(await store.cleanup(future), { scanned: 4, deleted: 0 })
  stale.release()
  fresh.release()
  const result = await store.cleanup(future)
  assert.equal(result.deleted, 1)
  await assert.rejects(stat(stale.path), { code: "ENOENT" })
  assert.equal((await stat(fresh.path)).isFile(), true)
  assert.equal(await readFile(unrelated, "utf8"), "keep")
  assert.equal((await stat(link)).isFile(), true)
})

test("cleanup is bounded and never deletes an in-progress hook request even when old", async (t) => {
  const fake = await fixture(t, "bounded-cleanup")
  const store = await storeFor(fake.root)
  const active = await store.create(request())
  const old = new Date(Date.now() - 60_000)
  await utimes(active.path, old, old)
  for (let index = 0; index < 20; index += 1) {
    const file = path.join(store.directory, `request-old-${index.toString(36)}-${"c".repeat(36)}.json`)
    await writeFile(file, "{}\n", { mode: 0o600 })
    await utimes(file, old, old)
  }
  const future = Date.now() + 5_000
  const result = await store.cleanup(future)
  assert.equal(result.deleted, 16)
  assert.equal((await stat(active.path)).isFile(), true)
  assert.equal((await readdir(store.directory)).filter((name) => name.endsWith(".json")).length, 5)
  active.release()
  await store.cleanup(future + 1)
  await assert.rejects(stat(active.path), { code: "ENOENT" })
})

test("unsafe store namespace and shared/group-permission directories fail closed", async (t) => {
  const fake = await fixture(t, "store-permissions")
  await assert.rejects(RequestStore.open(path.join(fake.root, "other"), "../bad", 1_000), /state namespace/)
  const state = path.join(fake.root, "unsafe-state")
  await mkdir(state, { mode: 0o777 })
  await chmod(state, 0o777)
  await assert.rejects(RequestStore.open(state, namespace, 1_000), /unsafe permissions/)
})
