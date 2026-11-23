import { randomUUID } from "node:crypto"
import { chmod, mkdir, open, opendir, realpath, rename, stat, unlink } from "node:fs/promises"
import path from "node:path"
import { assertRequestPath, isWithin } from "./paths.js"
import type { SbxRequest } from "./policy.js"

export interface PendingRequest {
  readonly path: string
  release(): void
}

export interface CleanupResult {
  readonly scanned: number
  readonly deleted: number
}

const MAX_SCAN = 128
const MAX_DELETE = 16

async function ignoreMissing(operation: () => Promise<void>): Promise<void> {
  try {
    await operation()
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error
  }
}

function assertOwnedPrivateDirectory(info: { uid: number; mode: number }, value: string, allowReadOnly: boolean): void {
  if (process.platform !== "win32") {
    const geteuid = process.geteuid
    if (geteuid !== undefined && info.uid !== geteuid.call(process)) {
      throw new Error(`seatbelt-extender: state directory is not owned by this user: ${value}`)
    }
    const forbidden = allowReadOnly ? 0o022 : 0o077
    if ((info.mode & forbidden) !== 0) {
      throw new Error(`seatbelt-extender: state directory has unsafe permissions: ${value}`)
    }
  }
}

export class RequestStore {
  readonly directory: string
  private readonly requestTtlMs: number
  private readonly active = new Set<string>()
  private readonly protectedUntil = new Map<string, number>()
  private cleanupFlight: Promise<CleanupResult> | undefined
  private lastAutomaticCleanup = 0

  private constructor(directory: string, requestTtlMs: number) {
    this.directory = directory
    this.requestTtlMs = requestTtlMs
  }

  static async open(stateDir: string, namespace: string, requestTtlMs: number): Promise<RequestStore> {
    assertRequestPath(stateDir, "option stateDir")
    if (!/^[a-f0-9]{64}$/.test(namespace)) {
      throw new Error("seatbelt-extender: invalid internal state namespace")
    }
    await mkdir(stateDir, { recursive: true, mode: 0o700 })
    const root = assertRequestPath(await realpath(stateDir), "canonical stateDir")
    const rootInfo = await stat(root)
    if (!rootInfo.isDirectory()) throw new Error(`seatbelt-extender: stateDir is not a directory: ${root}`)
    assertOwnedPrivateDirectory(rootInfo, root, true)

    const requestedDirectory = path.posix.join(root, namespace)
    await mkdir(requestedDirectory, { recursive: true, mode: 0o700 })
    const directory = assertRequestPath(await realpath(requestedDirectory), "canonical request directory")
    if (!isWithin(root, directory) || directory === root) {
      throw new Error("seatbelt-extender: request state namespace escapes stateDir")
    }
    await chmod(directory, 0o700)
    const info = await stat(directory)
    if (!info.isDirectory()) throw new Error("seatbelt-extender: request state is not a directory")
    assertOwnedPrivateDirectory(info, directory, false)
    return new RequestStore(directory, requestTtlMs)
  }

  async create(request: SbxRequest, retainForMs = this.requestTtlMs): Promise<PendingRequest> {
    const basename = `request-${Date.now().toString(36)}-${randomUUID()}.json`
    const finalPath = path.posix.join(this.directory, basename)
    const temporaryPath = path.posix.join(this.directory, `.${basename}.${randomUUID()}.tmp`)
    const contents = `${JSON.stringify(request, null, 2)}\n`
    this.active.add(finalPath)
    this.active.add(temporaryPath)
    this.protectedUntil.set(finalPath, Date.now() + Math.max(this.requestTtlMs, retainForMs))

    let handle: Awaited<ReturnType<typeof open>> | undefined
    try {
      handle = await open(temporaryPath, "wx", 0o600)
      await handle.writeFile(contents, "utf8")
      await handle.sync()
      await handle.close()
      handle = undefined
      await rename(temporaryPath, finalPath)
      this.active.delete(temporaryPath)
      let released = false
      return {
        path: finalPath,
        release: () => {
          if (released) return
          released = true
          this.active.delete(finalPath)
        },
      }
    } catch (error) {
      if (handle !== undefined) await handle.close().catch(() => undefined)
      this.active.delete(finalPath)
      this.active.delete(temporaryPath)
      this.protectedUntil.delete(finalPath)
      await ignoreMissing(() => unlink(temporaryPath))
      await ignoreMissing(() => unlink(finalPath))
      throw new Error("seatbelt-extender: could not write an atomic per-command request", { cause: error })
    }
  }

  scheduleCleanup(): void {
    const now = Date.now()
    const interval = Math.min(60_000, Math.max(1_000, this.requestTtlMs / 2))
    if (now - this.lastAutomaticCleanup < interval) return
    this.lastAutomaticCleanup = now
    void this.cleanup(now).catch(() => undefined)
  }

  cleanup(now = Date.now()): Promise<CleanupResult> {
    if (this.cleanupFlight !== undefined) return this.cleanupFlight
    const flight = this.performCleanup(now).finally(() => {
      if (this.cleanupFlight === flight) this.cleanupFlight = undefined
    })
    this.cleanupFlight = flight
    return flight
  }

  private async performCleanup(now: number): Promise<CleanupResult> {
    const directory = await opendir(this.directory)
    let scanned = 0
    let deleted = 0
    try {
      while (scanned < MAX_SCAN && deleted < MAX_DELETE) {
        const entry = await directory.read()
        if (entry === null) break
        scanned += 1
        const final = /^request-[a-z0-9-]+\.json$/.test(entry.name)
        const temporary = /^\.request-[a-z0-9-]+\.json\.[a-z0-9-]+\.tmp$/.test(entry.name)
        if ((!final && !temporary) || !entry.isFile()) continue
        const candidate = path.posix.join(this.directory, entry.name)
        if (this.active.has(candidate)) continue
        const info = await stat(candidate).catch((error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return undefined
          throw error
        })
        if (info === undefined || !info.isFile()) continue
        if ((this.protectedUntil.get(candidate) ?? 0) > now) continue
        if (now - info.mtimeMs < this.requestTtlMs) continue
        await ignoreMissing(() => unlink(candidate))
        this.protectedUntil.delete(candidate)
        deleted += 1
      }
    } finally {
      await directory.close()
    }
    return { scanned, deleted }
  }

}
