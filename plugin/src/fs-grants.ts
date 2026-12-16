import { randomUUID } from "node:crypto"
import { realpath } from "node:fs/promises"
import path from "node:path"
import type { StorageDomain } from "@opencode/plugin/promise/storage"
import { assertRequestPath, isWithin } from "./paths.js"
import type { ProjectRoots } from "./paths.js"
import type { Grant } from "./policy.js"

export type FilesystemGrantMode = "read" | "read-write"
export type FilesystemLifetime =
  | { readonly type: "ttl"; readonly seconds: number }
  | { readonly type: "forever" }

export interface FilesystemGrantSource {
  readonly sessionID: string
  readonly agentID?: string
  readonly messageID?: string
  readonly toolCallID?: string
}

export interface FilesystemGrant {
  readonly version: 1
  readonly id: string
  readonly capability: "shell.filesystem"
  readonly path: string
  readonly mode: FilesystemGrantMode
  readonly projectRoot: string
  readonly worktreeRoot: string
  readonly sessionID: string
  readonly agentID?: string
  readonly messageID?: string
  readonly toolCallID?: string
  readonly reason?: string
  readonly issuedAt: string
  readonly expiresAt: string | null
  readonly revokedAt?: string
}

export interface FilesystemGrantStatus extends FilesystemGrant {
  readonly active: boolean
}

interface GrantEnvelope {
  readonly version: 1
  readonly grants: readonly FilesystemGrant[]
}

const STORAGE_KEY = "fs-grants/v1"
const MAX_TTL_SECONDS = 604_800
const MAX_REASON_LENGTH = 500

function clone<T>(value: T): T {
  return structuredClone(value)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function isIsoTimestamp(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    Number.isFinite(Date.parse(value)) &&
    new Date(Date.parse(value)).toISOString() === value
  )
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0
}

function validateLifetime(value: FilesystemLifetime): void {
  if (value.type === "forever") return
  if (value.type !== "ttl" || !Number.isSafeInteger(value.seconds)) {
    throw new Error("seatbelt-extender: filesystem lifetime must be a bounded TTL or forever")
  }
  if (value.seconds < 60 || value.seconds > MAX_TTL_SECONDS) {
    throw new Error("seatbelt-extender: filesystem TTL must be between 60 and 604800 seconds")
  }
}

function validateMode(value: unknown): asserts value is FilesystemGrantMode {
  if (value !== "read" && value !== "read-write") {
    throw new Error("seatbelt-extender: filesystem grant mode must be \"read\" or \"read-write\"")
  }
}

function validateReason(value: unknown): string | undefined {
  if (value === undefined) return undefined
  if (typeof value !== "string" || value.trim().length === 0 || value.length > MAX_REASON_LENGTH) {
    throw new Error(`seatbelt-extender: reason must be a non-empty string up to ${MAX_REASON_LENGTH} characters`)
  }
  return value.trim()
}

/**
 * Canonicalize an existing path, or canonicalize the deepest existing ancestor
 * for a nonexistent target path so symlinked parents (/tmp -> /private/tmp)
 * match Seatbelt's resolved-path checks.
 */
export async function canonicalizeGrantPath(value: string): Promise<string> {
  const normalized = assertRequestPath(value, "filesystem grant path")
  const trailing: string[] = []
  let current = normalized
  while (true) {
    try {
      const resolved = await realpath(current)
      const combined = trailing.length === 0 ? resolved : path.posix.join(resolved, ...trailing)
      return assertRequestPath(combined, "canonical filesystem grant path")
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        throw new Error(`seatbelt-extender: cannot resolve filesystem grant path ${normalized}`, { cause: error })
      }
      const parent = path.posix.dirname(current)
      if (parent === current) {
        return normalized
      }
      trailing.unshift(path.posix.basename(current))
      current = parent
    }
  }
}

export function assertSafeWriteGrant(
  targetPath: string,
  protectedWritePaths: readonly string[],
  realHome = process.env.HOME,
): void {
  if (typeof realHome === "string" && realHome.startsWith("/") && realHome !== "/") {
    const cleanHome = realHome.replace(/\/+$/, "")
    if (targetPath === cleanHome || isWithin(targetPath, cleanHome)) {
      throw new Error(
        `seatbelt-extender: refusing read-write grant covering the real HOME directory (${cleanHome})`,
      )
    }
  }
  for (const protectedPath of protectedWritePaths) {
    if (isWithin(targetPath, protectedPath) || isWithin(protectedPath, targetPath)) {
      throw new Error(
        `seatbelt-extender: refusing read-write grant overlapping protected seatbelt path ${protectedPath}`,
      )
    }
  }
}

function validGrant(value: unknown): value is FilesystemGrant {
  if (!isRecord(value)) return false
  const known = new Set([
    "version",
    "id",
    "capability",
    "path",
    "mode",
    "projectRoot",
    "worktreeRoot",
    "sessionID",
    "agentID",
    "messageID",
    "toolCallID",
    "reason",
    "issuedAt",
    "expiresAt",
    "revokedAt",
  ])
  if (Object.keys(value).some((key) => !known.has(key))) return false
  if (value.version !== 1 || value.capability !== "shell.filesystem") return false
  if (value.mode !== "read" && value.mode !== "read-write") return false
  if (
    !isNonEmptyString(value.id) ||
    !isNonEmptyString(value.path) ||
    !isNonEmptyString(value.projectRoot) ||
    !isNonEmptyString(value.worktreeRoot) ||
    !isNonEmptyString(value.sessionID)
  ) {
    return false
  }
  try {
    assertRequestPath(value.path, "stored grant path")
  } catch {
    return false
  }
  for (const key of ["agentID", "messageID", "toolCallID", "reason"]) {
    if (value[key] !== undefined && (typeof value[key] !== "string" || value[key].length === 0)) return false
  }
  if (!isIsoTimestamp(value.issuedAt)) return false
  if (value.expiresAt !== null && !isIsoTimestamp(value.expiresAt)) return false
  if (value.revokedAt !== undefined && !isIsoTimestamp(value.revokedAt)) return false
  if (value.revokedAt !== undefined && Date.parse(value.revokedAt) < Date.parse(value.issuedAt)) return false
  return value.expiresAt === null || Date.parse(value.expiresAt) > Date.parse(value.issuedAt)
}

function decodeEnvelope(value: unknown): GrantEnvelope {
  if (value === undefined) return { version: 1, grants: [] }
  if (!isRecord(value) || value.version !== 1 || !Array.isArray(value.grants)) {
    throw new Error("seatbelt-extender: stored filesystem grant state has an invalid schema")
  }
  if (Object.keys(value).some((key) => key !== "version" && key !== "grants")) {
    throw new Error("seatbelt-extender: stored filesystem grant state has unknown fields")
  }
  if (!value.grants.every(validGrant)) {
    throw new Error("seatbelt-extender: stored filesystem grant state contains an invalid grant")
  }
  return { version: 1, grants: clone(value.grants) }
}

export class FilesystemGrantBroker {
  readonly roots: ProjectRoots
  private readonly storage: Pick<StorageDomain, "get" | "set">
  private readonly protectedWritePaths: readonly string[]
  private readonly now: () => number
  private grants: FilesystemGrant[]
  private unavailable: Error | undefined
  private queue: Promise<void> = Promise.resolve()

  private constructor(
    storage: Pick<StorageDomain, "get" | "set">,
    roots: ProjectRoots,
    protectedWritePaths: readonly string[],
    now: () => number,
    grants: FilesystemGrant[],
    unavailable?: Error,
  ) {
    this.storage = storage
    this.roots = roots
    this.protectedWritePaths = [...protectedWritePaths]
    this.now = now
    this.grants = grants
    this.unavailable = unavailable
  }

  static async open(
    storage: Pick<StorageDomain, "get" | "set">,
    roots: ProjectRoots,
    protectedWritePaths: readonly string[] = [],
    now: () => number = Date.now,
  ): Promise<FilesystemGrantBroker> {
    try {
      const stored = decodeEnvelope(await storage.get(STORAGE_KEY))
      return new FilesystemGrantBroker(storage, roots, protectedWritePaths, now, [...stored.grants])
    } catch (error) {
      const unavailable = new Error("seatbelt-extender: filesystem grant state is unavailable; denying dynamic grants", {
        cause: error,
      })
      return new FilesystemGrantBroker(storage, roots, protectedWritePaths, now, [], unavailable)
    }
  }

  get problem(): string | undefined {
    return this.unavailable?.message
  }

  async resolveAndValidatePath(requestedPath: string, mode: FilesystemGrantMode): Promise<string> {
    validateMode(mode)
    const canonical = await canonicalizeGrantPath(requestedPath)
    if (mode === "read-write") {
      assertSafeWriteGrant(canonical, this.protectedWritePaths)
    }
    return canonical
  }

  activeGrants(): readonly Grant[] {
    if (this.unavailable !== undefined) return []
    const now = this.now()
    return this.grants
      .filter((grant) => this.matches(grant, now))
      .map((grant) => ({ path: grant.path, mode: grant.mode }))
  }

  request(
    canonicalPath: string,
    mode: FilesystemGrantMode,
    lifetime: FilesystemLifetime,
    source: FilesystemGrantSource,
    reason?: string,
  ): Promise<FilesystemGrant> {
    assertRequestPath(canonicalPath, "filesystem grant path")
    validateMode(mode)
    if (mode === "read-write") {
      assertSafeWriteGrant(canonicalPath, this.protectedWritePaths)
    }
    validateLifetime(lifetime)
    this.validateSource(source)
    const cleanReason = validateReason(reason)
    return this.serialize(async () => {
      this.assertAvailable()
      const issuedMs = this.now()
      const issuedAt = new Date(issuedMs).toISOString()
      const expiresAt =
        lifetime.type === "forever" ? null : new Date(this.expiration(issuedMs, lifetime.seconds)).toISOString()
      const grant: FilesystemGrant = {
        version: 1,
        id: randomUUID(),
        capability: "shell.filesystem",
        path: canonicalPath,
        mode,
        projectRoot: this.roots.projectRoot,
        worktreeRoot: this.roots.worktreeRoot,
        sessionID: source.sessionID,
        ...(source.agentID === undefined ? {} : { agentID: source.agentID }),
        ...(source.messageID === undefined ? {} : { messageID: source.messageID }),
        ...(source.toolCallID === undefined ? {} : { toolCallID: source.toolCallID }),
        ...(cleanReason === undefined ? {} : { reason: cleanReason }),
        issuedAt,
        expiresAt,
      }
      await this.commit([...this.grants, grant])
      return clone(grant)
    })
  }

  status(): Promise<readonly FilesystemGrantStatus[]> {
    return this.serialize(async () => {
      this.assertAvailable()
      const now = this.now()
      return this.grants
        .filter((grant) => grant.revokedAt === undefined && this.owned(grant))
        .map((grant) => ({ ...clone(grant), active: this.matches(grant, now) }))
    })
  }

  revoke(id: string): Promise<FilesystemGrant> {
    if (typeof id !== "string" || id.length === 0) {
      throw new Error("seatbelt-extender: grantID must be a non-empty string")
    }
    return this.serialize(async () => {
      this.assertAvailable()
      const index = this.grants.findIndex((grant) => grant.id === id && this.owned(grant))
      const grant = this.grants[index]
      if (grant === undefined) throw new Error("seatbelt-extender: filesystem grant was not found in this worktree")
      if (grant.revokedAt !== undefined) return clone(grant)
      const revoked: FilesystemGrant = { ...grant, revokedAt: new Date(this.now()).toISOString() }
      const next = [...this.grants]
      next[index] = revoked
      await this.commit(next)
      return clone(revoked)
    })
  }

  private owned(grant: FilesystemGrant): boolean {
    return (
      grant.capability === "shell.filesystem" &&
      grant.projectRoot === this.roots.projectRoot &&
      grant.worktreeRoot === this.roots.worktreeRoot
    )
  }

  private matches(grant: FilesystemGrant, now: number): boolean {
    return (
      this.owned(grant) &&
      grant.revokedAt === undefined &&
      (grant.expiresAt === null || now < Date.parse(grant.expiresAt))
    )
  }

  private expiration(issuedMs: number, seconds: number): number {
    const expires = issuedMs + seconds * 1_000
    if (!Number.isSafeInteger(expires) || expires <= issuedMs) {
      throw new Error("seatbelt-extender: filesystem grant expiration is outside the supported range")
    }
    return expires
  }

  private validateSource(source: FilesystemGrantSource): void {
    if (typeof source.sessionID !== "string" || source.sessionID.length === 0) {
      throw new Error("seatbelt-extender: filesystem grant source has no session identity")
    }
    for (const value of [source.agentID, source.messageID, source.toolCallID]) {
      if (value !== undefined && (typeof value !== "string" || value.length === 0)) {
        throw new Error("seatbelt-extender: filesystem grant source attribution is invalid")
      }
    }
  }

  private assertAvailable(): void {
    if (this.unavailable !== undefined) throw this.unavailable
  }

  private async commit(next: FilesystemGrant[]): Promise<void> {
    const envelope: GrantEnvelope = { version: 1, grants: next }
    try {
      const serialized = JSON.parse(JSON.stringify(envelope)) as Parameters<StorageDomain["set"]>[1]
      await this.storage.set(STORAGE_KEY, serialized)
      this.grants = next
    } catch (error) {
      this.unavailable = new Error(
        "seatbelt-extender: could not persist filesystem grant state; denying dynamic grants",
        { cause: error },
      )
      throw this.unavailable
    }
  }

  private serialize<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation, operation)
    this.queue = result.then(
      () => undefined,
      () => undefined,
    )
    return result
  }
}
