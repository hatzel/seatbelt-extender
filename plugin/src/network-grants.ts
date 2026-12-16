import { randomUUID } from "node:crypto"
import type { StorageDomain } from "@opencode/plugin/promise/storage"
import type { ProjectRoots } from "./paths.js"

export type NetworkMode = "deny" | "allow"
export type NetworkLifetime =
  | { readonly type: "ttl"; readonly seconds: number }
  | { readonly type: "forever" }

export interface NetworkGrantSource {
  readonly sessionID: string
  readonly agentID?: string
  readonly messageID?: string
  readonly toolCallID?: string
}

export interface NetworkGrant {
  readonly version: 1
  readonly id: string
  readonly capability: "shell.network"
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

export interface NetworkGrantStatus extends NetworkGrant {
  readonly active: boolean
}

interface GrantEnvelope {
  readonly version: 1
  readonly grants: readonly NetworkGrant[]
}

const STORAGE_KEY = "network-grants/v1"
const MAX_TTL_SECONDS = 604_800
const MAX_REASON_LENGTH = 500

function clone<T>(value: T): T {
  return structuredClone(value)
}

function validateLifetime(value: NetworkLifetime): void {
  if (value.type === "forever") return
  if (value.type !== "ttl" || !Number.isSafeInteger(value.seconds)) {
    throw new Error("seatbelt-extender: network lifetime must be a bounded TTL or forever")
  }
  if (value.seconds < 60 || value.seconds > MAX_TTL_SECONDS) {
    throw new Error("seatbelt-extender: network TTL must be between 60 and 604800 seconds")
  }
}

function validateReason(value: unknown): string | undefined {
  if (value === undefined) return undefined
  if (typeof value !== "string" || value.trim().length === 0 || value.length > MAX_REASON_LENGTH) {
    throw new Error(`seatbelt-extender: reason must be a non-empty string up to ${MAX_REASON_LENGTH} characters`)
  }
  return value.trim()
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

function validGrant(value: unknown): value is NetworkGrant {
  if (!isRecord(value)) return false
  const known = new Set([
    "version",
    "id",
    "capability",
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
  if (value.version !== 1 || value.capability !== "shell.network") return false
  if (
    !isNonEmptyString(value.id) ||
    !isNonEmptyString(value.projectRoot) ||
    !isNonEmptyString(value.worktreeRoot) ||
    !isNonEmptyString(value.sessionID)
  ) {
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
    throw new Error("seatbelt-extender: stored network grant state has an invalid schema")
  }
  if (Object.keys(value).some((key) => key !== "version" && key !== "grants")) {
    throw new Error("seatbelt-extender: stored network grant state has unknown fields")
  }
  if (!value.grants.every(validGrant)) {
    throw new Error("seatbelt-extender: stored network grant state contains an invalid grant")
  }
  return { version: 1, grants: clone(value.grants) }
}

export class NetworkGrantBroker {
  readonly roots: ProjectRoots
  private readonly storage: Pick<StorageDomain, "get" | "set">
  private readonly now: () => number
  private grants: NetworkGrant[]
  private unavailable: Error | undefined
  private queue: Promise<void> = Promise.resolve()

  private constructor(
    storage: Pick<StorageDomain, "get" | "set">,
    roots: ProjectRoots,
    now: () => number,
    grants: NetworkGrant[],
    unavailable?: Error,
  ) {
    this.storage = storage
    this.roots = roots
    this.now = now
    this.grants = grants
    this.unavailable = unavailable
  }

  static async open(
    storage: Pick<StorageDomain, "get" | "set">,
    roots: ProjectRoots,
    now: () => number = Date.now,
  ): Promise<NetworkGrantBroker> {
    try {
      const stored = decodeEnvelope(await storage.get(STORAGE_KEY))
      return new NetworkGrantBroker(storage, roots, now, [...stored.grants])
    } catch (error) {
      const unavailable = new Error("seatbelt-extender: network grant state is unavailable; denying dynamic grants", {
        cause: error,
      })
      return new NetworkGrantBroker(storage, roots, now, [], unavailable)
    }
  }

  get problem(): string | undefined {
    return this.unavailable?.message
  }

  networkMode(): NetworkMode {
    if (this.unavailable !== undefined) return "deny"
    const now = this.now()
    return this.grants.some((grant) => this.matches(grant, now)) ? "allow" : "deny"
  }

  request(lifetime: NetworkLifetime, source: NetworkGrantSource, reason?: string): Promise<NetworkGrant> {
    validateLifetime(lifetime)
    this.validateSource(source)
    const cleanReason = validateReason(reason)
    return this.serialize(async () => {
      this.assertAvailable()
      const issuedMs = this.now()
      const issuedAt = new Date(issuedMs).toISOString()
      const expiresAt = lifetime.type === "forever" ? null : new Date(this.expiration(issuedMs, lifetime.seconds)).toISOString()
      const grant: NetworkGrant = {
        version: 1,
        id: randomUUID(),
        capability: "shell.network",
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

  status(): Promise<readonly NetworkGrantStatus[]> {
    return this.serialize(async () => {
      this.assertAvailable()
      const now = this.now()
      return this.grants
        .filter((grant) => grant.revokedAt === undefined && this.owned(grant))
        .map((grant) => ({ ...clone(grant), active: this.matches(grant, now) }))
    })
  }

  revoke(id: string): Promise<NetworkGrant> {
    if (typeof id !== "string" || id.length === 0) {
      throw new Error("seatbelt-extender: grantID must be a non-empty string")
    }
    return this.serialize(async () => {
      this.assertAvailable()
      const index = this.grants.findIndex((grant) => grant.id === id && this.owned(grant))
      const grant = this.grants[index]
      if (grant === undefined) throw new Error("seatbelt-extender: network grant was not found in this worktree")
      if (grant.revokedAt !== undefined) return clone(grant)
      const revoked: NetworkGrant = { ...grant, revokedAt: new Date(this.now()).toISOString() }
      const next = [...this.grants]
      next[index] = revoked
      await this.commit(next)
      return clone(revoked)
    })
  }

  private owned(grant: NetworkGrant): boolean {
    return (
      grant.capability === "shell.network" &&
      grant.projectRoot === this.roots.projectRoot &&
      grant.worktreeRoot === this.roots.worktreeRoot
    )
  }

  private matches(grant: NetworkGrant, now: number): boolean {
    return (
      this.owned(grant) &&
      grant.revokedAt === undefined &&
      (grant.expiresAt === null || now < Date.parse(grant.expiresAt))
    )
  }

  private expiration(issuedMs: number, seconds: number): number {
    const expires = issuedMs + seconds * 1_000
    if (!Number.isSafeInteger(expires) || expires <= issuedMs) {
      throw new Error("seatbelt-extender: network grant expiration is outside the supported range")
    }
    return expires
  }

  private validateSource(source: NetworkGrantSource): void {
    if (typeof source.sessionID !== "string" || source.sessionID.length === 0) {
      throw new Error("seatbelt-extender: network grant source has no session identity")
    }
    for (const value of [source.agentID, source.messageID, source.toolCallID]) {
      if (value !== undefined && (typeof value !== "string" || value.length === 0)) {
        throw new Error("seatbelt-extender: network grant source attribution is invalid")
      }
    }
  }

  private assertAvailable(): void {
    if (this.unavailable !== undefined) throw this.unavailable
  }

  private async commit(next: NetworkGrant[]): Promise<void> {
    const envelope: GrantEnvelope = { version: 1, grants: next }
    try {
      const serialized = JSON.parse(JSON.stringify(envelope)) as Parameters<StorageDomain["set"]>[1]
      await this.storage.set(STORAGE_KEY, serialized)
      this.grants = next
    } catch (error) {
      this.unavailable = new Error("seatbelt-extender: could not persist network grant state; denying dynamic grants", {
        cause: error,
      })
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
