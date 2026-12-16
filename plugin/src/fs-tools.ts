import type { Context as PluginContext } from "@opencode/plugin/promise/plugin"
import type {
  FilesystemGrant,
  FilesystemGrantMode,
  FilesystemGrantSource,
  FilesystemGrantStatus,
  FilesystemLifetime,
} from "./fs-grants.js"

export interface FilesystemToolRuntime {
  resolveFilesystemGrantPath(requestedPath: string, mode: FilesystemGrantMode): Promise<string>
  requestFilesystemAccess(
    canonicalPath: string,
    mode: FilesystemGrantMode,
    lifetime: FilesystemLifetime,
    source: FilesystemGrantSource,
    reason?: string,
  ): Promise<FilesystemGrant>
  filesystemAccessStatus(): Promise<readonly FilesystemGrantStatus[]>
  revokeFilesystemAccess(grantID: string): Promise<FilesystemGrant>
}

interface ParsedFilesystemRequest {
  readonly path: string
  readonly mode: FilesystemGrantMode
  readonly lifetime: FilesystemLifetime
  readonly reason?: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function onlyFields(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key))
}

function parseLifetime(value: unknown): FilesystemLifetime {
  if (!isRecord(value)) {
    throw new Error("seatbelt-extender: lifetime must be {type:\"ttl\",seconds} or {type:\"forever\"}")
  }
  if (value.type === "forever" && onlyFields(value, ["type"])) return { type: "forever" }
  if (value.type !== "ttl" || !onlyFields(value, ["type", "seconds"])) {
    throw new Error("seatbelt-extender: lifetime must be {type:\"ttl\",seconds} or {type:\"forever\"}")
  }
  if (
    !Number.isSafeInteger(value.seconds) ||
    (value.seconds as number) < 60 ||
    (value.seconds as number) > 604_800
  ) {
    throw new Error("seatbelt-extender: filesystem TTL seconds must be an integer between 60 and 604800")
  }
  return { type: "ttl", seconds: value.seconds as number }
}

function parseRequest(value: unknown): ParsedFilesystemRequest {
  if (!isRecord(value) || !onlyFields(value, ["path", "mode", "lifetime", "reason"])) {
    throw new Error("seatbelt-extender: request_filesystem_access requires path, mode, and lifetime")
  }
  if (typeof value.path !== "string" || value.path.length === 0) {
    throw new Error("seatbelt-extender: request_filesystem_access requires a non-empty absolute path")
  }
  if (value.mode !== "read" && value.mode !== "read-write") {
    throw new Error("seatbelt-extender: mode must be \"read\" or \"read-write\"")
  }
  if (value.reason !== undefined && (typeof value.reason !== "string" || value.reason.trim().length === 0)) {
    throw new Error("seatbelt-extender: reason must be a non-empty string when provided")
  }
  const lifetime = parseLifetime(value.lifetime)
  return {
    path: value.path,
    mode: value.mode,
    lifetime,
    ...(value.reason === undefined ? {} : { reason: value.reason.trim() }),
  }
}

function parseGrantID(value: unknown): string {
  if (
    !isRecord(value) ||
    !onlyFields(value, ["grantID"]) ||
    typeof value.grantID !== "string" ||
    value.grantID.length === 0
  ) {
    throw new Error("seatbelt-extender: revoke_filesystem_access requires a non-empty grantID")
  }
  return value.grantID
}

function formatDuration(lifetime: FilesystemLifetime): string {
  if (lifetime.type === "forever") return "indefinite"
  const s = lifetime.seconds
  if (s % 86_400 === 0) return `${s / 86_400}d`
  if (s % 3_600 === 0) return `${s / 3_600}h`
  if (s % 60 === 0) return `${s / 60}m`
  return `${s}s`
}

function result(value: unknown): { content: string } {
  return { content: JSON.stringify(value, null, 2) }
}

const filesystemRequestSchema = {
  type: "object",
  properties: {
    path: {
      type: "string",
      minLength: 2,
      description:
        "Absolute normalized path to the specific file or directory needed. Prefer the narrowest single file over a broader directory.",
    },
    mode: {
      type: "string",
      enum: ["read", "read-write"],
      description: "Access level. Prefer \"read\" unless writes are strictly required.",
    },
    lifetime: {
      oneOf: [
        {
          type: "object",
          properties: { type: { const: "ttl" }, seconds: { type: "integer", minimum: 60, maximum: 604_800 } },
          required: ["type", "seconds"],
          additionalProperties: false,
        },
        {
          type: "object",
          properties: { type: { const: "forever" } },
          required: ["type"],
          additionalProperties: false,
        },
      ],
      description: "Grant duration. Prefer a short bounded \"ttl\" over \"forever\".",
    },
    reason: {
      type: "string",
      minLength: 1,
      maxLength: 500,
      description: "Optional brief justification shown to the user in the approval prompt.",
    },
  },
  required: ["path", "mode", "lifetime"],
  additionalProperties: false,
} as const

type ToolTransformEditor = Parameters<Parameters<PluginContext["tool"]["transform"]>[0]>[0]

export function addFilesystemTools(
  editor: ToolTransformEditor,
  ctx: Pick<PluginContext, "permission">,
  initialize: () => Promise<FilesystemToolRuntime>,
): void {
  editor.add({
    name: "request_filesystem_access",
    description:
      "Request Seatbelt filesystem access to a specific file or directory for new shell commands in this project worktree, for a bounded TTL or indefinitely. Always request the least privilege that meets your requirements: prefer a single file over a directory, prefer \"read\" over \"read-write\", and prefer a short \"ttl\" over \"forever\". Commands already running keep their existing profile until they exit.",
    input: filesystemRequestSchema,
    options: { namespace: "seatbelt", codemode: true },
    execute: async (input, context) => {
      const parsed = parseRequest(input)
      const runtime = await initialize()
      const canonicalPath = await runtime.resolveFilesystemGrantPath(parsed.path, parsed.mode)
      const lifetimeKind = parsed.lifetime.type === "ttl" ? "temporary" : "permanent"
      const duration = formatDuration(parsed.lifetime)
      const baseLabel = `${parsed.mode} [${lifetimeKind}, ${duration}] ${canonicalPath}`
      const displayResource = parsed.reason === undefined ? baseLabel : `${baseLabel} — ${parsed.reason}`
      const savePrefix = `${parsed.mode} [${lifetimeKind}, *] ${canonicalPath}`
      await ctx.permission.assert({
        sessionID: context.sessionID,
        agent: context.agent,
        source: { type: "tool", messageID: context.messageID, id: context.id },
        action: "seatbelt.filesystem",
        resources: [displayResource],
        save: [savePrefix, `${savePrefix} — *`],
        metadata: {
          scope: "project-worktree",
          path: canonicalPath,
          mode: parsed.mode,
          duration,
          ...(parsed.lifetime.type === "ttl"
            ? { lifetimeSeconds: parsed.lifetime.seconds }
            : { lifetime: "indefinite" }),
          ...(parsed.reason === undefined ? {} : { reason: parsed.reason }),
          semantics: "new-shell-admission-only-running-processes-keep-existing-profile",
        },
      })
      const grant = await runtime.requestFilesystemAccess(
        canonicalPath,
        parsed.mode,
        parsed.lifetime,
        {
          sessionID: context.sessionID,
          agentID: context.agent,
          messageID: context.messageID,
          toolCallID: context.id,
        },
        parsed.reason,
      )
      return result({
        grantID: grant.id,
        scope: "project-worktree",
        path: grant.path,
        mode: grant.mode,
        issuedAt: grant.issuedAt,
        expiresAt: grant.expiresAt,
        note: "Applies only to newly authorized shell commands; running processes keep their existing profiles.",
      })
    },
  })
  editor.add({
    name: "filesystem_access_status",
    description: "List active and expired, non-revoked filesystem grants for this project worktree.",
    input: { type: "object", properties: {}, additionalProperties: false },
    options: { namespace: "seatbelt", codemode: true },
    execute: async () => result({ grants: await (await initialize()).filesystemAccessStatus() }),
  })
  editor.add({
    name: "revoke_filesystem_access",
    description:
      "Revoke a filesystem grant for this project worktree. Later shell commands lose that grant unless another grant applies; running processes are unchanged.",
    input: {
      type: "object",
      properties: { grantID: { type: "string", minLength: 1 } },
      required: ["grantID"],
      additionalProperties: false,
    },
    options: { namespace: "seatbelt", codemode: true },
    execute: async (input) => result(await (await initialize()).revokeFilesystemAccess(parseGrantID(input))),
  })
}
