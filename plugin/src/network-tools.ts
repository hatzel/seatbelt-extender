import type { Context as PluginContext } from "@opencode/plugin/promise/plugin"
import type { NetworkGrant, NetworkGrantSource, NetworkGrantStatus, NetworkLifetime } from "./network-grants.js"

export interface NetworkToolRuntime {
  requestNetworkAccess(lifetime: NetworkLifetime, source: NetworkGrantSource, reason?: string): Promise<NetworkGrant>
  networkAccessStatus(): Promise<readonly NetworkGrantStatus[]>
  revokeNetworkAccess(grantID: string): Promise<NetworkGrant>
}

interface ParsedNetworkRequest {
  readonly lifetime: NetworkLifetime
  readonly reason: string
}

const MAX_REASON_LENGTH = 500

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function onlyFields(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key))
}

function formatDuration(lifetime: NetworkLifetime): string {
  if (lifetime.type === "forever") return "indefinite"
  const s = lifetime.seconds
  if (s % 86_400 === 0) return `${s / 86_400}d`
  if (s % 3_600 === 0) return `${s / 3_600}h`
  if (s % 60 === 0) return `${s / 60}m`
  return `${s}s`
}

function parseNetworkRequest(value: unknown): ParsedNetworkRequest {
  if (!isRecord(value) || !onlyFields(value, ["lifetime", "reason"]) || !isRecord(value.lifetime)) {
    throw new Error("seatbelt-extender: request_network_access requires lifetime and reason")
  }
  if (
    typeof value.reason !== "string" ||
    value.reason.trim().length === 0 ||
    value.reason.length > MAX_REASON_LENGTH
  ) {
    throw new Error(
      `seatbelt-extender: request_network_access requires a non-empty reason up to ${MAX_REASON_LENGTH} characters`,
    )
  }
  const lifetime = value.lifetime
  if (lifetime.type === "forever" && onlyFields(lifetime, ["type"])) {
    return { lifetime: { type: "forever" }, reason: value.reason.trim() }
  }
  if (lifetime.type !== "ttl" || !onlyFields(lifetime, ["type", "seconds"])) {
    throw new Error("seatbelt-extender: lifetime must be {type:\"ttl\",seconds} or {type:\"forever\"}")
  }
  if (
    !Number.isSafeInteger(lifetime.seconds) ||
    (lifetime.seconds as number) < 60 ||
    (lifetime.seconds as number) > 604_800
  ) {
    throw new Error("seatbelt-extender: network TTL seconds must be an integer between 60 and 604800")
  }
  return { lifetime: { type: "ttl", seconds: lifetime.seconds as number }, reason: value.reason.trim() }
}

function parseGrantID(value: unknown): string {
  if (!isRecord(value) || !onlyFields(value, ["grantID"]) || typeof value.grantID !== "string" || value.grantID.length === 0) {
    throw new Error("seatbelt-extender: revoke_network_access requires a non-empty grantID")
  }
  return value.grantID
}

function result(value: unknown): { content: string } {
  return { content: JSON.stringify(value, null, 2) }
}

const lifetimeSchema = {
  type: "object",
  properties: {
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
      description: "Grant duration. Prefer the shortest bounded \"ttl\" that meets your needs over \"forever\".",
    },
    reason: {
      type: "string",
      minLength: 1,
      maxLength: MAX_REASON_LENGTH,
      description:
        "Clear explanation of why network access is needed (e.g., which package registry, API, or host operation requires it). Shown directly to the user in the approval prompt.",
    },
  },
  required: ["lifetime", "reason"],
  additionalProperties: false,
} as const

type ToolTransformEditor = Parameters<Parameters<PluginContext["tool"]["transform"]>[0]>[0]

export function addNetworkTools(
  editor: ToolTransformEditor,
  ctx: Pick<PluginContext, "permission">,
  initialize: () => Promise<NetworkToolRuntime>,
): void {
  editor.add({
    name: "request_network_access",
    description:
      "Request unrestricted networking for new shell commands in this project worktree, for a bounded TTL or indefinitely. Always request the least privilege that meets your requirements: prefer the shortest bounded \"ttl\" needed over \"forever\", and provide a clear reason explaining what needs network access. Commands already authorized keep their profile until they exit.",
    input: lifetimeSchema,
    options: { namespace: "seatbelt", codemode: true },
    execute: async (input, context) => {
      const { lifetime, reason } = parseNetworkRequest(input)
      const resourceKind = lifetime.type === "ttl" ? "temporary" : "permanent"
      const duration = formatDuration(lifetime)
      const displayResource =
        lifetime.type === "ttl" ? `temporary (${duration}) — ${reason}` : `permanent — ${reason}`
      await ctx.permission.assert({
        sessionID: context.sessionID,
        agent: context.agent,
        source: { type: "tool", messageID: context.messageID, id: context.id },
        action: "seatbelt.network",
        resources: [displayResource],
        save: [`${resourceKind}*`],
        metadata: {
          summary: `Allow unrestricted shell networking (${duration}): ${reason}`,
          reason,
          duration,
          scope: "project-worktree",
          ...(lifetime.type === "ttl" ? { lifetimeSeconds: lifetime.seconds } : { lifetime: "indefinite" }),
          semantics: "new-shell-admission-only-running-processes-keep-existing-profile",
        },
      })
      const runtime = await initialize()
      const grant = await runtime.requestNetworkAccess(
        lifetime,
        {
          sessionID: context.sessionID,
          agentID: context.agent,
          messageID: context.messageID,
          toolCallID: context.id,
        },
        reason,
      )
      return result({
        grantID: grant.id,
        scope: "project-worktree",
        network: "allow-unrestricted",
        duration,
        reason: grant.reason,
        issuedAt: grant.issuedAt,
        expiresAt: grant.expiresAt,
        note: "Applies only to newly authorized shell commands; running processes keep their existing profiles.",
      })
    },
  })
  editor.add({
    name: "network_access_status",
    description: "List active and expired, non-revoked network grants for this project worktree.",
    input: { type: "object", properties: {}, additionalProperties: false },
    options: { namespace: "seatbelt", codemode: true },
    execute: async () => result({ grants: await (await initialize()).networkAccessStatus() }),
  })
  editor.add({
    name: "revoke_network_access",
    description:
      "Revoke a network grant for this project worktree. Later shell commands are denied unless another grant applies; running processes are unchanged.",
    input: {
      type: "object",
      properties: { grantID: { type: "string", minLength: 1 } },
      required: ["grantID"],
      additionalProperties: false,
    },
    options: { namespace: "seatbelt", codemode: true },
    execute: async (input) => result(await (await initialize()).revokeNetworkAccess(parseGrantID(input))),
  })
}

export async function registerNetworkTools(
  ctx: Pick<PluginContext, "tool" | "permission">,
  initialize: () => Promise<NetworkToolRuntime>,
) {
  return ctx.tool.transform((editor) => {
    editor.namespace({ name: "seatbelt", description: "Worktree-scoped Seatbelt network grants" })
    addNetworkTools(editor, ctx, initialize)
  })
}
