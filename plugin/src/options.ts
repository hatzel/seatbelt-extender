import { assertRequestPath } from "./paths.js"

export interface PluginOptions {
  readonly binary: string
  readonly stateDir: string
  readonly cacheDir?: string
  readonly probeTimeoutMs: number
  readonly requestTtlMs: number
  readonly realShell?: string
  readonly allowUnsandboxedTool: boolean
  readonly extraRead: readonly string[]
}

const allowed = new Set([
  "binary",
  "stateDir",
  "cacheDir",
  "probeTimeoutMs",
  "requestTtlMs",
  "realShell",
  "allowUnsandboxedTool",
  "extraRead",
])

function parseExtraRead(value: unknown): readonly string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    throw new Error("seatbelt-extender: option extraRead must be an array of absolute path strings")
  }
  const seen = new Set<string>()
  for (const item of value) {
    if (typeof item !== "string") {
      throw new Error("seatbelt-extender: option extraRead must be an array of absolute path strings")
    }
    seen.add(assertRequestPath(item, "option extraRead"))
  }
  return [...seen].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
}

function boundedInteger(value: unknown, name: string, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    throw new Error(
      `seatbelt-extender: option ${name} must be an integer between ${minimum} and ${maximum}`,
    )
  }
  return value as number
}

export function parseOptions(value: unknown): PluginOptions {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("seatbelt-extender: plugin options must be an object")
  }

  const input = value as Record<string, unknown>
  const unknown = Object.keys(input).filter((key) => !allowed.has(key))
  if (unknown.length > 0) {
    throw new Error(`seatbelt-extender: unknown plugin option(s): ${unknown.sort().join(", ")}`)
  }
  if (typeof input.binary !== "string") {
    throw new Error("seatbelt-extender: option binary is required and must be an absolute path")
  }
  if (typeof input.stateDir !== "string") {
    throw new Error("seatbelt-extender: option stateDir is required and must be an absolute path")
  }

  if (input.cacheDir !== undefined && typeof input.cacheDir !== "string") {
    throw new Error("seatbelt-extender: option cacheDir must be an absolute path string")
  }
  const cacheDir = input.cacheDir === undefined ? undefined : assertRequestPath(input.cacheDir, "option cacheDir")
  if (input.realShell !== undefined && typeof input.realShell !== "string") {
    throw new Error("seatbelt-extender: option realShell must be an absolute path string")
  }
  if (input.allowUnsandboxedTool !== undefined && typeof input.allowUnsandboxedTool !== "boolean") {
    throw new Error("seatbelt-extender: option allowUnsandboxedTool must be a boolean")
  }
  const realShell = input.realShell === undefined ? undefined : assertRequestPath(input.realShell, "option realShell")
  return {
    binary: assertRequestPath(input.binary, "option binary"),
    stateDir: assertRequestPath(input.stateDir, "option stateDir"),
    ...(cacheDir === undefined ? {} : { cacheDir }),
    probeTimeoutMs: boundedInteger(input.probeTimeoutMs ?? 10_000, "probeTimeoutMs", 1, 60_000),
    requestTtlMs: boundedInteger(
      input.requestTtlMs ?? 3_600_000,
      "requestTtlMs",
      1_000,
      86_400_000,
    ),
    ...(realShell === undefined ? {} : { realShell }),
    allowUnsandboxedTool: input.allowUnsandboxedTool ?? false,
    extraRead: parseExtraRead(input.extraRead),
  }
}
