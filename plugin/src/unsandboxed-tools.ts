import { spawn } from "node:child_process"
import type { Context as PluginContext } from "@opencode/plugin/promise/plugin"

export interface UnsandboxedExecutionConfig {
  readonly shell: string
  readonly cwd: string
}

export interface UnsandboxedToolRuntime {
  unsandboxedExecutionConfig(requestedCwd?: string): Promise<UnsandboxedExecutionConfig>
}

interface ParsedUnsandboxedRequest {
  readonly command: string
  readonly reason: string
  readonly cwd?: string
  readonly timeoutMs: number
}

const DEFAULT_TIMEOUT_MS = 60_000
const MIN_TIMEOUT_MS = 1_000
const MAX_TIMEOUT_MS = 300_000
const MAX_REASON_LENGTH = 500
const MAX_OUTPUT_BYTES = 64 * 1024

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function onlyFields(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key))
}

function parseRequest(value: unknown): ParsedUnsandboxedRequest {
  if (!isRecord(value) || !onlyFields(value, ["command", "reason", "cwd", "timeoutMs"])) {
    throw new Error("seatbelt-extender: run_unsandboxed requires command and reason")
  }
  if (typeof value.command !== "string" || value.command.trim().length === 0) {
    throw new Error("seatbelt-extender: run_unsandboxed requires a non-empty command string")
  }
  if (typeof value.reason !== "string" || value.reason.trim().length === 0 || value.reason.length > MAX_REASON_LENGTH) {
    throw new Error(
      `seatbelt-extender: run_unsandboxed requires a non-empty reason up to ${MAX_REASON_LENGTH} characters`,
    )
  }
  if (value.cwd !== undefined && (typeof value.cwd !== "string" || value.cwd.length === 0)) {
    throw new Error("seatbelt-extender: cwd must be a non-empty absolute path string")
  }
  let timeoutMs = DEFAULT_TIMEOUT_MS
  if (value.timeoutMs !== undefined) {
    if (
      !Number.isSafeInteger(value.timeoutMs) ||
      (value.timeoutMs as number) < MIN_TIMEOUT_MS ||
      (value.timeoutMs as number) > MAX_TIMEOUT_MS
    ) {
      throw new Error(
        `seatbelt-extender: timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}`,
      )
    }
    timeoutMs = value.timeoutMs as number
  }
  return {
    command: value.command,
    reason: value.reason.trim(),
    ...(value.cwd === undefined ? {} : { cwd: value.cwd }),
    timeoutMs,
  }
}

interface ExecResult {
  readonly exitCode: number | null
  readonly signal: NodeJS.Signals | null
  readonly timedOut: boolean
  readonly stdout: string
  readonly stderr: string
  readonly stdoutTruncated: boolean
  readonly stderrTruncated: boolean
}

function runHostShell(shell: string, command: string, cwd: string, timeoutMs: number): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(shell, ["-c", command], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
    })
    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    let stdoutBytes = 0
    let stderrBytes = 0
    let stdoutTruncated = false
    let stderrTruncated = false
    let timedOut = false

    const timer = setTimeout(() => {
      timedOut = true
      child.kill("SIGKILL")
    }, timeoutMs)

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBytes < MAX_OUTPUT_BYTES) {
        const remaining = MAX_OUTPUT_BYTES - stdoutBytes
        stdoutChunks.push(chunk.length > remaining ? chunk.subarray(0, remaining) : chunk)
        stdoutBytes += Math.min(chunk.length, remaining)
        if (chunk.length > remaining) stdoutTruncated = true
      } else {
        stdoutTruncated = true
      }
    })
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes < MAX_OUTPUT_BYTES) {
        const remaining = MAX_OUTPUT_BYTES - stderrBytes
        stderrChunks.push(chunk.length > remaining ? chunk.subarray(0, remaining) : chunk)
        stderrBytes += Math.min(chunk.length, remaining)
        if (chunk.length > remaining) stderrTruncated = true
      } else {
        stderrTruncated = true
      }
    })
    child.once("error", (error) => {
      clearTimeout(timer)
      reject(new Error(`seatbelt-extender: failed to spawn unsandboxed shell ${shell}`, { cause: error }))
    })
    child.once("close", (exitCode, signal) => {
      clearTimeout(timer)
      resolve({
        exitCode,
        signal,
        timedOut,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        stdoutTruncated,
        stderrTruncated,
      })
    })
  })
}

const unsandboxedRequestSchema = {
  type: "object",
  properties: {
    command: {
      type: "string",
      minLength: 1,
      description:
        "The exact, transparent host command to execute. Keep it minimal and directly reviewable; do not run opaque or newly generated repo scripts.",
    },
    reason: {
      type: "string",
      minLength: 1,
      maxLength: 500,
      description:
        "Clear justification of why this cannot run in the default sandboxed shell or via seatbelt filesystem/network grants. Shown directly to the user in the approval prompt.",
    },
    cwd: {
      type: "string",
      minLength: 2,
      description: "Optional working directory inside the project or worktree. Defaults to the worktree root.",
    },
    timeoutMs: {
      type: "integer",
      minimum: MIN_TIMEOUT_MS,
      maximum: MAX_TIMEOUT_MS,
      description: "Optional timeout in milliseconds (1000..300000, default 60000).",
    },
  },
  required: ["command", "reason"],
  additionalProperties: false,
} as const

type ToolTransformEditor = Parameters<Parameters<PluginContext["tool"]["transform"]>[0]>[0]

export function addUnsandboxedTool(
  editor: ToolTransformEditor,
  ctx: Pick<PluginContext, "permission">,
  initialize: () => Promise<UnsandboxedToolRuntime>,
): void {
  editor.add({
    name: "run_unsandboxed",
    description:
      "BREAK-GLASS ONLY: Execute a single command OUTSIDE the Seatbelt sandbox using the host shell. Do NOT use this for normal development commands, builds, tests, or anything that works in the default sandboxed shell. Before calling this tool, prefer (1) the default sandboxed shell, (2) seatbelt_request_filesystem_access for a specific file/directory, or (3) seatbelt_request_network_access for network egress. Use this ONLY for host-level operations that fundamentally cannot run under Seatbelt (such as macOS Keychain/SSH-agent signing, Docker/Podman sockets, or host daemons). Never use this to run opaque or newly generated repo scripts or to bypass denied credential reads. Every invocation requires explicit one-time user approval.",
    input: unsandboxedRequestSchema,
    options: { namespace: "seatbelt", codemode: true },
    execute: async (input, context) => {
      const parsed = parseRequest(input)
      const runtime = await initialize()
      const { shell, cwd } = await runtime.unsandboxedExecutionConfig(parsed.cwd)
      await ctx.permission.assert({
        sessionID: context.sessionID,
        agent: context.agent,
        source: { type: "tool", messageID: context.messageID, id: context.id },
        action: "seatbelt.unsandboxed",
        resources: [`${parsed.command} — ${parsed.reason}`],
        // Deliberately empty: "Allow always" must never turn break-glass execution into a permanent unsandboxed shell.
        save: [],
        metadata: {
          warning: "UNSANDBOXED HOST EXECUTION — runs outside Seatbelt with full user privileges",
          command: parsed.command,
          cwd,
          shell,
          reason: parsed.reason,
          timeoutMs: parsed.timeoutMs,
        },
      })
      const outcome = await runHostShell(shell, parsed.command, cwd, parsed.timeoutMs)
      return {
        content: JSON.stringify(
          {
            sandboxed: false,
            shell,
            cwd,
            ...outcome,
          },
          null,
          2,
        ),
      }
    },
  })
}
