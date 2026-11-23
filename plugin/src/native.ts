import { spawn } from "node:child_process"
import { canonicalExecutable } from "./paths.js"

const OUTPUT_LIMIT = 16_384

function capture(current: string, chunk: Buffer): string {
  if (current.length >= OUTPUT_LIMIT) return current
  return `${current}${chunk.toString("utf8", 0, OUTPUT_LIMIT - current.length)}`
}

interface CommandResult {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
}

function diagnostic(result: CommandResult): string {
  const output = `${result.stderr.trim()}\n${result.stdout.trim()}`.trim()
  return output.length > 2_000 ? output.slice(0, 2_000) : output
}

export class NativeHelper {
  readonly binary: string
  private readonly timeoutMs: number
  private versionFlight: Promise<string> | undefined

  private constructor(binary: string, timeoutMs: number) {
    this.binary = binary
    this.timeoutMs = timeoutMs
  }

  static async create(binary: string, timeoutMs: number): Promise<NativeHelper> {
    return new NativeHelper(await canonicalExecutable(binary, "sbx binary"), timeoutMs)
  }

  version(): Promise<string> {
    if (this.versionFlight !== undefined) return this.versionFlight
    const flight = this.readVersion().catch((error: unknown) => {
      if (this.versionFlight === flight) this.versionFlight = undefined
      throw error
    })
    this.versionFlight = flight
    return flight
  }

  private async readVersion(): Promise<string> {
    const result = await this.run("version", ["version"], Math.max(this.timeoutMs, 10_000))
    if (result.code !== 0) {
      throw new Error(`seatbelt-extender: sbx version failed: ${diagnostic(result) || "nonzero exit"}`)
    }
    let value: unknown
    try {
      value = JSON.parse(result.stdout)
    } catch (error) {
      throw new Error("seatbelt-extender: sbx version returned malformed JSON", { cause: error })
    }
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("seatbelt-extender: sbx version did not return an object")
    }
    const info = value as Record<string, unknown>
    if (
      info.name !== "sbx" ||
      typeof info.version !== "string" ||
      !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(info.version) ||
      info.os !== "macos" ||
      typeof info["libsandbox_api"] !== "string"
    ) {
      throw new Error("seatbelt-extender: sbx version returned an incompatible identity")
    }
    return info.version
  }

  async probe(requestPath: string): Promise<void> {
    const result = await this.run("probe", ["probe", "--request", requestPath])
    if (result.code !== 0) {
      const status = result.signal === null ? `exit ${String(result.code)}` : `signal ${result.signal}`
      throw new Error(
        `seatbelt-extender: enforcement probe failed (${status}): ${diagnostic(result) || "no helper diagnostic"}`,
      )
    }
  }

  private run(operation: string, args: readonly string[], timeoutMs = this.timeoutMs): Promise<CommandResult> {
    return new Promise((resolve, reject) => {
      const env = { ...process.env }
      delete env.SBX_REQUEST
      delete env.SBX_REAL_SHELL
      const child = spawn(this.binary, args, {
        env,
        shell: false,
        stdio: ["ignore", "pipe", "pipe"],
      })
      let stdout = ""
      let stderr = ""
      let settled = false
      const timer = setTimeout(() => {
        child.kill("SIGKILL")
        finish(() => reject(new Error(`seatbelt-extender: sbx ${operation} timed out after ${timeoutMs}ms`)))
      }, timeoutMs)

      const finish = (callback: () => void) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        callback()
      }
      child.stdout.on("data", (chunk: Buffer) => {
        stdout = capture(stdout, chunk)
      })
      child.stderr.on("data", (chunk: Buffer) => {
        stderr = capture(stderr, chunk)
      })
      child.once("error", (error) => {
        finish(() => reject(new Error(`seatbelt-extender: could not spawn sbx ${operation}`, { cause: error })))
      })
      child.once("close", (code, signal) => {
        finish(() => {
          resolve({ code, signal, stdout, stderr })
        })
      })
    })
  }
}
