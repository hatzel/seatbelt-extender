import { chmod, copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises"
import { randomUUID } from "node:crypto"
import path from "node:path"
import type { TestContext } from "node:test"
import plugin from "../src/index.js"
import type { ShellCreateBefore } from "../src/types.js"

type SetupContext = Parameters<typeof plugin.setup>[0]
type Hook = (event: ShellCreateBefore) => Promise<void> | void

export interface Fixture {
  readonly root: string
  readonly project: string
  readonly state: string
  readonly binary: string
  readonly log: string
}

export interface HookHarness {
  readonly fixture: Fixture
  readonly event: (command?: string, cwd?: string, shell?: string) => ShellCreateBefore
  readonly invoke: (event: ShellCreateBefore) => Promise<void>
  readonly dispose: () => Promise<void>
}

export async function fixture(t: TestContext, name: string, config: Record<string, unknown> = {}): Promise<Fixture> {
  const target = path.resolve(process.cwd(), "../target")
  const root = path.join(target, "plugin-tests", `${name}-${randomUUID()}`)
  const project = path.join(root, "project alpha")
  const state = path.join(root, "trusted state")
  const binaryDirectory = path.join(root, "native fake")
  const binary = path.join(binaryDirectory, "sbx")
  await mkdir(project, { recursive: true })
  await mkdir(binaryDirectory, { recursive: true })
  await copyFile(path.join(process.cwd(), "test/fixtures/fake-sbx.mjs"), binary)
  await chmod(binary, 0o755)
  await writeFile(path.join(binaryDirectory, "fake-config.json"), JSON.stringify(config), { mode: 0o600 })
  t.after(async () => {
    await rm(root, { recursive: true, force: true })
  })
  return { root, project, state, binary, log: path.join(binaryDirectory, "fake-log.jsonl") }
}

export async function harness(
  fixture: Fixture,
  overrides: Record<string, unknown> = {},
  locationOverrides: { directory?: string; canonical?: string } = {},
): Promise<HookHarness> {
  let callback: Hook | undefined
  let disposed = false
  const options = {
    binary: fixture.binary,
    stateDir: fixture.state,
    ...overrides,
  }
  const location = {
    directory: locationOverrides.directory ?? fixture.project,
    workspaceID: "workspace-fixture",
    project: {
      id: "project-fixture",
      directory: locationOverrides.canonical ?? fixture.project,
      canonical: locationOverrides.canonical ?? fixture.project,
    },
  }
  const context = {
    options,
    location,
    shell: {
      hook: async (name: "create.before", registered: Hook) => {
        if (name !== "create.before") throw new Error("wrong hook")
        callback = registered
        return {
          dispose: async () => {
            disposed = true
          },
        }
      },
    },
  } as unknown as SetupContext
  const cleanup = await plugin.setup(context)
  if (callback === undefined) throw new Error("real exported plugin did not register its V2 hook")

  return {
    fixture,
    event: (command = "printf contract-ok", cwd = fixture.project, shell = "/bin/sh") => ({
      command,
      cwd,
      timeout: 45_678,
      shell,
      env: {
        PATH: process.env.PATH,
        KEEP: "untouched",
        UNDEFINED: undefined,
        SBX_REQUEST: "must-be-replaced",
        SBX_REAL_SHELL: "must-be-replaced",
        SBX_UNRELATED: "preserved-by-hook",
      },
    }),
    invoke: async (event) => {
      if (disposed) throw new Error("harness disposed")
      if (callback === undefined) throw new Error("hook missing")
      await callback(event)
    },
    dispose: async () => {
      if (typeof cleanup === "function") await cleanup()
    },
  }
}

export interface FakeLogEntry {
  readonly kind: "version" | "probe" | "shim" | "exec"
  readonly argv?: readonly string[]
  readonly requestPath?: string
  readonly realShell?: string
}

export async function fakeLog(fixture: Fixture): Promise<readonly FakeLogEntry[]> {
  try {
    return (await readFile(fixture.log, "utf8"))
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as FakeLogEntry)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return []
    throw error
  }
}

export async function readRequest(event: ShellCreateBefore): Promise<Record<string, unknown>> {
  const requestPath = event.env.SBX_REQUEST
  if (requestPath === undefined) throw new Error("hook did not set SBX_REQUEST")
  return JSON.parse(await readFile(requestPath, "utf8")) as Record<string, unknown>
}
