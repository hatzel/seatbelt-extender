import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { once } from "node:events"
import { constants } from "node:fs"
import { access, chmod, copyFile, mkdir, open, readFile, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { fileURLToPath } from "node:url"
import { setTimeout as delay } from "node:timers/promises"

const pluginRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const repoRoot = path.resolve(pluginRoot, "..")
const native = process.argv.includes("--native")
const root = path.join(
  repoRoot,
  "target",
  `opencode-v2-${native ? "native" : "fake"}-smoke-${Date.now()}-${randomUUID()}`,
)
const project = path.join(root, "disposable-project")
const home = path.join(root, "home")
const xdgConfig = path.join(root, "xdg", "config")
const xdgCache = path.join(root, "xdg", "cache")
const xdgData = path.join(root, "xdg", "data")
const xdgState = path.join(root, "xdg", "state")
const temporary = path.join(root, "tmp")
const fakeDirectory = path.join(root, "fake-native")
const fakeBinary = path.join(fakeDirectory, "sbx")
const nativeBinary = path.join(repoRoot, "target", "release", "sbx")
const helperBinary = native ? nativeBinary : fakeBinary
const stateDir = path.join(root, "trusted-state")
const probeScratch = path.join(root, "probe-scratch")
await Promise.all([
  mkdir(project, { recursive: true }),
  mkdir(home, { recursive: true }),
  mkdir(path.join(xdgConfig, "opencode"), { recursive: true }),
  mkdir(xdgCache, { recursive: true }),
  mkdir(xdgData, { recursive: true }),
  mkdir(xdgState, { recursive: true }),
  mkdir(temporary, { recursive: true }),
  mkdir(native ? probeScratch : fakeDirectory, { recursive: true }),
])
if (native) {
  await access(nativeBinary, constants.X_OK)
  await writeFile(path.join(project, ".env"), "FAKE_SECRET=disposable-only\n", { mode: 0o600 })
} else {
  await copyFile(path.join(pluginRoot, "test/fixtures/fake-sbx.mjs"), fakeBinary)
  await chmod(fakeBinary, 0o755)
  await writeFile(path.join(fakeDirectory, "fake-config.json"), "{}\n", { mode: 0o600 })
}
// Marker-only, deliberately not a repository: stops V2 discovery at this disposable fixture.
await writeFile(path.join(project, ".hg"), "", { mode: 0o600 })
await writeFile(
  path.join(xdgConfig, "opencode", "opencode.json"),
  `${JSON.stringify({ update: "disable" }, null, 2)}\n`,
  { mode: 0o600 },
)
await writeFile(
  path.join(project, "opencode.json"),
  `${JSON.stringify(
    {
      update: "disable",
      plugins: [
        {
          package: pluginRoot,
          options: { binary: helperBinary, stateDir, probeTimeoutMs: 10_000 },
        },
      ],
    },
    null,
    2,
  )}\n`,
  { mode: 0o600 },
)

// Deliberately allowlist only nonsensitive values. No host config, auth, API key, or shared daemon is used.
const env = {
  PATH: "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
  HOME: home,
  USER: "sbx-smoke",
  LOGNAME: "sbx-smoke",
  SHELL: "/bin/sh",
  LANG: "C",
  TMPDIR: `${temporary}/`,
  XDG_CONFIG_HOME: xdgConfig,
  XDG_CACHE_HOME: xdgCache,
  XDG_DATA_HOME: xdgData,
  XDG_STATE_HOME: xdgState,
  OPENCODE_DISABLE_AUTOUPDATE: "1",
  OPENCODE_DISABLE_TELEMETRY: "1",
  OPENCODE_SERVER_USERNAME: "opencode",
  OPENCODE_SERVER_PASSWORD: "disposable-local-smoke-only",
  ...(native ? { SBX_PROBE_SCRATCH_BASE: probeScratch } : {}),
  CI: "1",
  NO_COLOR: "1",
}

async function availablePort() {
  const listener = createServer()
  await new Promise((resolve, reject) => {
    listener.once("error", reject)
    listener.listen(0, "127.0.0.1", resolve)
  })
  const address = listener.address()
  if (address === null || typeof address === "string") throw new Error("no smoke port")
  const port = address.port
  await new Promise((resolve, reject) => listener.close((error) => (error ? reject(error) : resolve())))
  return port
}

const port = await availablePort()
const base = `http://127.0.0.1:${port}`
const logHandle = await open(path.join(root, "opencode-server.log"), "w", 0o600)
const server = spawn("opencode", ["serve", "--hostname", "127.0.0.1", "--port", String(port), "--print-logs"], {
  cwd: project,
  env,
  shell: false,
  stdio: ["ignore", logHandle.fd, logHandle.fd],
})

async function api(route, init = {}) {
  const response = await fetch(`${base}${route}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      authorization: `Basic ${Buffer.from("opencode:disposable-local-smoke-only").toString("base64")}`,
      ...init.headers,
    },
  })
  const text = await response.text()
  if (!response.ok) throw new Error(`OpenCode ${init.method ?? "GET"} ${route}: ${response.status} ${text.slice(0, 2_000)}`)
  if (text.length === 0) return undefined
  return response.headers.get("content-type")?.includes("application/json") ? JSON.parse(text) : text
}

let completed = false
try {
  let ready = false
  let lastReadyError
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (server.exitCode !== null || server.signalCode !== null) {
      throw new Error(`OpenCode server exited before readiness; see ${path.join(root, "opencode-server.log")}`)
    }
    try {
      await api("/api/plugin")
      ready = true
      break
    } catch (error) {
      lastReadyError = error
      await delay(50)
    }
  }
  if (!ready) {
    throw new Error(`OpenCode server did not become ready; see ${path.join(root, "opencode-server.log")}`, {
      cause: lastReadyError,
    })
  }

  const sessionEnvelope = await api("/api/session", { method: "POST", body: "{}" })
  const session = sessionEnvelope.data
  assert.equal(typeof session.id, "string")

  const marker = `v2-shell-ok-${randomUUID()}`
  const expected = `${marker}:  ;$HOME \`not-run\` $(not-run) "quotes" \\ \t\nλ  `
  const outputName = "opencode-v2-smoke-output.txt"
  const command = `[ -z "\${SBX_REQUEST+x}" ] && [ -z "\${SBX_REAL_SHELL+x}" ] || { printf control-leak > ${outputName}; exit 91; }\nprintf '%s' '${expected}' > ${outputName}`
  await api(`/api/session/${encodeURIComponent(session.id)}/shell`, {
    method: "POST",
    body: JSON.stringify({ command }),
  })

  let output
  for (let attempt = 0; attempt < 200; attempt += 1) {
    try {
      output = await readFile(path.join(project, outputName), "utf8")
      break
    } catch (error) {
      if (error.code !== "ENOENT") throw error
      await delay(50)
    }
  }
  if (output === undefined) throw new Error("asynchronous OpenCode shell command did not complete")
  assert.equal(output, expected)
  let executions
  let nativeChecks
  if (native) {
    const outsideWrite = path.join(root, "native-outside-write.txt")
    const descendantWrite = path.join(root, "native-descendant-write.txt")
    const resultName = "opencode-v2-native-checks.txt"
    const temporaryResult = `${resultName}.tmp`
    const checksCommand = [
      `: > ${temporaryResult}`,
      `if /bin/cat .env >/dev/null 2>&1; then printf '%s\\n' secret-allowed >> ${temporaryResult}; else printf '%s\\n' secret-denied >> ${temporaryResult}; fi`,
      `if printf outside-escaped 2>/dev/null > ${outsideWrite}; then printf '%s\\n' outside-allowed >> ${temporaryResult}; else printf '%s\\n' outside-denied >> ${temporaryResult}; fi`,
      `if /bin/sh -c 'printf descendant-escaped > ${descendantWrite}' >/dev/null 2>&1; then printf '%s\\n' descendant-allowed >> ${temporaryResult}; else printf '%s\\n' descendant-denied >> ${temporaryResult}; fi`,
      `mv ${temporaryResult} ${resultName}`,
    ].join("\n")
    await api(`/api/session/${encodeURIComponent(session.id)}/shell`, {
      method: "POST",
      body: JSON.stringify({ command: checksCommand }),
    })

    let checkOutput
    for (let attempt = 0; attempt < 200; attempt += 1) {
      try {
        checkOutput = await readFile(path.join(project, resultName), "utf8")
        break
      } catch (error) {
        if (error.code !== "ENOENT") throw error
        await delay(50)
      }
    }
    if (checkOutput === undefined) throw new Error("native OpenCode confinement checks did not complete")
    assert.deepEqual(checkOutput.trim().split("\n"), ["secret-denied", "outside-denied", "descendant-denied"])
    await assert.rejects(readFile(outsideWrite, "utf8"), { code: "ENOENT" })
    await assert.rejects(readFile(descendantWrite, "utf8"), { code: "ENOENT" })
    nativeChecks = {
      credentialReadDenied: true,
      outsideWriteDenied: true,
      descendantOutsideWriteDenied: true,
    }
  } else {
    const entries = (await readFile(path.join(fakeDirectory, "fake-log.jsonl"), "utf8"))
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line))
    executions = entries.filter((entry) => entry.kind === "exec" && entry.argv.includes(command))
    assert.equal(executions.length, 1)
    assert.equal(entries.filter((entry) => entry.kind === "probe").length, 1)
  }
  const summary = {
    ok: true,
    openCode: "2.3.0",
    mode: `private opencode serve + /api/session/:id/shell; no model API; ${native ? "real native Seatbelt" : "fake helper"}`,
    ...(native ? {} : { observedShellArgvBeforeCommand: executions[0].argv.slice(0, -1), probeCount: 1 }),
    exactCommandForwarded: true,
    controlVariablesAbsentFromChild: true,
    ...(nativeChecks === undefined ? {} : { nativeChecks }),
    artifacts: root,
  }
  await writeFile(path.join(root, "result.json"), `${JSON.stringify(summary, null, 2)}\n`, { mode: 0o600 })
  completed = true
  console.log(JSON.stringify(summary))
} finally {
  if (server.exitCode === null && server.signalCode === null) {
    server.kill("SIGTERM")
    const stopped = await Promise.race([once(server, "close").then(() => true), delay(2_000).then(() => false)])
    if (!stopped && server.exitCode === null && server.signalCode === null) {
      server.kill("SIGKILL")
      await once(server, "close")
    }
  }
  await logHandle.close()
  if (!completed) {
    console.error(`Smoke failed; disposable server log: ${path.join(root, "opencode-server.log")}`)
  }
}
