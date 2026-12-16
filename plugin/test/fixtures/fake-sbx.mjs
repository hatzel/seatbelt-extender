#!/usr/bin/env node
import { spawnSync } from "node:child_process"
import { appendFileSync, existsSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs"
import path from "node:path"
import { setTimeout as delay } from "node:timers/promises"

const executable = path.resolve(process.argv[1])
const directory = path.dirname(executable)
const config = JSON.parse(readFileSync(path.join(directory, "fake-config.json"), "utf8"))
const logPath = path.join(directory, "fake-log.jsonl")

function log(value) {
  appendFileSync(logPath, `${JSON.stringify(value)}\n`, { mode: 0o600 })
}

function fail(message, code = 65) {
  process.stderr.write(`fake-sbx: ${message}\n`)
  process.exit(code)
}

function validPath(value) {
  return (
    typeof value === "string" &&
    value !== "/" &&
    value.length > 0 &&
    !value.includes("\0") &&
    !value.endsWith("/") &&
    path.posix.isAbsolute(value) &&
    path.posix.normalize(value) === value &&
    !value.split("/").slice(1).some((part) => part === "" || part === "." || part === "..")
  )
}

function validRule(value) {
  if (typeof value === "string") return validPath(value)
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false
  const keys = Object.keys(value).sort()
  return (
    keys.every((key) => key === "path" || key === "match") &&
    validPath(value.path) &&
    (value.match === undefined || value.match === "literal" || value.match === "subpath")
  )
}

function loadRequest(requestPath) {
  if (!validPath(requestPath)) fail("SBX_REQUEST is not a normalized absolute path")
  let info
  try {
    info = statSync(requestPath)
  } catch {
    fail("request file is missing")
  }
  if (!info.isFile() || (info.mode & 0o777) !== 0o600) fail("request must be a regular 0600 file")
  if (config.requestAction === "delete") unlinkSync(requestPath)
  if (config.requestAction === "corrupt") writeFileSync(requestPath, "{broken", { mode: 0o600 })
  let request
  try {
    request = JSON.parse(readFileSync(requestPath, "utf8"))
  } catch {
    fail("request JSON is malformed")
  }
  if (request === null || typeof request !== "object" || Array.isArray(request)) fail("request is not an object")
  const known = new Set([
    "version",
    "project_root",
    "workdir",
    "home",
    "temp_dir",
    "extra_read",
    "extra_write",
    "deny_read",
    "deny_write",
    "deny_env_files",
    "grants",
    "network",
  ])
  if (Object.keys(request).some((key) => !known.has(key))) fail("request contains an unknown key")
  if (request.version !== 1) fail("request version is not 1")
  for (const key of ["project_root", "workdir", "home", "temp_dir"]) {
    if (!validPath(request[key])) fail(`${key} is unsafe`)
  }
  if (!existsSync(request.project_root) || !statSync(request.project_root).isDirectory()) fail("project_root is missing")
  if (!existsSync(request.workdir) || !statSync(request.workdir).isDirectory()) fail("workdir is missing")
  if (request.home === request.project_root || request.temp_dir === request.project_root || request.home === request.temp_dir) {
    fail("home/temp_dir collision")
  }
  for (const key of ["extra_read", "extra_write", "deny_read", "deny_write"]) {
    if (!Array.isArray(request[key]) || !request[key].every(validRule)) fail(`${key} contains an invalid rule`)
  }
  if (request.deny_env_files !== undefined && typeof request.deny_env_files !== "boolean") {
    fail("deny_env_files must be a boolean")
  }
  if (
    !Array.isArray(request.grants) ||
    !request.grants.every(
      (grant) =>
        grant !== null &&
        typeof grant === "object" &&
        !Array.isArray(grant) &&
        Object.keys(grant).every((key) => key === "path" || key === "mode") &&
        validPath(grant.path) &&
        (grant.mode === "read" || grant.mode === "read-write"),
    )
  ) {
    fail("grants are invalid")
  }
  if (request.network !== "deny" && request.network !== "allow") fail("network is invalid")
  return request
}

const args = process.argv.slice(2)
if (args[0] === "version") {
  if (args.length !== 1) fail("version takes no arguments")
  log({ kind: "version", argv: args })
  if (config.deleteOnVersion === true) rmSync(executable, { force: true })
  if (typeof config.versionOutput === "string") process.stdout.write(config.versionOutput)
  else {
    process.stdout.write(
      `${JSON.stringify(
        config.versionOutput ?? {
          name: "sbx",
          version: "0.1.0",
          os: "macos",
          libsandbox_api: "modern (sandbox_apply/sandbox_compile_string)",
        },
      )}\n`,
    )
  }
  process.exit(config.versionExit ?? 0)
}

if (args[0] === "probe") {
  if (args.length !== 3 || args[1] !== "--request") fail("probe requires --request <path>")
  log({ kind: "probe", argv: args, requestPath: args[2] })
  if (config.probeDelayMs) await delay(config.probeDelayMs)
  loadRequest(args[2])
  const lines = existsSync(logPath) ? readFileSync(logPath, "utf8").trim().split("\n") : []
  const attempts = lines.filter((line) => JSON.parse(line).kind === "probe").length
  if (attempts <= (config.failProbes ?? 0)) fail(config.probeDiagnostic ?? "synthetic probe failure", 1)
  process.exit(0)
}

const hasRequest = Object.hasOwn(process.env, "SBX_REQUEST")
const hasRealShell = Object.hasOwn(process.env, "SBX_REAL_SHELL")
if (hasRequest !== hasRealShell) fail("both SBX_REQUEST and SBX_REAL_SHELL are required")
if (!hasRequest) fail("unrecognized non-shim invocation")

log({ kind: "shim", argv: args, requestPath: process.env.SBX_REQUEST, realShell: process.env.SBX_REAL_SHELL })
loadRequest(process.env.SBX_REQUEST)
if (!validPath(process.env.SBX_REAL_SHELL)) fail("SBX_REAL_SHELL is not a normalized absolute path")
try {
  if (!statSync(process.env.SBX_REAL_SHELL).isFile()) fail("real shell is not a regular file")
} catch {
  fail("real shell is missing")
}

const childEnv = { ...process.env }
for (const key of Object.keys(childEnv)) {
  if (key.startsWith("SBX_")) delete childEnv[key]
}
log({ kind: "exec", realShell: process.env.SBX_REAL_SHELL, argv: args })
const result = spawnSync(process.env.SBX_REAL_SHELL, args, {
  env: childEnv,
  stdio: "inherit",
  shell: false,
})
if (result.error) fail(result.error.message, 127)
if (result.signal) fail(`real shell died from ${result.signal}`, 128)
process.exit(result.status ?? 127)
