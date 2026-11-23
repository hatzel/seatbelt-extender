import { access, realpath, stat } from "node:fs/promises"
import { constants } from "node:fs"
import path from "node:path"
import type { PluginLocation } from "./types.js"

export interface ProjectRoots {
  readonly projectRoot: string
  readonly worktreeRoot: string
}

export function assertRequestPath(value: string, label: string): string {
  if (value.length === 0 || value.includes("\0")) {
    throw new Error(`seatbelt-extender: ${label} is empty or contains NUL`)
  }
  if (!path.posix.isAbsolute(value)) {
    throw new Error(`seatbelt-extender: ${label} must be absolute: ${value}`)
  }
  if (value === "/" || value.endsWith("/") || path.posix.normalize(value) !== value) {
    throw new Error(`seatbelt-extender: ${label} must be normalized and deeper than /: ${value}`)
  }
  for (const component of value.split("/").slice(1)) {
    if (component === "" || component === "." || component === "..") {
      throw new Error(`seatbelt-extender: ${label} contains an unsafe component: ${value}`)
    }
  }
  return value
}

export function isWithin(root: string, candidate: string): boolean {
  const relative = path.posix.relative(root, candidate)
  return relative === "" || (!relative.startsWith("../") && relative !== ".." && !path.posix.isAbsolute(relative))
}

async function canonicalDirectory(value: string, label: string): Promise<string> {
  if (!path.posix.isAbsolute(value) || value.includes("\0")) {
    throw new Error(`seatbelt-extender: ${label} must be an absolute path without NUL: ${value}`)
  }
  let canonical: string
  try {
    canonical = await realpath(value)
  } catch (error) {
    throw new Error(`seatbelt-extender: cannot resolve ${label} ${value}`, { cause: error })
  }
  assertRequestPath(canonical, `canonical ${label}`)
  const info = await stat(canonical)
  if (!info.isDirectory()) {
    throw new Error(`seatbelt-extender: ${label} is not a directory: ${canonical}`)
  }
  return canonical
}

export async function projectRoots(location: PluginLocation): Promise<ProjectRoots> {
  if (location === null || typeof location !== "object" || typeof location.directory !== "string") {
    throw new Error("seatbelt-extender: OpenCode supplied an invalid plugin location")
  }
  if (location.project === null || typeof location.project !== "object" || typeof location.project.canonical !== "string") {
    throw new Error("seatbelt-extender: OpenCode supplied no canonical project")
  }
  const [projectRoot, worktreeRoot] = await Promise.all([
    canonicalDirectory(location.project.canonical, "canonical project"),
    canonicalDirectory(location.directory, "worktree"),
  ])
  return { projectRoot, worktreeRoot }
}

export async function commandCwd(cwd: string, roots: ProjectRoots): Promise<string> {
  const canonical = await canonicalDirectory(cwd, "shell cwd")
  if (!isWithin(roots.projectRoot, canonical) && !isWithin(roots.worktreeRoot, canonical)) {
    throw new Error(
      `seatbelt-extender: shell cwd ${canonical} is outside the canonical project and worktree; refusing a broad policy`,
    )
  }
  return canonical
}

export async function canonicalExecutable(value: string, label: string): Promise<string> {
  assertRequestPath(value, label)
  let canonical: string
  try {
    canonical = await realpath(value)
    const info = await stat(canonical)
    if (!info.isFile()) throw new Error("not a regular file")
    await access(canonical, constants.X_OK)
  } catch (error) {
    throw new Error(`seatbelt-extender: ${label} is not an executable regular file: ${value}`, {
      cause: error,
    })
  }
  return assertRequestPath(canonical, `canonical ${label}`)
}

export function assertOutsideRoots(candidate: string, roots: ProjectRoots, label: string): void {
  const containingRoot = [roots.projectRoot, roots.worktreeRoot].find((root) => isWithin(root, candidate))
  if (containingRoot !== undefined) {
    throw new Error(
      `seatbelt-extender: ${label} ${candidate} is inside sandbox-writable root ${containingRoot}`,
    )
  }
}
