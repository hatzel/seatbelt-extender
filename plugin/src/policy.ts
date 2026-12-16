import { createHash } from "node:crypto"
import path from "node:path"
import { isWithin } from "./paths.js"
import type { ProjectRoots } from "./paths.js"

export type PathRule = string | { readonly path: string; readonly match: "literal" | "subpath" }
export type Grant = { readonly path: string; readonly mode: "read" | "read-write" }

export interface SbxRequest {
  readonly version: 1
  readonly project_root: string
  readonly workdir: string
  readonly home: string
  readonly temp_dir: string
  readonly extra_read: readonly PathRule[]
  readonly extra_write: readonly PathRule[]
  readonly deny_read: readonly PathRule[]
  readonly deny_write: readonly PathRule[]
  readonly deny_env_files: boolean
  readonly grants: readonly Grant[]
  readonly network: "deny" | "allow"
}

export interface ProjectPolicy {
  readonly roots: ProjectRoots
  readonly home: string
  readonly tempDir: string
  readonly extraRead: readonly PathRule[]
  readonly extraWrite: readonly PathRule[]
  readonly denyRead: readonly PathRule[]
  readonly denyWrite: readonly PathRule[]
  readonly denyEnvFiles: boolean
  readonly grants: readonly Grant[]
  readonly network: "deny"
  /** Excludes only per-command workdir. Any static policy/grant change changes this. */
  readonly fingerprint: string
}

export interface SandboxDirs {
  readonly home: string
  readonly tempDir: string
}

function child(root: string, name: string): string {
  return path.posix.join(root, name)
}

export function worktreeNamespace(roots: ProjectRoots): string {
  return createHash("sha256")
    .update(
      JSON.stringify({
        project_root: roots.projectRoot,
        worktree_root: roots.worktreeRoot,
      }),
    )
    .digest("hex")
}

function pathRuleKey(rule: PathRule): string {
  return typeof rule === "string" ? `subpath:${rule}` : `${rule.match}:${rule.path}`
}

function dedupePathRules(rules: readonly PathRule[]): PathRule[] {
  const seen = new Set<string>()
  const result: PathRule[] = []
  for (const rule of rules) {
    const key = pathRuleKey(rule)
    if (seen.has(key)) continue
    seen.add(key)
    result.push(rule)
  }
  return result
}

export function buildProjectPolicy(
  roots: ProjectRoots,
  sandboxDirs?: SandboxDirs,
  extraRead?: readonly PathRule[],
): ProjectPolicy {
  const rootsToProtect = roots.projectRoot === roots.worktreeRoot ? [roots.projectRoot] : [roots.projectRoot, roots.worktreeRoot]
  const extraWrite: PathRule[] = roots.projectRoot === roots.worktreeRoot ? [] : [roots.worktreeRoot]
  const mergedExtraRead: PathRule[] = dedupePathRules([...extraWrite, ...(extraRead ?? [])])
  const home = sandboxDirs?.home ?? child(roots.worktreeRoot, ".sandbox-home")
  const tempDir = sandboxDirs?.tempDir ?? child(roots.worktreeRoot, ".sandbox-tmp")
  const denyRead: PathRule[] = rootsToProtect.flatMap((root) => [
    { path: child(root, ".env"), match: "literal" as const },
    child(root, ".ssh"),
    child(root, ".aws"),
    child(root, ".gnupg"),
  ])
  const denyWrite: PathRule[] = rootsToProtect.flatMap((root) => [
    { path: child(root, "opencode.json"), match: "literal" as const },
    { path: child(root, "opencode.jsonc"), match: "literal" as const },
    child(root, ".opencode"),
  ])
  const denyEnvFiles = true
  const grants: Grant[] = []
  const network = "deny" as const
  const fingerprint = createHash("sha256")
    .update(
      JSON.stringify({
        schema: "sbx-request-v1",
        project_root: roots.projectRoot,
        worktree_root: roots.worktreeRoot,
        home,
        temp_dir: tempDir,
        extra_read: mergedExtraRead,
        extra_write: extraWrite,
        deny_read: denyRead,
        deny_write: denyWrite,
        deny_env_files: denyEnvFiles,
        grants,
        network,
      }),
    )
    .digest("hex")

  return {
    roots,
    home,
    tempDir,
    extraRead: [...mergedExtraRead],
    extraWrite: [...extraWrite],
    denyRead,
    denyWrite,
    denyEnvFiles,
    grants,
    network,
    fingerprint,
  }
}

export function stateNamespace(policy: ProjectPolicy): string {
  return createHash("sha256")
    .update(
      JSON.stringify({
        project_root: policy.roots.projectRoot,
        worktree_root: policy.roots.worktreeRoot,
        policy: policy.fingerprint,
      }),
    )
    .digest("hex")
}

function normalizeGrants(grants: readonly Grant[]): Grant[] {
  const merged = new Map<string, "read" | "read-write">()
  for (const grant of grants) {
    const existing = merged.get(grant.path)
    if (existing === undefined || grant.mode === "read-write") {
      merged.set(grant.path, grant.mode)
    }
  }
  return [...merged.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([grantPath, mode]) => ({ path: grantPath, mode }))
}

export function requestForDirectory(
  policy: ProjectPolicy,
  workdir: string,
  network: "deny" | "allow" = policy.network,
  grants: readonly Grant[] = policy.grants,
): SbxRequest {
  if (!isWithin(policy.roots.projectRoot, workdir) && !isWithin(policy.roots.worktreeRoot, workdir)) {
    throw new Error(`seatbelt-extender: refusing request for out-of-project cwd ${workdir}`)
  }
  return {
    version: 1,
    project_root: policy.roots.projectRoot,
    workdir,
    home: policy.home,
    temp_dir: policy.tempDir,
    extra_read: [...policy.extraRead],
    extra_write: [...policy.extraWrite],
    deny_read: [...policy.denyRead],
    deny_write: [...policy.denyWrite],
    deny_env_files: policy.denyEnvFiles,
    grants: normalizeGrants(grants),
    network,
  }
}

/** Probe identity for the effective profile, excluding only per-command cwd. */
export function effectivePolicyFingerprint(
  policy: ProjectPolicy,
  network: "deny" | "allow",
  grants: readonly Grant[] = policy.grants,
): string {
  return createHash("sha256")
    .update(JSON.stringify({ static_policy: policy.fingerprint, network, grants: normalizeGrants(grants) }))
    .digest("hex")
}
