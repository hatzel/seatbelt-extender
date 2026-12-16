import { chmod, mkdir, realpath, stat } from "node:fs/promises"
import path from "node:path"
import { assertOutsideRoots, assertRequestPath, isWithin } from "./paths.js"
import type { ProjectRoots } from "./paths.js"
import type { SandboxDirs } from "./policy.js"

function assertOwnedPrivate(info: { uid: number; mode: number }, value: string, allowGroupRead: boolean): void {
  if (process.platform !== "win32") {
    const geteuid = process.geteuid
    if (geteuid !== undefined && info.uid !== geteuid.call(process)) {
      throw new Error(`seatbelt-extender: cache directory is not owned by this user: ${value}`)
    }
    const forbidden = allowGroupRead ? 0o022 : 0o077
    if ((info.mode & forbidden) !== 0) {
      throw new Error(`seatbelt-extender: cache directory has unsafe permissions: ${value}`)
    }
  }
}

export async function prepareSandboxCache(
  cacheDir: string,
  namespace: string,
  roots: ProjectRoots,
  stateRoot: string,
): Promise<SandboxDirs> {
  assertRequestPath(cacheDir, "option cacheDir")
  if (!/^[a-f0-9]{64}$/.test(namespace)) {
    throw new Error("seatbelt-extender: invalid internal cache namespace")
  }
  await mkdir(cacheDir, { recursive: true, mode: 0o700 })
  const canonicalRoot = assertRequestPath(await realpath(cacheDir), "canonical cacheDir")
  const rootInfo = await stat(canonicalRoot)
  if (!rootInfo.isDirectory()) {
    throw new Error(`seatbelt-extender: cacheDir is not a directory: ${canonicalRoot}`)
  }
  assertOwnedPrivate(rootInfo, canonicalRoot, true)
  assertOutsideRoots(canonicalRoot, roots, "cacheDir")
  if (isWithin(stateRoot, canonicalRoot) || isWithin(canonicalRoot, stateRoot)) {
    throw new Error(
      `seatbelt-extender: cacheDir ${canonicalRoot} must not overlap stateDir ${stateRoot}`,
    )
  }

  const bucket = path.posix.join(canonicalRoot, namespace)
  await mkdir(bucket, { recursive: true, mode: 0o700 })
  await chmod(bucket, 0o700)
  const canonicalBucket = assertRequestPath(await realpath(bucket), "canonical cache namespace")
  if (!isWithin(canonicalRoot, canonicalBucket) || canonicalBucket === canonicalRoot) {
    throw new Error("seatbelt-extender: cache namespace escapes cacheDir")
  }
  const bucketInfo = await stat(canonicalBucket)
  if (!bucketInfo.isDirectory()) {
    throw new Error(`seatbelt-extender: cache namespace is not a directory: ${canonicalBucket}`)
  }
  assertOwnedPrivate(bucketInfo, canonicalBucket, false)

  const prepareChild = async (name: "home" | "tmp"): Promise<string> => {
    const target = path.posix.join(canonicalBucket, name)
    await mkdir(target, { recursive: true, mode: 0o700 })
    await chmod(target, 0o700)
    const canonical = assertRequestPath(await realpath(target), `canonical sandbox ${name}`)
    if (!isWithin(canonicalBucket, canonical) || canonical === canonicalBucket) {
      throw new Error(`seatbelt-extender: sandbox ${name} escapes cache namespace`)
    }
    const info = await stat(canonical)
    if (!info.isDirectory()) {
      throw new Error(`seatbelt-extender: sandbox ${name} is not a directory: ${canonical}`)
    }
    assertOwnedPrivate(info, canonical, false)
    return canonical
  }
  const [home, tempDir] = await Promise.all([prepareChild("home"), prepareChild("tmp")])
  return { home, tempDir }
}
