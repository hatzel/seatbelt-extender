import type { StorageDomain } from "@opencode/plugin/promise/storage"
import { NativeHelper } from "./native.js"
import { NetworkGrantBroker } from "./network-grants.js"
import type { NetworkGrantSource, NetworkLifetime } from "./network-grants.js"
import { parseOptions } from "./options.js"
import type { PluginOptions } from "./options.js"
import { assertOutsideRoots, canonicalExecutable, commandCwd, projectRoots } from "./paths.js"
import { buildProjectPolicy, effectivePolicyFingerprint, requestForDirectory, stateNamespace } from "./policy.js"
import type { ProjectPolicy } from "./policy.js"
import { RequestStore } from "./request-store.js"
import type { PluginLocation, ShellCreateBefore } from "./types.js"

function validateEvent(event: ShellCreateBefore): void {
  if (event === null || typeof event !== "object") {
    throw new Error("seatbelt-extender: invalid OpenCode shell event")
  }
  if (typeof event.command !== "string" || typeof event.cwd !== "string" || typeof event.shell !== "string") {
    throw new Error("seatbelt-extender: malformed OpenCode shell event")
  }
  if (!Number.isSafeInteger(event.timeout) || event.timeout < 0) {
    throw new Error("seatbelt-extender: shell event has an invalid timeout")
  }
  if (event.env === null || typeof event.env !== "object" || Array.isArray(event.env)) {
    throw new Error("seatbelt-extender: shell event has an invalid environment")
  }
}

export class ShellContainment {
  private readonly policy: ProjectPolicy
  private readonly helper: NativeHelper
  private readonly requests: RequestStore
  private readonly options: PluginOptions
  private readonly mandatoryRealShell: string | undefined
  private readonly networkGrants: NetworkGrantBroker
  private readonly probes = new Map<string, Promise<void>>()

  private constructor(
    policy: ProjectPolicy,
    helper: NativeHelper,
    requests: RequestStore,
    options: PluginOptions,
    networkGrants: NetworkGrantBroker,
    mandatoryRealShell?: string,
  ) {
    this.policy = policy
    this.helper = helper
    this.requests = requests
    this.options = options
    this.networkGrants = networkGrants
    this.mandatoryRealShell = mandatoryRealShell
  }

  static async create(
    location: PluginLocation,
    rawOptions: unknown,
    storage: Pick<StorageDomain, "get" | "set">,
  ): Promise<ShellContainment> {
    const options = parseOptions(rawOptions)
    const roots = await projectRoots(location)
    const policy = buildProjectPolicy(roots)
    const helper = await NativeHelper.create(options.binary, options.probeTimeoutMs)
    assertOutsideRoots(helper.binary, roots, "sbx binary")
    const mandatoryRealShell =
      options.realShell === undefined ? undefined : await canonicalExecutable(options.realShell, "configured real shell")
    if (mandatoryRealShell === helper.binary) {
      throw new Error("seatbelt-extender: configured real shell must not be the sbx helper")
    }
    const requests = await RequestStore.open(options.stateDir, stateNamespace(policy), options.requestTtlMs)
    assertOutsideRoots(requests.directory, roots, "request state")
    const networkGrants = await NetworkGrantBroker.open(storage, roots)
    if (networkGrants.problem !== undefined) console.error(networkGrants.problem)
    return new ShellContainment(policy, helper, requests, options, networkGrants, mandatoryRealShell)
  }

  requestNetworkAccess(lifetime: NetworkLifetime, source: NetworkGrantSource) {
    return this.networkGrants.request(lifetime, source)
  }

  networkAccessStatus() {
    return this.networkGrants.status()
  }

  revokeNetworkAccess(grantID: string) {
    return this.networkGrants.revoke(grantID)
  }

  async beforeShell(event: ShellCreateBefore): Promise<void> {
    validateEvent(event)
    const originalShell = event.shell
    const [cwd, canonicalOriginalShell] = await Promise.all([
      commandCwd(event.cwd, this.policy.roots),
      canonicalExecutable(originalShell, "original shell"),
    ])
    const originalIsHelper = canonicalOriginalShell === this.helper.binary
    let realShell = originalShell
    if (this.mandatoryRealShell !== undefined) {
      if (!originalIsHelper) {
        throw new Error("seatbelt-extender: mandatory managed sbx shell was replaced before the plugin hook")
      }
      realShell = this.mandatoryRealShell
    } else if (originalIsHelper) {
      throw new Error("seatbelt-extender: refusing to wrap the sbx helper as its own real shell")
    }

    const network = this.networkGrants.networkMode()
    const request = requestForDirectory(this.policy, cwd, network)
    const retainForMs = Math.max(this.options.requestTtlMs, event.timeout + 60_000)
    const pending = await this.requests.create(request, retainForMs)
    try {
      const version = await this.helper.version()
      const policyFingerprint = effectivePolicyFingerprint(this.policy, network)
      await this.ensureProbed(`${policyFingerprint}:${version}`, pending.path)

      // Commit only after every fallible step. OpenCode must treat a hook throw as blocking creation.
      event.env.SBX_REQUEST = pending.path
      event.env.SBX_REAL_SHELL = realShell
      event.shell = this.helper.binary
    } finally {
      pending.release()
      this.requests.scheduleCleanup()
    }
  }

  private async ensureProbed(fingerprint: string, requestPath: string): Promise<void> {
    const cached = this.probes.get(fingerprint)
    if (cached !== undefined) return cached
    const flight = this.helper.probe(requestPath).catch((error: unknown) => {
      if (this.probes.get(fingerprint) === flight) this.probes.delete(fingerprint)
      throw error
    })
    this.probes.set(fingerprint, flight)
    return flight
  }
}
