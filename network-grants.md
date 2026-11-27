# Worktree-scoped network grants

Status: **implemented in the TypeScript plugin; native `sbx` contract unchanged**

Date: 2026-11-24

Applies to: OpenCode V2 and the native `sbx` shell helper

## 1. Decision

The model may request unrestricted networking for the **canonical
project/worktree policy namespace**, either for a bounded lifetime or
indefinitely. Requests use model-callable tools in the existing OpenCode plugin
and OpenCode's native permission flow.

A grant is shared by every session that uses the same project/worktree policy.
It does not cross into another project or worktree.

```text
model tool call
  → native OpenCode permission decision
  → persist a worktree-scoped grant
  → a later shell-creation event
  → select the worktree's effective network mode
  → compose network: "allow" or network: "deny"
  → apply the profile and exec unchanged real-shell argv
```

Default behavior remains deny-by-default. No OpenCode Core change, static
managed `network: "allow"`, separate MCP policy store, or model-supplied session
identity is required.

## 2. Why worktree scope

OpenCode 2.3.0's shell-creation hook has command/cwd/shell/env but no trustworthy
session identity. Session-scoped grants on the ordinary shell path would require
an upstream event-contract change; guessing identity from timing, command text,
or environment is not acceptable.

Worktree scope fits the existing hook because the plugin already canonicalizes
project/worktree roots and namespaces policy by them. The tradeoff is explicit:

> Two concurrent sessions using the same worktree share temporary and permanent
> network grants. A request by one model can enable networking for another
> model's new shell commands in that same worktree.

This is coarser than session scope by design. If per-session grants become a
requirement later, OpenCode Core must supply trusted shell origin metadata.

## 3. Unavoidable Seatbelt limitation

A bounded grant is an **admission window**, not a hard network cutoff.

- A shell command authorized while a grant is active keeps that network-enabled
  profile until the command and all descendants exit.
- Expiry or revocation affects only later profile composition.
- Waiting for an approval does not consume TTL; issuance time is after approval
  when the grant is persisted.
- Expiry at a service restart is evaluated from persisted wall-clock timestamps;
  downtime does not pause the interval.

A true deadline requires a revocation-capable network proxy, reliable process
termination, or both. Pure Seatbelt cannot modify the running process tree's
profile.

`(allow network*)` is unrestricted egress, not host/domain/URL filtering. It
also governs only the plugin-managed shell path, not unsandboxed web tools, MCP,
LSP, providers, or other OpenCode processes.

## 4. Model-facing tools

The plugin registers three native tools through `ctx.tool`.

### `seatbelt_request_network_access`

Input requires an explicit tagged lifetime:

```jsonc
{ "lifetime": { "type": "ttl", "seconds": 900 } }
```

or:

```jsonc
{ "lifetime": { "type": "forever" } }
```

`seconds` is an integer from 60 through 604800. Missing lifetimes, unknown
fields, fractions, and out-of-range values are rejected before requesting user
approval.

The tool validates the request, calls `ctx.permission.assert`, and only after
approval initializes the shared broker and atomically persists the grant. The
tool returns its ID, issue time, expiration (or null), worktree scope, and a
warning about already-running processes.

### `seatbelt_network_access_status`

Returns the worktree's non-revoked grants with computed `active` state. Expired
records can remain visible for diagnostics; revoked records are omitted.

### `seatbelt_revoke_network_access`

Input:

```jsonc
{ "grantID": "<id returned by the request tool>" }
```

Revocation marks the record and prevents later selection unless another grant
still applies. It reduces authority, so it needs no additional model approval
prompt. It cannot affect an existing process tree.

## 5. Native OpenCode permission integration

Action and saved resources are independent for the two lifetime classes:

```text
action: seatbelt.network
resources/save: ["temporary"]  // bounded TTL
resources/save: ["permanent"]  // indefinite
```

Prompts include worktree scope, requested lifetime, unrestricted semantics, and
the admission-window limitation in tool descriptions/metadata.

A broad OpenCode default `* → allow` must be overridden in trusted managed
configuration:

```jsonc
{
  "permissions": [
    { "action": "*", "resource": "*", "effect": "allow" },
    { "action": "seatbelt.network", "resource": "temporary", "effect": "ask" },
    { "action": "seatbelt.network", "resource": "permanent", "effect": "ask" }
  ]
}
```

Configured `deny` and managed policy remain authoritative. Permission rejection,
cancellation, or assertion errors create no grant.

### Once versus Always

- **Allow once** approves creation of this particular grant. Its requested TTL
  or indefinite semantics still apply.
- **Allow always** saves native approval for future matching *requests*. The
  tool must execute again to issue or renew a broker grant; a saved approval is
  not itself an active network grant.
- Temporary and permanent saved resources are independent. Always allowing a
  bounded request does not automatically approve an indefinite one.
- Removing an OpenCode saved approval and revoking an existing broker grant are
  distinct operations.

## 6. Broker records and persistence

`plugin/src/network-grants.ts` implements the broker. Records contain:

```ts
interface NetworkGrant {
  version: 1
  id: string
  capability: "shell.network"
  projectRoot: string
  worktreeRoot: string
  sessionID: string                 // request attribution, not a scope filter
  agentID?: string
  messageID?: string
  toolCallID?: string
  issuedAt: string                  // UTC RFC 3339
  expiresAt: string | null          // null = indefinite
  revokedAt?: string
}
```

Records are persisted under `network-grants/v1` through trusted `ctx.storage`,
separate from ephemeral native request files. Command text, environment,
credentials, and destinations are not stored.

Persistence guarantees:

- strict schema validation on reload, including timestamps and unknown fields;
- one serialized read/modify/write queue per plugin instance to prevent lost
  updates during concurrent tool calls;
- JSON-compatible atomic storage updates through `ctx.storage`;
- durable completion before a request tool reports success;
- no reload across project/worktree boundaries because policy namespaces and
  every record's canonical roots are both checked;
- corrupt storage, failed reads, or failed writes disable dynamic grants and
  select network denial rather than assuming allow.

Expired and revoked records need no background timer. Every shell admission and
status call evaluates the injected/current clock; cleanup is storage
housekeeping only.

## 7. Grant evaluation

At shell admission time a record authorizes networking only when all are true:

1. capability is `shell.network`;
2. canonical project root equals the active policy root;
3. canonical worktree root equals the active worktree root;
4. `revokedAt` is absent;
5. `expiresAt === null || now < Date.parse(expiresAt)`.

At the exact expiration timestamp the record is expired. Matching grants form a
union, so a shorter temporary grant cannot reduce an existing longer or
indefinite grant.

The request's source session/agent/message/call fields are audit attribution.
They intentionally do not restrict evaluation under the worktree-scope decision.

## 8. Shell composition and probes

`plugin/src/containment.ts` reads the broker's effective mode for every shell
event, not only at setup:

```text
broker.networkMode()
  → requestForDirectory(policy, cwd, network)
  → effectivePolicyFingerprint(staticPolicy, network)
  → helper-version/effective-policy probe cache
  → native request
```

The static policy fingerprint and durable request namespace remain unchanged by
network state. The **probe cache**, however, includes effective network mode, so
allow and deny profiles never share a successful probe cache entry by accident.

The native request schema remains unchanged. Grant IDs, source session IDs, and
ledger records are not added to native JSON or the child environment. Command
text, argv forwarding, cwd, timeout, and unrelated environment behavior remain
unchanged.

The native helper needs no knowledge of TTLs, permission prompts, grant storage,
or OpenCode sessions. Existing real-kernel `network_deny_and_allow` tests cover
its allow/deny execution contract.

## 9. Security and failure behavior

- A grant never changes a running Seatbelt profile.
- A broken grant store cannot manufacture an allow profile.
- A worktree mismatch cannot authorize a command or expose/revoke a record via
  status/revoke tools.
- An invalid request is rejected before permission prompting.
- A failed persistence operation leaves no grant and disables subsequent dynamic
  allows in that broker instance.
- Saved native approvals never bypass managed denies.
- Model attribution is never accepted as proof of shell identity.
- Approved unrestricted networking can exfiltrate anything readable under the
  effective profile. The UX must not describe a grant as domain-limited or safe.
- Other OpenCode egress surfaces require separate controls; this feature does
  not make their traffic obey shell grant decisions.

## 10. Test coverage

Unit and joined plugin tests cover:

- allow before expiration, exact-boundary expiry, persistence/reload, union with
  indefinite grants, and idempotent revocation;
- malformed lifetimes and corrupt persisted schemas;
- write failure selecting deny and concurrent issuance without lost records;
- wrong-project/worktree records not authorizing or appearing in status/revoke;
- native permission actions/resources and rejection creating no grant;
- temporary versus permanent saved approval independence;
- worktree-wide sharing across different requesting sessions;
- network allow/deny probe-cache partitioning;
- ordinary shell deny behavior, unchanged native schema, exact command/env
  preservation, and all pre-existing containment tests.

The installed OpenCode smoke additionally checks that the real tool registration
loads and that managed permission rules are present. It does not simulate a model
provider or pretend that a configured `ask` rule proves native saved-approval UX.

A real OS-level process retaining an allow profile after expiry is an expected
immutability consequence, separately covered by native Seatbelt primitives;
plugin tests use fake-session clocks rather than claiming a hard cutoff.

## 11. Future work, deliberately out of scope

- trusted OpenCode shell origin for genuinely session-scoped grants;
- hard network cutoff for already-running process trees;
- domain/host/port allowlists through a network proxy;
- a thin MCP adapter over the same broker (never an independent second ledger);
- inherited grants for OpenCode subagents, if separately specified;
- filesystem grants and in-process tool containment.

The current design avoids both an upstream OpenCode dependency and an
unnecessarily privileged MCP execution path while keeping scope and immutability
semantics explicit.
