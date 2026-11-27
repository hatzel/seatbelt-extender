# Homebrew packaging (custom tap, not homebrew-core)

This directory prepares a **source formula** for a custom tap. No formula is
installed automatically, and **no tagged/published release, GitHub owner, tap or
bottle is asserted to exist**. `Cargo.toml` and the plugin currently declare
version `0.1.0`; the rendered formula uses that crate version unless `--version`
is supplied.

The committed formula source is a template because Homebrew needs an immutable
source URL and its real SHA-256. The helpers create a checksummed local
working-tree archive for development, or render a real tagged release URL for
publication. Generated files stay below `target/homebrew/`.

## Layout and safety

A rendered formula installs only inside the formula's Homebrew prefix:

```text
#{libexec}/seatbelt-extender/bin/sbx          # native helper
#{libexec}/seatbelt-extender/plugin/         # TypeScript, example + production node_modules
#{bin}/sbx                                   # relative symlink to the helper
#{bin}/seatbelt-extender-managed-config      # separate, voluntary config helper
```

Managed configuration refers to the **stable opt paths**, not a versioned
Cellar directory:

```text
#{opt_libexec}/seatbelt-extender/bin/sbx
#{opt_libexec}/seatbelt-extender/plugin
```

On a default Apple Silicon Homebrew installation those are, exactly:

```text
/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/bin/sbx
/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/plugin
```

For a default Intel installation, substitute `/usr/local` for `/opt/homebrew`.
Use `brew --prefix` for custom prefixes. The package neither creates nor edits
`opencode.json(c)`, writes `/Library/Application Support`, nor invokes the
system installer. It has no `post_install` configuration step and no global npm
installation.

## Local development validation/install

These commands are instructions for a developer to run; they are not evidence
that a Homebrew installation was performed here.

```sh
cd /path/to/seatbelt-extender
export TMPDIR="$PWD/target/tmp"
mkdir -p "$TMPDIR" target/homebrew

# Deterministic archive of the working tree (uncommitted edits included).
# This is a local development artifact, NOT a claim of a v0.1.0 release.
/usr/bin/python3 packaging/homebrew/make-source-archive.py \
  --output "$PWD/target/homebrew/seatbelt-extender-0.1.0.tar.gz"

# Computes the local archive's real SHA-256. Its homepage is a local file URL;
# publication requires --source-url and --homepage instead.
/usr/bin/python3 packaging/homebrew/render-formula.py \
  --source-archive "$PWD/target/homebrew/seatbelt-extender-0.1.0.tar.gz" \
  --output "$PWD/target/homebrew/tap/Formula/seatbelt-extender.rb"

# Parse checks that do not install anything.
/usr/bin/ruby -c packaging/homebrew/Formula/seatbelt-extender.rb.template
/usr/bin/ruby -c target/homebrew/tap/Formula/seatbelt-extender.rb
/bin/bash -n packaging/homebrew/apply-managed-config.sh
```

Use a **local tap**, rather than relying on direct-path installation. This
symlink is only a local tap registration; change `local` to another local alias
if it collides, and do not replace an existing tap:

```sh
TAP_ROOT="$(brew --repository)/Library/Taps/local/homebrew-seatbelt-extender"
if [ ! -e "$TAP_ROOT" ]; then
  mkdir -p "$(dirname "$TAP_ROOT")"
  ln -s "$PWD/target/homebrew/tap" "$TAP_ROOT"
fi

brew trust --formula local/seatbelt-extender/seatbelt-extender
brew style target/homebrew/tap/Formula/seatbelt-extender.rb
brew audit --strict --formula local/seatbelt-extender/seatbelt-extender
brew install --build-from-source local/seatbelt-extender/seatbelt-extender
brew test local/seatbelt-extender/seatbelt-extender
```

Homebrew supplies the declared `rust` and `node` build dependencies. The source
build needs network access during Homebrew's **`fetch` phase** for npm packages
(and for crates if any are added later); it does not claim to be an entirely
network-free installation. The build/install phase is explicitly network-denied.

**Direct local formula paths:** do not make `brew install ./seatbelt-extender.rb`
the supported route. Current Homebrew source validates public formula
references as package names/tap references and says that loading formulae from
paths or URLs is unsupported. The local-tap route above works with the current
trust model and avoids that moving/deprecated behavior. See the current
`formulary.rb` and `utils/path.rb` links below.

## Publish an immutable release and custom tap

A public formula must not use the local working-tree archive. First prepare the
actual upstream release:

1. Update `Cargo.toml`, regenerate/review `Cargo.lock`, and keep
   `plugin/package.json` in sync. Run the full native and plugin test suites.
2. Add/review the actual upstream `LICENSE` file and ownership information (see
   the licensing note below). Review the vendored runtime dependency licenses.
3. Commit and publish the source repository, then create and publish an
   **immutable** tag such as `vX.Y.Z`. Never retag a release to change its bytes.
4. Download the exact tag archive, compute its checksum, and render the formula.
   `OWNER` below is a placeholder for the verified repository owner, not an
   existing owner claimed by this checkout:

   ```sh
   VERSION=X.Y.Z
   OWNER='<verified-github-owner>'
   SOURCE_URL="https://github.com/$OWNER/seatbelt-extender/archive/refs/tags/v$VERSION.tar.gz"
   ARCHIVE="$PWD/target/homebrew/seatbelt-extender-$VERSION.tar.gz"
   curl -fL "$SOURCE_URL" -o "$ARCHIVE"
   SHA256="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"

   /usr/bin/python3 packaging/homebrew/render-formula.py \
     --source-url "$SOURCE_URL" \
     --sha256 "$SHA256" \
     --version "$VERSION" \
     --homepage "https://github.com/$OWNER/seatbelt-extender" \
     --output "$PWD/target/homebrew/tap/Formula/seatbelt-extender.rb"
   ```

   A checksum from `git archive` is **not** interchangeable with GitHub's
   generated archive checksum. Always hash the bytes at the URL used by the
   formula.

5. For a standalone GitHub tap, name the repository
   **`homebrew-seatbelt-extender`** and put the rendered file at
   `Formula/seatbelt-extender.rb`. One way to initialize that layout locally is:

   ```sh
   brew tap-new "$OWNER/seatbelt-extender"
   TAP_DIR="$(brew --repository "$OWNER/seatbelt-extender")"
   cp target/homebrew/tap/Formula/seatbelt-extender.rb \
     "$TAP_DIR/Formula/seatbelt-extender.rb"
   brew trust --formula "$OWNER/seatbelt-extender/seatbelt-extender"
   brew audit --new --formula "$OWNER/seatbelt-extender/seatbelt-extender"
   brew install --build-from-source "$OWNER/seatbelt-extender/seatbelt-extender"
   brew test "$OWNER/seatbelt-extender/seatbelt-extender"
   ```

   Review, commit and push that tap only after the source tag and formula build
   have really been validated. This preparation does none of those Git/network
   mutations.

### Community-tap installation (no homebrew-core wait)

After the tap genuinely exists on GitHub, either one-step direct installation
(which taps automatically and trusts only this formula) or an explicit tap works:

```sh
# Recommended one-step route:
brew install OWNER/seatbelt-extender/seatbelt-extender

# Or as two explicit steps:
brew tap OWNER/seatbelt-extender
brew install OWNER/seatbelt-extender/seatbelt-extender
```

Here the GitHub repository is `OWNER/homebrew-seatbelt-extender`; Homebrew drops
the `homebrew-` prefix in the tap name. Using a fully qualified formula avoids a
name conflict. With Homebrew's current tap-trust model, fully qualified install
trusts that formula; do not grant whole-tap trust unnecessarily. To install by
the short name instead, first use
`brew trust --formula OWNER/seatbelt-extender/seatbelt-extender`.

## Apply managed OpenCode configuration separately

Only after reviewing the managed policy in
`plugin/examples/managed-opencode.jsonc`, run from an ordinary administrative
macOS Terminal:

```sh
"$(brew --prefix)/bin/seatbelt-extender-managed-config" --dry-run
"$(brew --prefix)/bin/seatbelt-extender-managed-config"
```

The separate helper uses Bash, macOS `/usr/bin/python3` (like the existing
renderer) and `sudo`; the formula build does not run it. The second command is
the **only Homebrew-route step that requests sudo**. It creates the root-owned
`/Library/Application Support/opencode/opencode.jsonc`
and the invoking user's private state directory. It refuses either existing
managed `opencode.jsonc` **or** `opencode.json`; it never merges into, rewrites,
or deletes an existing configuration. Review and merge changes manually as an
administrator instead. This keeps system managed configuration outside every
project, just like the existing authority model.

For the default Apple Silicon prefix, the generated security-relevant settings
are exactly these (the complete permissions and policies from the managed
example are retained):

```jsonc
{
  "shell": "/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/bin/sbx",
  "plugins": [{
    "package": "/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/plugin",
    "options": {
      "binary": "/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/bin/sbx",
      "stateDir": "{env:HOME}/.local/state/seatbelt-extender",
      "realShell": "/bin/sh",
      "probeTimeoutMs": 10000,
      "requestTtlMs": 3600000
    }
  }],
  "policies": [
    // ...the example's deny rules and other reviewed exceptions...
    {
      "action": "plugin.use",
      "resource": "/opt/homebrew/opt/seatbelt-extender/libexec/seatbelt-extender/plugin",
      "effect": "allow"
    }
  ]
}
```

`--dry-run` prints the entire JSONC, including all permission rules. The plugin
creates request state itself with restrictive permissions; the native helper,
request store and plugin continue to fail closed on invalid paths or failed
Seatbelt probes.

### Choose one installation route

- **Homebrew:** choose this for source builds and routine `brew upgrade`
  management. Files are normally owned by the Homebrew user. They are outside
  sandbox-writable project roots, but they are **not root-owned** and are not a
  barrier against an already unsandboxed process running as that same user.
- **Existing system installer:** choose
  `scripts/install-managed-config.sh` when root-owned runtime files under
  `/usr/local/lib/seatbelt-extender` and its one-shot managed installation are
  the desired administrative model. It is not a Homebrew upgrade mechanism.

Do not run both installers over the same deployment or point one configuration
at a mixture of their runtime paths. The configured package/runtime root must be
outside every project/worktree, readable and executable by OpenCode, and
protected by Seatbelt from project writes. Neither route makes unguarded
in-process OpenCode tools a kernel sandbox.

### Release upgrades

The tap maintainer repeats the tagged-release steps, updates the version, URL and
SHA-256 via `render-formula.py`, validates on each supported architecture, then
publishes the tap update. Users run:

```sh
brew update
brew upgrade OWNER/seatbelt-extender/seatbelt-extender
opencode  # then use /reload, or restart OpenCode normally
```

The stable opt symlink moves to the new keg, so managed configuration continues
to point at the upgraded helper/plugin pair without rewriting JSONC. Review the
new managed example and `--dry-run` output after upgrades; re-running the apply
helper deliberately does nothing while an existing config is present. Restart
or reload after upgrade so the running OpenCode process cannot retain an old
plugin beside a newly selected native binary. Run the plugin's real enforcement
probe through normal use and treat failure as blocking, not as an upgrade to
bypass.

## Build, runtime and licensing notes

- **Rust:** `depends_on "rust" => :build`; `Cargo.lock` and `std_cargo_*` helpers
  are used. The crate currently has no third-party crate dependencies and the
  production formula never enables `test-overrides`.
- **Node/npm/TypeScript:** `depends_on "node" => :build`, currently satisfying
  the plugin's `node >=22.18` engine declaration. `npm ci --omit=dev` uses the
  committed lockfile's exact versions and integrity hashes, with lifecycle
  scripts ignored via Homebrew's standard npm arguments. `npm ci` populates the
  plugin's production `node_modules` during `fetch`; that complete tree is
  installed beneath the formula. No first-use npm download or globally shared
  install is needed. Development-only TypeScript/`@types/node` are omitted:
  OpenCode consumes the shipped TypeScript directly, so Homebrew does not run
  `tsc`. Run `npm --prefix plugin run check` separately for development checks.
- **Offline tradeoff:** `deny_network_access!` protects the build/test/postinstall
  phases; `fetch` intentionally has network access. A bottle built by a future
  tap workflow would avoid rebuilding/downloading at pour time, but no bottle is
  supplied here. If the lockfile later gains native addons or required install
  scripts, review them explicitly and declare node-gyp/Python or architecture
  requirements rather than silently enabling arbitrary downloads.
- **Platforms:** the formula is macOS-only and compiles for the active Homebrew
  architecture, not a downloaded arm64-only binary. Seatbelt's private
  `libsandbox` API was verified only on **macOS 26.2 arm64**. Intel and other
  macOS releases need their own native build and real-kernel validation;
  `sbx probe` must succeed before use. This is not advertised as Linux support.
- **Licenses:** the formula records `MIT` from `Cargo.toml`, and npm package
  license files remain in installed dependencies. At preparation time this
  checkout declares MIT but has no top-level `LICENSE` file. Confirm and add the
  actual license grant/copyright before publishing a release; do not substitute
  the formula metadata for that missing review.

## Official Homebrew references and current examples

- Custom tap creation, `Formula/` layout and direct/custom installation:
  <https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap>
- `homebrew-<name>` GitHub repository convention and `brew tap` shorthand:
  <https://docs.brew.sh/Taps> and <https://docs.brew.sh/Manpage#tap>
- Per-formula versus whole-tap trust (current Homebrew):
  <https://docs.brew.sh/Tap-Trust>
- Formula requirements, checksummed sources and dependency `fetch` phases:
  <https://docs.brew.sh/Formula-Cookbook#fetching-dependencies-before-building>
- Rust/npm helpers and offline build guidance:
  <https://docs.brew.sh/Language-Specific-Formulae#rust> and
  <https://docs.brew.sh/Language-Specific-Formulae#nodejs>
- Current Homebrew package-reference/path behavior:
  <https://github.com/Homebrew/brew/blob/main/Library/Homebrew/formulary.rb> and
  <https://github.com/Homebrew/brew/blob/main/Library/Homebrew/utils/path.rb>
- Current mixed-toolchain/npm-fetch examples:
  <https://github.com/Homebrew/homebrew-core/blob/master/Formula/c/cookcli.rb>,
  <https://github.com/Homebrew/homebrew-core/blob/master/Formula/m/mailpit.rb>,
  <https://github.com/Homebrew/homebrew-core/blob/master/Formula/o/opencode.rb>,
  and <https://github.com/Homebrew/homebrew-core/blob/master/Formula/p/pnpm.rb>
