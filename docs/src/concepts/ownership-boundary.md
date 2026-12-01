# Ownership Boundary

`secret-manager` is the engine for age-encrypted secret stores and their
generators, sync targets, and vault imports. It separates generic secret
mechanics from both consumer data repositories and cooperating owned flakes.

## Paradigm 1 vs Paradigm 2

- **Paradigm 1 (External / non-cooperating projects)**: Integrations for
  third-party services and tools that do not cooperate with `secret-manager`
  (for example `cifs-credentials`, `garage-env`, `minisign-key-pair`, Bitwarden
  `rbw` import, Forgejo/GitHub/Kubernetes sync) live in `secret-manager` or
  `nix-provenance`.
- **Paradigm 2 (Owned / cooperating flakes)**: Owned flakes that export their
  own NixOS modules (such as `rs-detritus`, `nexus`, `infernix-hub`,
  `pink-raven`) own their application-specific secret schemas, generators, and
  service wiring inside their own flake, built on top of `secret-manager.lib`
  helpers:
  - `mkSecret` / `mkSharedSecret`: open generator passthrough supporting custom
    generator names, inline generator functions, attrset generator definitions,
    `dependencies`, `settings`, and `intermediary`.
  - `normalizeGeneratorDeps` / `mkDependentGenerator`: dependency normalization
    (list or attrset), missing-file diagnostics, single-decrypt guards, and
    optional private temporary directories for dependency-consuming generators.
  - `mkRuntimeSecretFile`: private regular-file materialization via
    `age.secrets` (`path`, `symlink = false`, `0400` default) with opt-in
    root-owned, non-service-writable parent directory creation under the
    helper-owned `/run/secret-manager/<dir>` namespace via
    `systemd.tmpfiles.settings` (`0700` for `root`, `0710` with traversal via
    `group`/`dirGroup` for non-root services), without world-readable `0444`
    runner defaults. Place direct-file destinations outside `age.secretsDir`
    (`/run/agenix`) and `age.secretsMountPoint` (`/run/agenix.d`) — either
    under `/run/secret-manager/<service>/<file>` (`manageDir = true`) or in a
    caller-managed root-owned runtime directory (`manageDir = false`) — because
    agenix swaps and prunes its generation directories on activation. Caller-managed
    parent directories must uphold the same root-owned, non-writable invariant
    because `agenix` writes and `chown`s the secret as `root`.
  - `mkCredentialBinding`: pure path-only systemd `LoadCredential` and
    `%d/<name>` (`$CREDENTIALS_DIRECTORY/<name>`) binding helper that rejects
    Nix store paths.
  - `mkTokenImportApp` and `secret-manager import-token`: runtime
    stdin-to-ciphertext import over `mkAgenixStreamEncryptor`, keeping secret
    bytes out of Nix evaluation, argv, temporary files, and logs.

> **Migration note:** The built-in `detritus-tokens` generator in
> `mkGenerators` is deprecated and kept temporarily behind
> `includeDeprecated ? true` while `rs-detritus` adopts `mkDependentGenerator`.
> Pass `includeDeprecated = false` to `mkGenerators` to opt out early.

## `secret-manager`

`secret-manager` owns:

- **Vault read and import (`rbw`)**: reading selected fields from Bitwarden via
  `rbw` under no-swap / sleep-inhibit protection (`RbwSource`, `RbwItem`,
  `CredentialProtection`), projecting fields into plaintext or JSON documents,
  and never storing or prompting for the vault master password.
- **Store encryption and locking (`age`)**: encrypting plaintext into binary
  age v1 files through `agenix-stream-encryptor` (`StreamEncryptor`),
  serializing store mutations with the shared kernel `flock`, staging scoped
  changes, and driving `agenix rekey`.
- **Generic & Paradigm 1 generators and sync**: the standalone
  `secret-manager-passphrase` generator, agenix-rekey generator library
  (`mkGenerators`), Paradigm 2 helper library, and CI/forge/k8s sync targets.

## `nix-provenance`

`nix-provenance` owns desktop application auto-login and account provisioning,
including:

- **Desktop `rbw` daemon lifecycle**: configuring, unlocking, and managing the
  desktop `rbw` agent/pinentry integration for interactive user sessions.
- **In-process OAuth recovery checkpoint encryption**: encrypting short-lived,
  app-local OAuth / enrollment recovery state inside the provenance workflow
  rather than writing it to the shared agenix store.
- **Application-specific credential adapters**: validating app-specific JSON
  schemas and TOTP parameters before handing the validated document to
  `secret-manager` for store encryption.

## Data repositories (`age/secrets/`)

Consumer repositories (such as a NixOS fleet flake) own:

- **Ciphertext and public halves**: `age/secrets/**/*.age`, `.pub`, `.asc`, and
  `.fingerprint` files, plus host/user rekeyed outputs.
- **Policy and declarations**: which recipients, master identities, sync
  targets, repository module layout (`RenderLayout`), CLI operator guidance
  (`CliGuidance`), and rotation policies apply to each secret.

`secret-manager` never requires fleet-specific paths or recipients; consumers
wire its Nix library functions and pass their store root, layout, CLI guidance,
and encryptor package.
