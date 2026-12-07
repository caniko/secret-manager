# Ownership boundary

`secret-manager` handles the encrypted secret lifecycle and delivery to secret
slots. `nix-provenance` handles identity, authentication, authorization, and
application and IdP reconciliation. They are sibling engines: neither depends
on the other through Nix flakes or Cargo. Consumers such as Canix,
`canix-toolbelt`, and cooperating flakes compose them through runtime secret
files, stdin, or private pipes.

## `secret-manager`: encrypted sources and delivery

- **Store structure and declarations.** `layout` defines the `age/secrets/`
  layout; `.meta.toml` sidecars and the inventory describe sources without
  exposing their values. `SecretRegistry.pkl` provides `EnvRegistry`,
  `SyncTarget`, `RotationCatalogue`, and `AccountCatalogue`. The account
  catalogue maps logical service accounts to `(sourceHost, secretName)`
  sources. It is not an IdP user directory.
- **agenix and agenix-rekey.** `mkSecret` and `mkSharedSecret` pass through
  custom generators, including functions and attrsets with `dependencies`,
  `settings`, and `intermediary`. `mkGenerators` supplies reusable generators;
  `normalizeGeneratorDeps` and `mkDependentGenerator` normalize list and
  attrset dependencies, diagnose missing files, avoid duplicate decryption,
  and can use a private temporary directory. `mkRuntimeSecretFile`,
  `mkTokenImportApp`, `mkAgenixStreamEncryptor`, `mkForgejoRunnerFileEnv`,
  `mkHomeEnvSecretModules`, `mkSecretSyncTargets`, and `services.secretSync`
  cover materialization, import, rendering, and sync.
- **Store-coupled acquisition and verification.** `RbwSource`, `RbwItem`, and
  `CredentialProtection` support protected Bitwarden reads and imports via
  `rbw`, including field projection to plaintext or JSON, without managing
  or collecting the vault master password. `import-token` encrypts stdin
  directly via `StreamEncryptor`, keeping plaintext out of Nix, argv,
  temporary files, and logs. The shared store lock serializes encrypted store
  mutations (`rotate`, `import-token`, `rbw` import, `claude token`, and
  `github token`): `rotate`, `import-token`, and `rbw` import stage and rekey
  under that lock, `claude token` stages and rekeys after releasing it, and
  `github token` leaves staging and rekeying to the operator. `github app`
  (`enroll`, `import`, `installation`, `publish`, `verify`) covers GitHub App
  enrollment and Actions publication (`publish` takes a per-source lock and
  does not stage or rekey). The engine also owns `github_pat` and
  `dockerhub_pat` verification, `social` credential schemas and verification,
  and `release_signing` (minisign onboarding to Actions slots).
- **Bootstrap and legacy helpers.** `verify::purelymail` couples mailbox
  creation to an atomic encrypted password write. `wg-keygen`, `rauthy-env`, and
  `gerrit-cookies` invoke `agenix edit` directly (without the shared store
  lock) and require caller-supplied paths.
- **External delivery.** `sync` and `push` deliver declared secrets and
  variables to Forgejo, Codeberg, Codefloe, and GitHub Actions, and secrets to
  Kubernetes. `gpg publish` publishes an existing armored public signing key on
  demand without requiring a secret store. It does not continuously reconcile a
  forge account.

## `nix-provenance`: identity and runtime authentication

- **IdPs and service reconciliation.** Nix declarations render JSON for
  oneshot reconcilers. This includes Kanidm and Rauthy (`kanidmCredentials`,
  `rauthyServer`, `rauthy`), `externalApp`, `immich`, `forgejo` (OIDC and admin
  SSH keys), `vikunja` / `vikunjaProvision`, `postizProvision`, `ntfy`,
  `tuwunel`, `windmillProvision`, `n8nProvision`, `stalwart` / `stalwart016`,
  `mailserverRelay`, and `alps`.
- **Runtime authentication and native enrollment.** `provenance-oauth`
  handles host and user OAuth grants, refresh, and access. `provenance-claude`
  launches Claude with a token on fd 3. `proton-vpn-auth` handles Proton's
  credential schema, TOTP projection and validation, and login;
  `deltachat-auth` handles Delta Chat mailbox credential validation and login.
  `provenance-rbw` manages desktop `rbw`, its agent, and pinentry.
  `provenance-t3-enroll` and `t3codeCredentials` handle native T3 Code peer
  enrollment and runner wiring; `homeModules.fj` handles Forgejo CLI token
  registration via stdin. `stalwart-oauth-bootstrap` handles Stalwart OAuth
  bootstrap.
- **Human identity bootstrap and forge account state.** `identity-cli`
  provides Kanidm and Rauthy email/passkey helpers and `bitwarden upsert`
  via the `bw` CLI. `homeModules.github` (`github-provision`) reconciles
  GitHub SSH and OpenPGP keys and collaborator invitations and acceptance.
  `forgejo-provision` reconciles Forgejo SSH keys.
- **Identity and unit contracts.** `lib.credentials` validates literal
  runtime paths and identifiers and handles unit credentials and ordering.
  Other helpers include `lib.mkTokenContract`, `lib.externalApp`,
  `lib.adapter`, `lib.oauth`, `lib.caddy`, `lib.passwords`, `lib.ntfy`, and
  per-tenant helpers.
- **Host-local state.** `provenance-core::generated_secret` writes service
  bootstrap and runtime secrets on the host, and `provenance-oauth` encrypts
  durable, host-local OAuth recovery state in-process as `checkpoint.age`;
  neither is an `age/secrets/` Git store. Separately, `provenance-oauth
authorize --secret` (with optional `--rekey`) can install enrollment
  ciphertext at a caller-supplied source path and invoke `agenix rekey -a` on
  request without owning store layout, recipients, or fleet policy.
  `nix-provenance` does not own agenix generators, vault-to-store imports, CI
  or Kubernetes secret slots, inventory, or rotation catalogues.

## Choose one owner at shared boundaries

- **systemd credentials.** Use `secret-manager.lib.mkCredentialBinding` for
  one runtime secret path bound into `LoadCredential=` when a flake only
  needs `secret-manager`. It exposes `%d/<name>` and
  `$CREDENTIALS_DIRECTORY/<name>` paths and rejects store paths and Nix
  string context. Use `nix-provenance.lib.credentials` for multi-credential
  bindings (`mkUnitBinding`, `mkLoadCredential`, `mkLoadCredentials`),
  unit ownership (`isTemplateOwned`, `isInstanceOwned`), combined OAuth and
  agenix materialization ordering (`mkUnitOrdering`), or public manifests
  (`mkCredentialManifest`).
- **GitHub OpenPGP (`user/gpg_keys`).** Assign one writer per account.
  `secret-manager gpg publish` is an imperative multi-forge publisher that
  checks the full fingerprint and never deletes keys. `github-provision`
  continuously reconciles the GitHub account, identifies GPG keys by long key
  ID, and can delete keys declared absent when `allowDelete = true`. Do not
  run both against the same account's key set.
- **Bitwarden.** `nix-provenance.homeModules.rbw` (`provenance-rbw`) owns the
  desktop client, agent, and session. `secret-manager` owns protected vault
  reads and imports from `rbw` into `.age`. `identity-cli bitwarden upsert`
  owns operator bootstrap writes via `bw`.

## Producer and consumer handoffs

| Workflow     | Handoff                                                                                                                                                                                                                                                                                                                                       |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude       | `secret-manager claude token` writes the encrypted source in `age/`; the consumer materializes it for the `provenance-claude` fd-3 launcher.                                                                                                                                                                                                  |
| Proton VPN   | `secret-manager` provides protected `rbw` reads and `StreamEncryptor`; `proton-vpn-auth` provides schema and TOTP projection and login. The consumer wires them together.                                                                                                                                                                     |
| Shared OAuth | `provenance-oauth` authenticates, refreshes, keeps durable host-local `checkpoint.age` recovery state, and can write/rekey a caller-supplied enrollment `--secret` on request. `secret-manager` provides store and rendering helpers; the consumer owns store layout, recipients, and promotion/rekey policy.                                 |
| Rauthy       | `nix-provenance` owns the server, reconciliation, and generated provisioning API keys on supported Rauthy versions (server encryption/cluster secrets stay separate). `secret-manager rauthy-env` is a legacy initial env-file bootstrap helper; existing databases keep or edit their matching env file rather than regenerating `ENC_KEYS`. |

## What consumers own

Consumers own the `.age` sources, public halves (`.pub`, `.asc`, and
`.fingerprint`), rekeyed outputs, fleet data, recipients, master identities,
sync destinations, rotation policy, and orchestration. They pass their store
root, `RenderLayout`, `CliGuidance`, and encryptor package. Neither engine
assumes the consumer's paths, recipients, or deployment process.

For external tools that do not participate in this split (Paradigm 1), keep
reusable generators such as `cifs-credentials`, `garage-env`, and
`minisign-key-pair` with the store engine, and reusable auth adapters with the
identity engine. Cooperating owned flakes (Paradigm 2) own their app-specific
schemas, generators, and service wiring. For example, `rs-detritus` can replace
its deprecated built-in `detritus-tokens` generator with `mkDependentGenerator`
and pass `includeDeprecated = false` to `mkGenerators`.

When a consumer uses `mkRuntimeSecretFile`, agenix writes a private regular
file (`symlink = false`, mode `0400` by default). Keep it outside agenix's
secrets directory and mount point (`/run/agenix` and `/run/agenix.d` by
default), which agenix swaps and prunes on activation. Use `manageDir = true`
for a managed parent under `/run/secret-manager/<service>/`, or supply a
caller-managed root-owned parent the service cannot write to. The managed
parent defaults to `0700` for root, or `0710` with traversal through `group`
or `dirGroup` for non-root services. Keep the parent root-owned and
non-service-writable because agenix writes and changes ownership as root.
