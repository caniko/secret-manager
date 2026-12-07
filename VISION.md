# secret-manager vision

secret-manager is declarative secret management for NixOS. It resolves age/agenix
secrets from shared Nix declarations, generates the agenix module fragments, and
pushes decrypted values to the remote stores that need them: Forgejo/Codeberg,
Codefloe, and GitHub Actions. It was extracted from the canix CLI, and canix's
`secret` command family is built on this library.

## Problem

A fleet keeps the same secret in several places at once: an encrypted `.age` file
in a Nix data repository, a Home Manager environment variable, a systemd
environment file, a Forgejo runner credential, and a GitHub Actions secret. If
each destination is maintained by hand, they drift, rotation is partial, and
nothing states which declarations produced which ciphertext.

## Principles

- The store owns the secrets. secret-manager operates on a Nix data repository
  that holds the agenix tree; it does not host secrets itself. Store discovery
  walks up from the working directory to the nearest `flake.nix` or uses
  `$SECRET_MANAGER_STORE`.
- Declarations are the source of truth. Every secret targets a stack — home,
  system, or Forgejo — and the stack fixes the generated module path and the
  secret path under `age/`.
- Remote writes are reviewable and repeatable: sync targets are declared, prune
  support is explicit, and sync and push commands report their targets and
  results.
- Credential work is fail-closed. Helper processes that may hold plaintext run
  under a no-swap cgroup with a logind sleep inhibitor, use bounded private
  pipes, and settle pipe workers before cancellation or timeout cleanup returns.
- Writes are atomic. Ciphertext installation is atomic, and GitHub App imports
  persist encrypted checkpoints so an interrupted import can resume without
  losing app identity or key-fingerprint bindings.
- The library and the CLI are separate products: the crate publishes as
  `caniko-secret-manager`, the executable stays `secret-manager`, and the Rust
  library import stays `secret_manager`.

## Scope

- Manage the `age/secrets/` layout, metadata, value-free inventory, and Pkl
  schemas for consumer declarations, including rotation and account sources.
- Acquire, verify, encrypt, and rotate store-backed credentials. This includes
  protected Bitwarden reads via `rbw`, stdin imports, WireGuard keys, Claude
  tokens, GitHub credentials, and release-signing keys.
- Generate agenix and agenix-rekey declarations for NixOS, Home Manager, and
  runners. Bind individual runtime files into systemd without handling login.
- Deliver declared forge Actions secrets and variables and encrypted
  Kubernetes Secrets with `sync`, and forge Actions secrets with `push`.
  Publish existing armored public GPG keys on demand without requiring a
  secret store or reconciling account state.

## Non-goals

- Do not replace agenix or run a secrets server. Bitwarden is an import source,
  not a runtime store.
- Do not implement IdPs, OAuth refresh or session handling, runtime launchers,
  desktop `rbw` lifecycle, or continuous forge account reconciliation.
  `nix-provenance` owns those concerns and does not depend on this engine.
- Do not embed fleet paths, recipients, or orchestration. Consumers such as
  Canix and cooperating flakes supply those and, when needed, compose both
  engines through runtime files, stdin, or private pipes.

See the [ownership boundary](docs/src/concepts/ownership-boundary.md) for the
handoffs and shared-surface rules.
