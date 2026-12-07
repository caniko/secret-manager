# Working on secret-manager

`secret-manager` owns the encrypted secret lifecycle and delivery to runtime
files and external secret slots. `nix-provenance` owns identity, authentication,
authorization, and application and IdP reconciliation. Neither engine depends
on the other through Nix flakes or Cargo. Consumers compose them through
runtime files, stdin, or private pipes. See the
[ownership boundary](docs/src/concepts/ownership-boundary.md) before adding an
integration.

Keep the engine fleet-neutral. Consumers supply their store paths, recipients,
accounts, host policies, and orchestration. Require an explicit destination
for legacy bootstrap writes; do not introduce defaults tied to a fleet.

Credential handling must fail closed. Keep plaintext out of Nix evaluation,
argv, and logs. Preserve protected execution and private streaming for vault
reads and imports; do not fall back to unprotected execution when setup fails.

Use the repository's `treefmt` to format changes; do not invoke individual
formatters directly.
