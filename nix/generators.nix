# agenix-rekey generators for generic and Paradigm 1 (external / non-cooperating)
# targets: `strong-passphrase*`, `ssh-*-pub`, `gpg-key-pair`, `cifs-credentials`,
# `minisign-key-pair`, and `garage-env` (plus deprecated `detritus-tokens` while
# `rs-detritus` migrates to `secret-manager.lib.mkDependentGenerator`).
#
# Register the result as `age.generators` on every agenix module (NixOS and Home
# Manager) that evaluates secrets declaring `generator.script = "<name>"`.
#
# Each value is an agenix-rekey generator function. agenix-rekey calls it with
# `{ name, secret, lib, pkgs, file, deps, decrypt, ... }` and runs the returned
# script with bash to produce the secret plaintext on stdout. The script may
# write adjacent files (the ssh generators drop a `.pub` next to the `.age`).
# agenix-rekey runs each script as `( script ) || die`, where `set -e` is
# ignored, so the key generators fail explicitly on every step before they
# emit the private key.
#
# `rotateCommand` is the consumer's command for regenerating one secret; it
# only appears in diagnostics.
# `includeDeprecated` defaults to `true` during the Paradigm 2 migration so
# existing pins do not break; pass `includeDeprecated = false` to omit
# deprecated owned-project generators (`detritus-tokens`).
{
  lib,
  mkDependentGenerator,
}: {
  rotateCommand ? "secret-manager rotate",
  includeDeprecated ? true,
}: let
  passphrasePkg = pkgs:
    pkgs.callPackage ./passphrase-package.nix {
      passphraseSource = ../crates/secret-manager/src/passphrase.rs;
    };

  # Single-line password, no trailing newline, uniform over an
  # env-file/shell-safe alphabet, guaranteed >=1 each of lower/upper/digit/
  # symbol. The alphabet and its tests live with the implementation:
  # crates/secret-manager/src/passphrase.rs.
  mkStrongPassphrase = len: {pkgs, ...}: "${pkgs.lib.getExe (passphrasePkg pkgs)} ${toString len}\n";

  # mount.cifs credentials file. Captures the 48-char strong passphrase into a
  # variable and fails explicitly if generation fails or produces empty output,
  # so an empty password is never emitted.
  mkCifsCredentials = args @ {
    pkgs,
    lib,
    secret,
    ...
  }: ''
    (
      pw=$(${mkStrongPassphrase 48 args}) || exit 1
      if [ -z "$pw" ]; then
        echo "cifs-credentials: passphrase generator produced no output" >&2
        exit 1
      fi
      builtin printf 'username=%s\npassword=%s\n' \
        ${lib.escapeShellArg secret.settings.username} "$pw" || exit 1
    )
  '';

  # Garage S3 (Paradigm 1 external service) environment file containing
  # 32-byte lowercase hex `GARAGE_RPC_SECRET` and `GARAGE_ADMIN_TOKEN`, plus
  # optional `GARAGE_METRICS_TOKEN` when `secret.settings.includeMetricsToken`
  # is true. Fails explicitly if entropy reading or hex formatting fails.
  mkGarageEnv = {
    pkgs,
    lib,
    secret ? {},
    ...
  }: let
    includeMetrics = secret.settings.includeMetricsToken or false;
  in ''
    (
      hex32() {
        val=$(LC_ALL=C ${pkgs.coreutils}/bin/head -c 32 /dev/urandom \
          | ${pkgs.coreutils}/bin/od -An -v -tx1 \
          | ${pkgs.coreutils}/bin/tr -d ' \n') || return 1
        case "$val" in
          *[!0-9a-f]*) return 1 ;;
        esac
        if [ "''${#val}" -ne 64 ]; then
          return 1
        fi
        builtin printf '%s' "$val"
      }
      rpc=$(hex32) || { echo "garage-env: failed to generate GARAGE_RPC_SECRET" >&2; exit 1; }
      admin=$(hex32) || { echo "garage-env: failed to generate GARAGE_ADMIN_TOKEN" >&2; exit 1; }
      ${lib.optionalString includeMetrics ''
      metrics=$(hex32) || { echo "garage-env: failed to generate GARAGE_METRICS_TOKEN" >&2; exit 1; }
    ''}
      builtin printf 'GARAGE_RPC_SECRET=%s\nGARAGE_ADMIN_TOKEN=%s\n${lib.optionalString includeMetrics "GARAGE_METRICS_TOKEN=%s\\n"}' \
        "$rpc" "$admin"${lib.optionalString includeMetrics " \"$metrics\""} || exit 1
    )
  '';

  # ed25519 (or rsa-4096) private key to stdout (becomes the `.age` plaintext),
  # public key written to `<secret>.pub` adjacent to the encrypted file so it
  # can be read by consumers and referenced by other modules. Wrapped in a
  # subshell so the cleanup `trap` is scoped to this generator when several run
  # in one `agenix generate`.
  mkSshKey = algo: {
    pkgs,
    lib,
    name,
    file,
    ...
  }: ''
    (
      tmp=$(${pkgs.coreutils}/bin/mktemp -d) || exit 1
      trap '${pkgs.coreutils}/bin/rm -rf "$tmp"' EXIT
      ${pkgs.openssh}/bin/ssh-keygen -q -t ${algo} ${lib.optionalString (algo == "rsa") "-b 4096"} \
        -N "" -C ${lib.escapeShellArg name} -f "$tmp/key" || exit 1
      ${pkgs.coreutils}/bin/install -m 0644 "$tmp/key.pub" \
        ${lib.escapeShellArg (lib.removeSuffix ".age" file + ".pub")} || exit 1
      ${pkgs.coreutils}/bin/cat "$tmp/key"
    )
  '';

  # `settings.userId` sets the full UID ("Name <email>"); forges verify a
  # signature only when the UID carries the committer email.
  mkGpgKeyPair = {
    pkgs,
    lib,
    name,
    file,
    secret ? {},
    ...
  }: ''
    (
      tmp=$(${pkgs.coreutils}/bin/mktemp -d) || exit 1
      trap '${pkgs.coreutils}/bin/rm -rf "$tmp"' EXIT
      export GNUPGHOME="$tmp/gnupg"
      ${pkgs.coreutils}/bin/mkdir -m 700 "$GNUPGHOME" || exit 1
      ${pkgs.gnupg}/bin/gpg --batch --pinentry-mode loopback --passphrase "" \
        --quick-generate-key ${lib.escapeShellArg (secret.settings.userId or "${name} <${name}@secrets.invalid>")} \
        rsa4096 sign 0 || exit 1
      fingerprint=$(${pkgs.gnupg}/bin/gpg --batch --with-colons --list-secret-keys \
        | ${pkgs.gawk}/bin/awk -F: '$1 == "fpr" { print $10; exit }')
      test -n "$fingerprint" || exit 1
      public=${lib.escapeShellArg (lib.removeSuffix ".age" file + ".asc")}
      fingerprint_file=${lib.escapeShellArg (lib.removeSuffix ".age" file + ".fingerprint")}
      ${pkgs.gnupg}/bin/gpg --batch --armor --export "$fingerprint" > "$public" || exit 1
      ${pkgs.coreutils}/bin/printf '%s\n' "$fingerprint" > "$fingerprint_file" || exit 1
      ${pkgs.coreutils}/bin/chmod 0644 "$public" "$fingerprint_file" || exit 1
      ${pkgs.gnupg}/bin/gpg --batch --pinentry-mode loopback --passphrase "" \
        --armor --export-secret-keys "$fingerprint"
    )
  '';

  # minisign secret key encrypted with the password secret it depends on
  # (`generator.dependencies = [ <password secret> ]`, exactly one). The
  # `.age` plaintext is the encrypted key file; the public key is written to
  # `<secret>.pub` next to it. Release CI signs with the pair as
  # MINISIGN_SECRET_KEY + MINISIGN_PASSWORD. The password only crosses a pipe.
  # `agenix generate <key path>` does not generate the dependency: rotate the
  # password first.
  mkMinisignKeyPair = mkDependentGenerator {
    name = "minisign-key-pair";
    depLabel = "password";
    depVar = "password";
    inherit rotateCommand;
    withTempDir = true;
    script = {
      pkgs,
      lib,
      file,
      ...
    }: ''
      builtin printf '%s\n%s\n' "$password" "$password" \
        | ${pkgs.minisign}/bin/minisign -G ${lib.optionalString (lib.versionAtLeast pkgs.minisign.version "2.0") "-E "}-p "$tmp/key.pub" -s "$tmp/key" >/dev/null || exit 1
      ${pkgs.coreutils}/bin/install -m 0644 "$tmp/key.pub" \
        ${lib.escapeShellArg (lib.removeSuffix ".age" file + ".pub")} || exit 1
      ${pkgs.coreutils}/bin/cat "$tmp/key" || exit 1
    '';
  };

  # DEPRECATED (Paradigm 2 migration shim): `rs-detritus` is an owned flake and
  # should export its own generator using `secret-manager.lib.mkDependentGenerator`.
  # Kept temporarily behind `includeDeprecated ? true` so existing fleet pins do
  # not break mid-migration.
  mkDetritusTokensInner = mkDependentGenerator {
    name = "detritus-tokens";
    depLabel = "bearer";
    depVar = "bearer";
    inherit rotateCommand;
    script = {
      pkgs,
      lib,
      secret,
      ...
    }: ''
      salt=$(${pkgs.coreutils}/bin/head -c 16 /dev/urandom | ${pkgs.coreutils}/bin/base64 | ${pkgs.coreutils}/bin/tr -d '=') || exit 1
      if [ -z "$salt" ]; then
        echo "detritus-tokens: failed to generate salt" >&2
        exit 1
      fi
      hash=$(builtin printf '%s' "$bearer" | ${pkgs.libargon2}/bin/argon2 "$salt" -id -t 2 -m 16 -p 1 -e) || exit 1
      case "$hash" in
        '$argon2id$'*) ;;
        *)
          echo "detritus-tokens: argon2 produced no PHC hash" >&2
          exit 1
          ;;
      esac
      builtin printf '[[token]]\nid = %s\nsecret = "%s"\nproject = %s\nsource_prefix = %s\n${lib.optionalString (secret.settings.can_purge or false) "can_purge = true\\n"}' \
        ${lib.escapeShellArg (builtins.toJSON secret.settings.id)} "$hash" \
        ${lib.escapeShellArg (builtins.toJSON secret.settings.project)} ${lib.escapeShellArg (builtins.toJSON "${secret.settings.project}/")} || exit 1
    '';
  };

  mkDetritusTokens = args:
    lib.warn "secret-manager: built-in `detritus-tokens` generator is deprecated and will be removed once rs-detritus exports its own generator via secret-manager.lib.mkDependentGenerator; pass `includeDeprecated = false` to mkGenerators to opt out early." (mkDetritusTokensInner args);
in
  {
    strong-passphrase = mkStrongPassphrase 32;
    strong-passphrase-48 = mkStrongPassphrase 48;
    strong-passphrase-64 = mkStrongPassphrase 64;
    cifs-credentials = mkCifsCredentials;
    garage-env = mkGarageEnv;
    ssh-ed25519-pub = mkSshKey "ed25519";
    ssh-rsa-pub = mkSshKey "rsa";
    gpg-key-pair = mkGpgKeyPair;
    minisign-key-pair = mkMinisignKeyPair;
  }
  // lib.optionalAttrs includeDeprecated {
    detritus-tokens = mkDetritusTokens;
  }
