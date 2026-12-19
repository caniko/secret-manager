# Runtime stdin-to-agenix ciphertext import app wrapping `mkAgenixStreamEncryptor`
# and `secret-manager import-token`.
#
# Delegates to the single byte-safe Rust `secret-manager import-token` command
# so secret bytes (including arbitrary binary / NUL bytes under `--raw`) cross
# only stdin -> zeroized memory -> `agenix-stream-encryptor` -> `0600` ciphertext
# under the shared store write lock, never Nix evaluation, argv, temp files, or logs.
{
  defaultSecretManager ? null,
}: {
  pkgs,
  encryptor ? null,
  agenixRekey ? null,
  userFlake ? null,
  nixosConfigurations ? {},
  homeConfigurations ? {},
  darwinConfigurations ? {},
  nodes ? {},
  collectHomeManagerConfigurations ? true,
  agePackage ? (p: p.rage),
  secretManager ? null,
  name ? "import-token",
}: let
  inherit (pkgs) lib;
  mkAgenixStreamEncryptor = import ./stream-encryptor.nix;

  resolvedEncryptor =
    if encryptor != null
    then encryptor
    else if agenixRekey != null && userFlake != null
    then
      mkAgenixStreamEncryptor {
        inherit
          pkgs
          agenixRekey
          userFlake
          nixosConfigurations
          homeConfigurations
          darwinConfigurations
          nodes
          collectHomeManagerConfigurations
          agePackage
          ;
      }
    else throw "secret-manager.lib.mkTokenImportApp: pass either `encryptor` or both `agenixRekey` and `userFlake`";

  resolvedSecretManager =
    if secretManager != null
    then secretManager
    else if defaultSecretManager != null
    then defaultSecretManager pkgs
    else throw "secret-manager.lib.mkTokenImportApp: pass `secretManager` (or invoke through `secret-manager.lib.mkTokenImportApp`)";

  encryptorBin =
    if builtins.isString resolvedEncryptor
    then resolvedEncryptor
    else if builtins.isPath resolvedEncryptor
    then "${resolvedEncryptor}"
    else if (resolvedEncryptor.meta.mainProgram or null) != null
    then lib.getExe resolvedEncryptor
    else "${resolvedEncryptor}";

  secretManagerBin =
    if (resolvedSecretManager.meta.mainProgram or null) != null
    then lib.getExe resolvedSecretManager
    else "${resolvedSecretManager}/bin/secret-manager";

  pkg = pkgs.writeShellApplication {
    inherit name;
    text = ''
      encryptor=${lib.escapeShellArg encryptorBin}
      if [ -d "$encryptor" ] && [ -x "$encryptor/bin/agenix-stream-encryptor" ]; then
        encryptor="$encryptor/bin/agenix-stream-encryptor"
      fi
      exec ${lib.escapeShellArg secretManagerBin} import-token --encryptor "$encryptor" "$@"
    '';
  };
in {
  type = "app";
  program = "${pkg}/bin/${name}";
}
