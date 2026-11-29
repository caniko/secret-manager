# Runtime stdin-to-agenix ciphertext import app wrapping `mkAgenixStreamEncryptor`.
#
# Secret bytes cross only stdin -> encryptor -> ciphertext on disk (`0600`), never
# Nix evaluation, argv, temporary plaintext files, or logs.
#
# Callers may pass an already-built `encryptor` (e.g. from `mkAgenixStreamEncryptor`)
# or pass `agenixRekey` + `userFlake` (plus optional node selections) to build one.
# When `secretManager` is provided, the app delegates to `secret-manager import-token`
# with `--encryptor` pre-wired; otherwise it runs a self-contained shell wrapper over
# `agenix-stream-encryptor encrypt`.
{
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

  encryptorBin =
    if builtins.isPath resolvedEncryptor || builtins.isString resolvedEncryptor
    then toString resolvedEncryptor
    else if (resolvedEncryptor.meta.mainProgram or null) != null
    then lib.getExe resolvedEncryptor
    else "${resolvedEncryptor}";

  pkg =
    if secretManager != null
    then
      pkgs.writeShellApplication {
        inherit name;
        text = ''
          exec ${lib.getExe secretManager} import-token --encryptor ${lib.escapeShellArg encryptorBin} "$@"
        '';
      }
    else
      pkgs.writeShellApplication {
        inherit name;
        runtimeInputs = [pkgs.coreutils];
        text = ''
          set -euo pipefail
          umask 077
          ulimit -c 0 2>/dev/null || true

          usage() {
            cat >&2 <<'EOF'
          Usage: import-token --out <PATH> [--rotate] [--raw]

          Reads a secret token from stdin and writes an age-encrypted file using the
          configured agenix master policy. Plaintext never appears in argv, logs, or
          temporary files on disk.

          Options:
            --out PATH   Destination .age ciphertext path (required)
            --rotate     Atomically replace an existing ciphertext file
            --raw        Keep stdin bytes verbatim (default strips one trailing CR/LF)
            -h, --help   Show this help
          EOF
          }

          out=""
          rotate=0
          raw=0

          while [ "$#" -gt 0 ]; do
            case "$1" in
              --out)
                if [ "$#" -lt 2 ]; then
                  echo "import-token: --out requires a path" >&2
                  exit 2
                fi
                out="$2"
                shift 2
                ;;
              --out=*)
                out="''${1#--out=}"
                shift
                ;;
              --rotate)
                rotate=1
                shift
                ;;
              --raw)
                raw=1
                shift
                ;;
              -h|--help)
                usage
                exit 0
                ;;
              --)
                shift
                if [ "$#" -gt 0 ]; then
                  echo "import-token: unexpected positional arguments (pass secrets on stdin, not argv)" >&2
                  exit 2
                fi
                ;;
              *)
                echo "import-token: unknown argument: $1 (pass secrets on stdin, not argv)" >&2
                exit 2
                ;;
            esac
          done

          if [ -z "$out" ]; then
            echo "import-token: --out <PATH> is required" >&2
            usage
            exit 2
          fi

          if [ -L "$out" ]; then
            echo "import-token: refusing to write through symlink $out" >&2
            exit 1
          fi

          if [ "$rotate" -eq 0 ] && [ -e "$out" ]; then
            echo "import-token: $out already exists (pass --rotate to replace it)" >&2
            exit 1
          fi

          if [ "$rotate" -eq 1 ] && [ -e "$out" ] && [ ! -f "$out" ]; then
            echo "import-token: $out is not a regular file" >&2
            exit 1
          fi

          parent=$(dirname -- "$out")
          mkdir -p -- "$parent"

          tmp=$(mktemp "$parent/.import-token.XXXXXX")
          cleanup() {
            rm -f -- "$tmp"
          }
          trap cleanup EXIT
          chmod 0600 "$tmp"

          encryptor=${lib.escapeShellArg encryptorBin}
          if [ -d "$encryptor" ] && [ -x "$encryptor/bin/agenix-stream-encryptor" ]; then
            encryptor="$encryptor/bin/agenix-stream-encryptor"
          fi
          if [ ! -x "$encryptor" ]; then
            echo "import-token: encryptor is not executable: $encryptor" >&2
            exit 1
          fi

          if ! LC_ALL=C IFS= read -r -d "" -n 524289 payload; then
            :
          fi
          if [ "$raw" -eq 0 ]; then
            # Strip at most one trailing LF and optional preceding CR.
            payload="''${payload%$'\n'}"
            payload="''${payload%$'\r'}"
          fi
          bytes=''${#payload}
          if [ "$bytes" -eq 0 ]; then
            echo "import-token: stdin is empty; nothing was written" >&2
            exit 1
          fi
          if [ "$bytes" -gt 524288 ]; then
            echo "import-token: payload exceeds 512 KiB limit; nothing was written" >&2
            exit 1
          fi
          if ! printf '%s' "$payload" | "$encryptor" encrypt > "$tmp" 2>/dev/null; then
            unset payload
            echo "import-token: encryption failed; nothing was written" >&2
            exit 1
          fi
          unset payload

          header=$(head -n 1 "$tmp" || true)
          size=$(wc -c < "$tmp" | tr -d ' ')
          if [ "$header" != "age-encryption.org/v1" ] || [ "$size" -le 64 ]; then
            echo "import-token: encryptor did not produce valid age v1 ciphertext; nothing was written" >&2
            exit 1
          fi

          if [ "$rotate" -eq 0 ]; then
            if [ -e "$out" ] || [ -L "$out" ]; then
              echo "import-token: $out appeared concurrently; refusing to clobber" >&2
              exit 1
            fi
            ln "$tmp" "$out"
            rm -f -- "$tmp"
          else
            if [ -L "$out" ]; then
              echo "import-token: refusing to replace symlink $out" >&2
              exit 1
            fi
            mv -f -- "$tmp" "$out"
          fi

          trap - EXIT
          echo "import-token: encrypted ciphertext written to $out" >&2
        '';
      };
in {
  type = "app";
  program = "${pkg}/bin/${name}";
}
