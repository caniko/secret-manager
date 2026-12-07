{
  self,
  nixpkgs,
  harbor-rs,
  rust-overlay,
  treefmt-nix,
  git-hooks,
  nix-manager-core,
  nix-pklx,
  plinth,
  ...
}:
nix-manager-core.lib.mkManagerOutputs {
  inherit self nixpkgs harbor-rs rust-overlay treefmt-nix git-hooks;
  crateName = "secret-manager";
  rustEdition = "2024";
  treefmtModule = {pkgs, ...} @ args:
    (import ./treefmt.nix {
      rustfmtPackage =
        (harbor-rs.lib.mkToolchain {
          inherit pkgs;
          toolchainProfile = "nightly";
        }).rustToolchain;
    })
    args;
  srcDir = ../.;
  extraRuntimePackages = pkgs: [
    pkgs.git
    pkgs.rage
    pkgs.gnupg
    pkgs.gh
    pkgs.pkl
  ];
  extraDevShellPackages = pkgs: [pkgs.gnupg pkgs.openssl pkgs.pkl];
  extraOutputs = {
    lib,
    forAllSystems,
    pkgsFor,
    cargoFor,
    ...
  }: let
    module = import ./module.nix;
    collectLib = import ./collect.nix {inherit lib;};
    secretLib = import ./lib.nix {
      inherit lib;
      defaultSecretManager = pkgs: self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    };

    # cargo-binstall archives. The crate is Linux-only (libc PDEATHSIG, /proc
    # cgroup swap checks, logind inhibitors) and uses std::os::unix, so the
    # Windows and Darwin targets are not declared at all.
    binstallReleaseFor = system: let
      pkgs = pkgsFor system;
      cargo = cargoFor system;
    in
      harbor-rs.lib.mkBinstallRelease {
        inherit pkgs system;
        pname = "secret-manager";
        version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).workspace.package.version;
        # The archive needs the binary only: the test suite wants host tooling
        # (git, rage, gnupg) and the GPG fixture crane's filter drops.
        commonArgs = cargo.commonArgs // {doCheck = false;};
        crates.caniko-secret-manager = {cargoToml = ../crates/secret-manager/Cargo.toml;};
        targets = {x86_64-linux = ["x86_64-linux-musl" "aarch64-linux-musl"];};
        # GCC's aarch64 outline atomics call __aarch64_ldadd4_sync from libgcc,
        # which rustc's static musl link line does not include: vendored libdbus
        # then fails to link. Inline libdbus' word-size atomics instead.
        targetArgs.aarch64-linux-musl = {
          CFLAGS_aarch64_unknown_linux_musl = "-mno-outline-atomics";
        };
      };

    rendererCheckFor = pkgs: let
      catalog = {
        with-sync = {
          source.relative = "age/secrets/with-sync.age";
          env = ["WITH_SYNC_TOKEN"];
          marker = "custom-extra";
          sync = {
            target = "with-sync-target";
            name = "WITH_SYNC_TOKEN";
            codebergUser = true;
          };
        };

        env-only = {
          source.relative = "age/secrets/env-only.age";
          env = ["ENV_ONLY_TOKEN"];
        };

        sync-only = {
          source.relative = "age/secrets/sync-only.age";
          sync = {
            __pkl_class = "SyncTarget";
            target = "sync-only-target";
            name = "SYNC_ONLY_TOKEN";
            codebergOrgs = null;
            codebergUser = null;
            codeberg = ["caniko/example"];
            codefloe = ["caniko/codefloe-example"];
            github = ["caniko/github-example"];
            githubEnvironments = [
              {
                __pkl_class = "GithubEnvironment";
                repository = "caniko/github-example";
                environment = "simit-crates-io";
              }
            ];
            kubernetes = [
              {
                __pkl_class = "KubernetesDestination";
                context = "nautilus";
                namespace = "syndb";
                secret = "registry-pull";
                format = "dockerconfigjson";
                key = null;
                registry = null;
                username = "robot";
                fieldManager = null;
              }
            ];
          };
        };
      };

      plain = {
        public-value = {
          source = "age/secrets/public-value.txt";
          value = "not-secret";
          sync = {
            target = "public-value-target";
            name = "PUBLIC_VALUE";
            codeberg = ["caniko/example"];
          };
        };

        unsynced-public.value = "local-only";
      };

      renderedHome = lib.evalModules {
        modules =
          [
            {
              options.renderedSecrets = lib.mkOption {
                type = lib.types.attrsOf lib.types.raw;
                default = {};
              };
            }
          ]
          ++ secretLib.mkHomeEnvSecretModules {
            inherit catalog;
            mkSecret = args: {
              config.renderedSecrets.${args.name} =
                builtins.removeAttrs args ["extraConfig"]
                // {
                  extra = args.extraConfig "/run/example-secret";
                };
            };
            resolveSource = source: source.relative;
            extraConfig = name: entry: path: {
              inherit name path;
              marker = entry.marker or "default";
            };
          };
      };

      renderedSync = secretLib.mkSecretSyncTargets {
        inherit catalog plain;
      };
      runnerFileEnv = secretLib.mkForgejoRunnerFileEnv {
        inherit catalog;
      };

      homeSecrets = renderedHome.config.renderedSecrets;
    in
      assert builtins.attrNames homeSecrets == ["env-only" "with-sync"];
      assert homeSecrets.with-sync.source == "age/secrets/with-sync.age";
      assert homeSecrets.with-sync.targets.home.env == ["WITH_SYNC_TOKEN"];
      assert homeSecrets.with-sync.extra
      == {
        name = "with-sync";
        path = "/run/example-secret";
        marker = "custom-extra";
      };
      assert renderedSync.with-sync-target.secret == "age/secrets/with-sync.age";
      assert renderedSync.with-sync-target.name == "WITH_SYNC_TOKEN";
      assert renderedSync.sync-only-target.secret == "age/secrets/sync-only.age";
      assert renderedSync.sync-only-target.codefloe == ["caniko/codefloe-example"];
      assert renderedSync.sync-only-target.github == ["caniko/github-example"];
      assert renderedSync.sync-only-target.githubEnvironments
      == [
        {
          repository = "caniko/github-example";
          environment = "simit-crates-io";
        }
      ];
      assert renderedSync.sync-only-target.kubernetes
      == [
        {
          context = "nautilus";
          namespace = "syndb";
          secret = "registry-pull";
          format = "dockerconfigjson";
          username = "robot";
        }
      ];
      assert !(renderedSync.sync-only-target ? __pkl_class);
      assert !(renderedSync.sync-only-target ? codebergOrgs);
      assert !(renderedSync.sync-only-target ? codebergUser);
      assert renderedSync.public-value-target.source == "age/secrets/public-value.txt";
      assert !(renderedSync ? env-only);
      assert !(renderedSync ? unsynced-public);
      assert runnerFileEnv.instances == {};
        pkgs.runCommand "secret-manager-catalog-renderers" {} "touch $out";

    # agenix-rekey hands `settings` to the generator, which owns the UID.
    gpgUserIdCheckFor = pkgs: let
      secret = userId:
        (lib.evalModules {
          modules = [
            {
              options.age.secrets = lib.mkOption {
                type = lib.types.attrsOf lib.types.raw;
                default = {};
              };
              options.assertions = lib.mkOption {
                type = lib.types.listOf lib.types.raw;
                default = [];
              };
            }
            (secretLib.mkSecret ({
                name = "bot-gpg-key";
                stack = "system";
                source = "age/secrets/bot-gpg-key.age";
                generator = "gpg-key-pair";
              }
              // lib.optionalAttrs (userId != null) {inherit userId;}))
          ];
        })
        .config
        .age
        .secrets
        .bot-gpg-key;
    in
      assert (secret "bot <bot@example.test>").settings == {userId = "bot <bot@example.test>";};
      assert !(secret null ? settings);
        pkgs.runCommand "secret-manager-gpg-user-id" {} "touch $out";

    # Paradigm 2 helper checks: open/passthrough mkSecret, mkSharedSecret,
    # normalizeGeneratorDeps, mkDependentGenerator, mkRuntimeSecretFile,
    # mkCredentialBinding, and mkTokenImportApp.
    paradigm2HelpersCheckFor = pkgs: let
      evalSecrets = modules:
        (lib.evalModules {
          modules =
            [
              {
                options.age.secrets = lib.mkOption {
                  type = lib.types.attrsOf lib.types.raw;
                  default = {};
                };
                options.assertions = lib.mkOption {
                  type = lib.types.listOf lib.types.raw;
                  default = [];
                };
                options.systemd.tmpfiles.settings = lib.mkOption {
                  type = lib.types.attrsOf lib.types.raw;
                  default = {};
                };
                options.systemd.services = lib.mkOption {
                  type = lib.types.attrsOf lib.types.raw;
                  default = {};
                };
              }
            ]
            ++ modules;
        })
        .config;

      inlineGen = {pkgs, ...}: "${pkgs.coreutils}/bin/echo inline";
      bearerStub = {
        name = "bearer";
        file = "bearer.age";
      };

      evaluated = evalSecrets [
        (secretLib.mkSecret {
          name = "custom-string-gen";
          stack = "system";
          source = "age/secrets/custom.age";
          generator = "owned-flake-tokens";
          dependencies = [bearerStub];
          settings = {
            id = "prod";
            project = "demo";
          };
          intermediary = true;
        })
        (secretLib.mkSecret {
          name = "inline-fn-gen";
          stack = "system";
          source = "age/secrets/inline.age";
          generator = inlineGen;
          settings = {mode = "strict";};
        })
        (secretLib.mkSecret {
          name = "attrset-gen";
          stack = "system";
          source = "age/secrets/attrset.age";
          generator = {
            script = "passphrase";
            tags = ["nightly"];
          };
          length = 48;
          dependencies = {bearer = bearerStub;};
        })
        (secretLib.mkSharedSecret {
          source = "age/secrets/shared-custom.age";
          generator = "owned-shared-gen";
          dependencies = [bearerStub];
          settings = {scope = "fleet";};
          intermediary = false;
          system = {
            name = "shared-custom";
          };
        }).system
      ];

      runtimeDefault = secretLib.mkRuntimeSecretFile {
        name = "nexus-token";
        path = "/run/nexus/token";
        source = "age/secrets/nexus_token.age";
        owner = "nexus";
        group = "nexus";
      };

      runtimeManagedDir = secretLib.mkRuntimeSecretFile {
        name = "nexus-managed";
        path = "/run/secret-manager/nexus/token";
        source = "age/secrets/nexus_token.age";
        owner = "root";
        group = "nexus";
        mode = "0440";
        manageDir = true;
      };

      runtimeNonRootOwnerManagedDir = secretLib.mkRuntimeSecretFile {
        name = "app-managed";
        path = "/run/secret-manager/app/token";
        source = "age/secrets/app_token.age";
        owner = "app";
        group = "app";
        manageDir = true;
      };

      runtimeRootOnlyManagedDir = secretLib.mkRuntimeSecretFile {
        name = "root";
        path = "/run/secret-manager/root/token";
        source = "age/secrets/root_token.age";
        manageDir = true;
      };

      cred = secretLib.mkCredentialBinding {
        name = "tokens.toml";
        path = "/run/agenix/detritus_tokens";
        services = ["detritus" "detritus-worker"];
      };
      credPercent = secretLib.mkCredentialBinding {
        name = "demo";
        path = "/run/demo/token%0";
      };

      # normalizeGeneratorDeps handles list, attrset, and null.
      depA = {
        name = "a";
        file = "a.age";
      };
      depB = {
        name = "b";
        file = "b.age";
      };
      normList = secretLib.normalizeGeneratorDeps [depA depB];
      normAttrs = secretLib.normalizeGeneratorDeps {
        a = depA;
        b = depB;
      };
      normNull = secretLib.normalizeGeneratorDeps null;

      # mkDependentGenerator supports single and multi-dep generators without
      # shell variable collisions (including caller var named `dep_2`).
      fakeDecrypt = pkgs.writeShellScript "fake-dep-decrypt" ''
        echo "$@" >> "$DECRYPT_LOG"
        exec ${pkgs.coreutils}/bin/cat "$@"
      '';
      pairGen = secretLib.mkDependentGenerator {
        name = "example-pair";
        depLabel = "input";
        depVars = ["dep_2" "right"];
        rotateCommand = "example rotate";
        withTempDir = true;
        script = {pkgs, ...}: ''
          test -d "$tmp" || exit 1
          ${pkgs.coreutils}/bin/printf '%s:%s\n' "$dep_2" "$right"
        '';
      };
      pairScript = pkgs.writeText "example-pair" (pairGen {
        inherit pkgs lib;
        deps = {
          a = depA;
          b = depB;
        };
        decrypt = "${fakeDecrypt}";
      });

      # Verify default mkTokenImportApp wires self's secret-manager package, and
      # verify wrapper argument/stdin forwarding (including NUL bytes) in-sandbox
      # where logind/cgroup protection is unavailable.
      rageEncryptor = pkgs.writeShellScript "test-agenix-encryptor" ''
        [ "''${1:-}" = "encrypt" ] || exit 2
        shift
        exec ${pkgs.rage}/bin/rage --encrypt -r "$(cat "$TEST_RECIPIENT_FILE")" "$@"
      '';
      defaultTokenImportApp = secretLib.mkTokenImportApp {
        inherit pkgs;
        encryptor = rageEncryptor;
      };
      stubSecretManager = pkgs.writeShellScriptBin "secret-manager" ''
        printf '%s\n' "$@" > "$ARGS_LOG"
        cat > "$STDIN_CAPTURE"
      '';
      stubTokenImportApp = secretLib.mkTokenImportApp {
        inherit pkgs;
        encryptor = rageEncryptor;
        secretManager = stubSecretManager;
      };
      nonCanonicalPathBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-dot";
          path = "/run/./token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      shellActivePathsBlocked = builtins.all (path:
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          inherit path;
          name = "bad-shell-path";
          source = "age/secrets/bad.age";
        })).success) [
        "/run/secret-manager/demo/token$USER"
        "/run/secret-manager/demo/token`id`"
        "/run/secret-manager/demo dir/token"
        "/run/secret-manager/demo/token\"quoted\""
        "/run/secret-manager/demo/token'quoted'"
      ];
      rejectsRuntimeSecret = overrides:
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile ({
            name = "bad-runtime-secret";
            path = "/run/secret-manager/demo/token";
            source = "age/secrets/bad.age";
            dirGroup = "root";
          }
          // overrides))).success;
      directoryTargetsBlocked = builtins.all (path: rejectsRuntimeSecret {inherit path;}) [
        "/run"
        "/var/run"
        "/tmp"
        "/run/secret-manager"
        "/run/secret-manager/onlydir"
        "/var/run/secret-manager"
        "/var/run/secret-manager/work"
      ];
      unsafeAccountsBlocked = builtins.all (
        field: builtins.all (value: rejectsRuntimeSecret {${field} = value;}) ["$USER" "-R"]
      ) ["owner" "group" "dirGroup"];
      unsafeSecretNamesBlocked = builtins.all (secretName: rejectsRuntimeSecret {inherit secretName;}) [
        "token$USER"
        "token`id`"
        "token\"quoted\""
        "token;id"
        "token/path"
        "-token"
        ""
        "."
        ".."
        (lib.concatStrings (lib.replicate 256 "a"))
      ];
      unsafeTmpfilesNamesBlocked = builtins.all (tmpfilesName:
        rejectsRuntimeSecret {
          inherit tmpfilesName;
          manageDir = true;
        }) ["../escape" "a/b" "-tmpfiles" "" "." ".." (lib.concatStrings (lib.replicate 256 "a"))];
      sharedRootBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-root";
          path = "/run/token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      groupWritableDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-group-write";
          path = "/run/secret-manager/app/token";
          source = "age/secrets/bad.age";
          owner = "app";
          group = "app";
          dirMode = "0770";
          manageDir = true;
        })).success;
      worldWritableDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-world-write";
          path = "/run/secret-manager/app/token";
          source = "age/secrets/bad.age";
          owner = "app";
          group = "app";
          dirMode = "0752";
          manageDir = true;
        })).success;
      untraversableOwnerBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-untraversable";
          path = "/run/secret-manager/app/token";
          source = "age/secrets/bad.age";
          owner = "app";
          manageDir = true;
        })).success;
      nonRuntimeManagedDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-home";
          path = "/home/app/token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      sharedRuntimeManagedDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-dbus";
          path = "/run/dbus/token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      tmpfilesSpecialCharDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-specifier";
          path = "/run/secret-manager/%t/token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      tmpfilesGlobDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-glob";
          path = "/run/secret-manager/*/token";
          source = "age/secrets/bad.age";
          manageDir = true;
        })).success;
      nullGroupManagedDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-null-group";
          path = "/run/secret-manager/app/token";
          source = "age/secrets/bad.age";
          owner = "app";
          group = null;
          manageDir = true;
        })).success;
      credStoreRootBlocked =
        !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = "bad-store-root";
          path = builtins.storeDir;
        })).success;
      credContextBlocked = let
        fixture = builtins.toFile "secret-manager-credential-context-fixture" "";
        ctx = builtins.getContext fixture;
        path = builtins.appendContext "/run/demo/token" ctx;
        name = builtins.appendContext "bad-context" ctx;
      in
        assert builtins.hasContext path && builtins.hasContext name;
          !(builtins.tryEval (secretLib.mkCredentialBinding {
            name = "bad-context";
            inherit path;
          })).success
          && !(builtins.tryEval (secretLib.mkCredentialBinding {
            inherit name;
            path = "/run/demo/token";
          })).success;
      credDotNameBlocked =
        !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = "..";
          path = "/run/agenix/detritus_tokens";
        })).success;
      credLongNameBlocked =
        !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = lib.concatStrings (builtins.genList (_: "a") 256);
          path = "/run/agenix/detritus_tokens";
        })).success;
      credUnsafeUnitCharsBlocked =
        !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = "bad-nl";
          path = "/run/demo/token\n# suffix";
        })).success
        && !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = "bad-space";
          path = "/run/demo/token ";
        })).success
        && !(builtins.tryEval (secretLib.mkCredentialBinding {
          name = "bad-backslash";
          path = "/run/demo/token\\";
        })).success;
      nullScriptGenBlocked =
        !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
            name = "bad-null-script";
            path = "/run/app/token";
            source = "age/secrets/bad.age";
            generator = {script = null;};
          }).module {config = {};}).age.secrets.bad-null-script.generator.script).success;
      agenixDirBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-agenix-dir";
          path = "/run/agenix/token";
          source = "age/secrets/bad.age";
        })).success;
      agenixMountPointBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-agenix-mount";
          path = "/run/agenix.d/1/token";
          source = "age/secrets/bad.age";
        })).success;
      customAgenixDirBlocked =
        !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-custom-agenix-dir";
              path = "/var/run/custom-agenix/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age = {
                secretsDir = "/var/run//custom-agenix/.";
                secretsMountPoint = "/var/run/custom-agenix.d";
              };
            }).age.secrets.bad-custom-agenix-dir.path).success;
      customAgenixMountPointBlocked =
        !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-custom-agenix-mount";
              path = "/run/custom-agenix.d/1/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age = {
                secretsDir = "/var/run/custom-agenix";
                secretsMountPoint = "/var/run/custom-agenix.d";
              };
            }).age.secrets.bad-custom-agenix-mount.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-tmp-agenix-mount";
              path = "/run/secret-manager/nexus/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsMountPoint = "/run/secret-manager/nexus/token.tmp";
            }).age.secrets.bad-tmp-agenix-mount.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-tmp-descendant-mount";
              path = "/run/secret-manager/nexus/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsMountPoint = "/run/secret-manager/nexus/token.tmp/sub";
            }).age.secrets.bad-tmp-descendant-mount.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-tmp-agenix-dir";
              path = "/run/secret-manager/nexus/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsDir = "/run/secret-manager/nexus/token.tmp";
            }).age.secrets.bad-tmp-agenix-dir.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-path-descendant-mount";
              path = "/run/secret-manager/nexus/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsMountPoint = "/run/secret-manager/nexus/token/sub";
            }).age.secrets.bad-path-descendant-mount.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-var-lock-alias-mount";
              path = "/run/lock/private/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsMountPoint = "/var/lock/private/token.tmp/sub";
            }).age.secrets.bad-var-lock-alias-mount.path).success;
      varRunAgenixAliasBlocked =
        !(builtins.tryEval (secretLib.mkRuntimeSecretFile {
          name = "bad-var-run-agenix";
          path = "/var/run/agenix/token";
          source = "age/secrets/bad.age";
        })).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-var-run-custom";
              path = "/run/custom-agenix/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsDir = "/var/run/custom-agenix";
            }).age.secrets.bad-var-run-custom.path).success
        && !(builtins.tryEval
          ((secretLib.mkRuntimeSecretFile {
              name = "bad-dotdot-mount";
              path = "/dev/shm/agenix.d/1/token";
              source = "age/secrets/bad.age";
            }).module {
              config.age.secretsMountPoint = "/var/run/../dev/shm/agenix.d";
            }).age.secrets.bad-dotdot-mount.path).success;
      runtimeDefaultEval = runtimeDefault.module {config = {};};
      evalRuntimePreflight = {
        sysusers,
        runtime ? runtimeDefault,
        ageEnable ? true,
        secretEnable ? true,
      }:
        (import (pkgs.path + "/nixos/lib/eval-config.nix") {
          inherit pkgs;
          system = null;
          modules = [
            runtime.module
            ({config, ...}: {
              options.age = {
                enable = lib.mkOption {
                  type = lib.types.bool;
                  default = ageEnable;
                };
                secrets = lib.mkOption {
                  type = lib.types.attrsOf (lib.types.submodule {
                    freeformType = lib.types.attrsOf lib.types.anything;
                    options.enable = lib.mkOption {
                      type = lib.types.bool;
                      default = true;
                    };
                  });
                };
              };
              config = {
                age.secrets.${runtime.secretName}.enable = secretEnable;
                systemd.sysusers.enable = sysusers;
                system.activationScripts = lib.mkIf (ageEnable && secretEnable && !sysusers) {
                  agenixInstall = {
                    deps = ["specialfs"];
                    text = "true";
                  };
                };
                systemd.services = lib.mkIf (ageEnable && secretEnable && sysusers) {
                  agenix-install-secrets.preStart = "echo existing-pre-start";
                };
              };
            })
          ];
        }).config;
      activationPreflight = (evalRuntimePreflight {sysusers = false;}).system.activationScripts;
      servicePreStart = (evalRuntimePreflight {sysusers = true;}).systemd.services.agenix-install-secrets.preStart;
      disabledSecretClassic =
        (evalRuntimePreflight {
          sysusers = false;
          secretEnable = false;
        }).system.activationScripts;
      disabledSecretSysusers =
        (evalRuntimePreflight {
          sysusers = true;
          secretEnable = false;
        }).systemd.services;
      disabledAgeClassic =
        (evalRuntimePreflight {
          sysusers = false;
          ageEnable = false;
        }).system.activationScripts;
      disabledAgeSysusers =
        (evalRuntimePreflight {
          sysusers = true;
          ageEnable = false;
        }).systemd.services;
      preflightName = "secret-manager-preflight-nexus-token";
      directoryTest = ''[ -d "/run/nexus/token" ]'';
      defaultPreflight = activationPreflight.${preflightName}.text;
      managedActivation =
        (evalRuntimePreflight {
          sysusers = false;
          runtime = runtimeManagedDir;
        }).system.activationScripts;
      managedService =
        (evalRuntimePreflight {
          sysusers = true;
          runtime = runtimeManagedDir;
        }).systemd.services.agenix-install-secrets.preStart;
      managedPreflightName = "secret-manager-preflight-${runtimeManagedDir.secretName}";
      managedPreflight = managedActivation.${managedPreflightName}.text;
      hasTmpCheck = runtime:
        lib.hasInfix ''[ -d "${runtime.path}.tmp" ] || [ -L "${runtime.path}.tmp" ]'';
      sandboxPreflight = name: script:
        pkgs.writeText name (builtins.replaceStrings ["/run/"] ["./run/"] script);
      runtimeManagedDirEval = runtimeManagedDir.module {config = {};};
      runtimeNonRootOwnerManagedDirEval = runtimeNonRootOwnerManagedDir.module {config = {};};
      runtimeRootOnlyManagedDirEval = runtimeRootOnlyManagedDir.module {config = {};};
      evalTmpCollision = {
        otherPath,
        helperPath ? "/run/secret-manager/nexus/token",
        otherEnable ? true,
        otherIsHelper ? true,
        otherSymlink ? true,
      }: let
        secretA = secretLib.mkRuntimeSecretFile {
          name = "collision-a";
          path = otherPath;
          source = "age/secrets/a.age";
        };
        secretB = secretLib.mkRuntimeSecretFile {
          name = "collision-b";
          path = helperPath;
          source = "age/secrets/b.age";
        };
      in
        (lib.evalModules {
          modules =
            lib.optional otherIsHelper secretA.module
            ++ [
              secretB.module
              ({lib, ...}: {
                options = {
                  assertions = lib.mkOption {
                    type = lib.types.listOf lib.types.anything;
                    default = [];
                  };
                  system.activationScripts = lib.mkOption {
                    type = lib.types.attrsOf lib.types.anything;
                    default = {};
                  };
                  systemd = lib.mkOption {
                    type = lib.types.attrsOf lib.types.anything;
                    default = {};
                  };
                  age = {
                    enable = lib.mkOption {
                      type = lib.types.bool;
                      default = true;
                    };
                    secrets = lib.mkOption {
                      type = lib.types.attrsOf (lib.types.submodule {
                        freeformType = lib.types.attrsOf lib.types.anything;
                        options.enable = lib.mkOption {
                          type = lib.types.bool;
                          default = true;
                        };
                      });
                    };
                  };
                };
                config.age.secrets.collision-a =
                  {enable = otherEnable;}
                  // lib.optionalAttrs (!otherIsHelper) {
                    path = otherPath;
                    symlink = otherSymlink;
                  };
              })
            ];
        }).config.assertions;
      collisionAssertions = args:
        builtins.filter (a: lib.hasInfix "collides with enabled agenix secret" a.message) (evalTmpCollision args);
      tmpCollisionDetected =
        !(builtins.all (a: a.assertion) (collisionAssertions {otherPath = "/run/secret-manager/nexus/token.tmp";}))
        && !(builtins.all (a: a.assertion) (collisionAssertions {otherPath = "/var/run/secret-manager/nexus/token.tmp";}))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/token.tmp";
          otherEnable = false;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/sub/../token.tmp";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/sub/../token.tmp";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/token.tmp";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/secret-manager/nexus/token.tmp";
          otherPath = "/run/secret-manager/nexus/token";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/secret-manager/nexus/token.tmp";
          otherPath = "/run/secret-manager/nexus/token";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/token.tmp/other";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/token.tmp/other";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/token/other";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/secret-manager/nexus/token.tmp/sub";
          otherPath = "/run/secret-manager/nexus/token";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/secret-manager/nexus/token.tmp/sub";
          otherPath = "/run/secret-manager/nexus/token";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/lock/private/token";
          otherPath = "/var/lock/private/token.tmp";
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/var/lock.tmp";
          otherPath = "/var/lock";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/run/lock.tmp";
          otherPath = "/var/lock";
          otherIsHelper = false;
          otherSymlink = false;
        }))
        && !(builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/var/lock";
          otherPath = "/var/lock.tmp";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          helperPath = "/var/lock";
          otherPath = "/run/lock.tmp";
          otherIsHelper = false;
          otherSymlink = true;
        }))
        && (builtins.all (a: a.assertion) (collisionAssertions {
          otherPath = "/run/secret-manager/nexus/other";
          otherIsHelper = false;
          otherSymlink = false;
        }));
    in
      assert evaluated.age.secrets.custom-string-gen.generator
      == {
        script = "owned-flake-tokens";
        dependencies = [bearerStub];
      };
      assert evaluated.age.secrets.custom-string-gen.settings
      == {
        id = "prod";
        project = "demo";
      };
      assert evaluated.age.secrets.custom-string-gen.intermediary == true;
      assert builtins.isFunction evaluated.age.secrets.inline-fn-gen.generator.script;
      assert evaluated.age.secrets.inline-fn-gen.settings == {mode = "strict";};
      assert evaluated.age.secrets.attrset-gen.generator
      == {
        script = "strong-passphrase-48";
        tags = ["nightly"];
        dependencies = {bearer = bearerStub;};
      };
      assert evaluated.age.secrets.shared-custom.generator
      == {
        script = "owned-shared-gen";
        dependencies = [bearerStub];
      };
      assert evaluated.age.secrets.shared-custom.settings == {scope = "fleet";};
      assert evaluated.age.secrets.shared-custom.intermediary == false;
      assert runtimeDefault.path == "/run/nexus/token";
      assert runtimeDefault.dir == "/run/nexus";
      assert runtimeDefaultEval.age.secrets.nexus-token.path == "/run/nexus/token";
      assert runtimeDefaultEval.age.secrets.nexus-token.symlink == false;
      assert runtimeDefaultEval.age.secrets.nexus-token.mode == "0400";
      assert runtimeDefaultEval.age.secrets.nexus-token.owner == "nexus";
      assert !(runtimeDefaultEval.systemd ? tmpfiles);
      assert activationPreflight.${preflightName}.deps == ["specialfs"];
      assert builtins.elem preflightName activationPreflight.agenixInstall.deps;
      assert builtins.elem "specialfs" activationPreflight.agenixInstall.deps;
      assert lib.hasInfix directoryTest defaultPreflight;
      assert lib.hasPrefix defaultPreflight servicePreStart;
      assert lib.hasInfix "echo existing-pre-start" servicePreStart;
      assert builtins.elem managedPreflightName managedActivation.agenixInstall.deps;
      assert lib.hasPrefix managedPreflight managedService;
      assert lib.hasInfix ''secret_manager_ensure_dir "/run/secret-manager" 0711'' managedPreflight;
      assert lib.hasInfix ''secret_manager_ensure_dir "${runtimeManagedDir.dir}" 0700'' managedPreflight;
      assert hasTmpCheck runtimeDefault defaultPreflight;
      assert hasTmpCheck runtimeManagedDir managedPreflight;
      assert !(disabledSecretClassic ? ${preflightName});
      assert !(disabledSecretClassic ? agenixInstall);
      assert !(disabledSecretSysusers ? agenix-install-secrets);
      assert !(disabledAgeClassic ? ${preflightName});
      assert !(disabledAgeClassic ? agenixInstall);
      assert !(disabledAgeSysusers ? agenix-install-secrets);
      assert tmpCollisionDetected;
      assert runtimeManagedDirEval.systemd.tmpfiles.settings."10-secret-manager-nexus-managed"."/run/secret-manager/nexus".d
      == {
        mode = "0710";
        user = "root";
        group = "nexus";
      };
      assert runtimeNonRootOwnerManagedDirEval.systemd.tmpfiles.settings."10-secret-manager-app-managed"."/run/secret-manager/app".d
      == {
        mode = "0710";
        user = "root";
        group = "app";
      };
      assert runtimeNonRootOwnerManagedDirEval.age.secrets.app-managed.owner == "app";
      assert runtimeRootOnlyManagedDirEval.systemd.tmpfiles.settings."10-secret-manager-root"."/run/secret-manager/root".d
      == {
        mode = "0700";
        user = "root";
        group = "root";
      };
      assert runtimeRootOnlyManagedDirEval.systemd.tmpfiles.settings."10-secret-manager-root"."/run/secret-manager".d.content
      == {
        mode = "0711";
        user = "root";
        group = "root";
      };
      assert nonCanonicalPathBlocked;
      assert shellActivePathsBlocked;
      assert directoryTargetsBlocked;
      assert unsafeAccountsBlocked;
      assert unsafeSecretNamesBlocked;
      assert unsafeTmpfilesNamesBlocked;
      assert sharedRootBlocked;
      assert groupWritableDirBlocked;
      assert worldWritableDirBlocked;
      assert untraversableOwnerBlocked;
      assert nonRuntimeManagedDirBlocked;
      assert sharedRuntimeManagedDirBlocked;
      assert tmpfilesSpecialCharDirBlocked;
      assert tmpfilesGlobDirBlocked;
      assert nullGroupManagedDirBlocked;
      assert credStoreRootBlocked;
      assert credContextBlocked;
      assert credDotNameBlocked;
      assert credLongNameBlocked;
      assert credUnsafeUnitCharsBlocked;
      assert credPercent.sourcePath == "/run/demo/token%0";
      assert credPercent.loadCredential == "demo:/run/demo/token%%0";
      assert credPercent.serviceConfig.LoadCredential == ["demo:/run/demo/token%%0"];
      assert nullScriptGenBlocked;
      assert agenixDirBlocked;
      assert agenixMountPointBlocked;
      assert customAgenixDirBlocked;
      assert customAgenixMountPointBlocked;
      assert varRunAgenixAliasBlocked;
      assert cred.loadCredential == "tokens.toml:/run/agenix/detritus_tokens";
      assert cred.unitPath == "%d/tokens.toml";
      assert cred.runtimePath == "\${CREDENTIALS_DIRECTORY}/tokens.toml";
      assert cred.serviceConfig.LoadCredential == ["tokens.toml:/run/agenix/detritus_tokens"];
      assert cred.config.systemd.services.detritus.serviceConfig.LoadCredential == ["tokens.toml:/run/agenix/detritus_tokens"];
      assert cred.config.systemd.services.detritus-worker.serviceConfig.LoadCredential == ["tokens.toml:/run/agenix/detritus_tokens"];
      assert normList == [depA depB];
      assert normAttrs == [depA depB];
      assert normNull == [];
      assert defaultTokenImportApp.type == "app";
      assert stubTokenImportApp.type == "app";
        pkgs.runCommand "secret-manager-paradigm2-helpers" {} ''
           # Only emulate ownership; stat still reads each sandbox path's real mode.
           stat() {
             metadata=$(command stat "$@") || return 1
             case "$metadata" in
               "$(id -u) "*) printf '%s %s\n' "''${test_uid:-0}" "''${metadata#* }" ;;
               *) printf '%s\n' "$metadata" ;;
             esac
           }
           export -f stat
           managed() {
             ${lib.getExe pkgs.bash} --posix ${sandboxPreflight "managed-preflight" managedPreflight}
           }
           unmanaged() {
             ${lib.getExe pkgs.bash} --posix ${sandboxPreflight "unmanaged-preflight" defaultPreflight}
           }
           refuses() {
             if "$2" 2>preflight.err; then
               echo "$2 preflight unexpectedly accepted $1" >&2
               exit 1
             fi
             grep -qF "$1" preflight.err
           }

           mkdir run
           ln -s missing run/secret-manager
           refuses './run/secret-manager:' managed
           rm run/secret-manager
           managed
           test "$(command stat -c %a run/secret-manager)" = 711
           serviceDir=run/secret-manager/nexus
           test "$(command stat -c %a "$serviceDir")" = 700
           chmod 0710 "$serviceDir"
           managed
           test "$(command stat -c %a "$serviceDir")" = 710
           for mode in 0770 0702; do
             chmod "$mode" "$serviceDir"
             refuses "$serviceDir: must be root-owned" managed
           done
           chmod 0710 "$serviceDir"
           test_uid=1000 refuses './run/secret-manager: must be root-owned' managed
           rmdir "$serviceDir"
           touch "$serviceDir"
           refuses "$serviceDir: symlink or not a directory" managed
           rm "$serviceDir"
           ln -s .. "$serviceDir"
           refuses "$serviceDir: symlink or not a directory" managed
           rm "$serviceDir"
           managed

           mkdir run/nexus
           for kind in managed unmanaged; do
             if [ "$kind" = managed ]; then
               target="$serviceDir/token"
             else
               target=run/nexus/token
             fi
             "$kind"
             mkdir "$target"
             refuses "existing directory ./$target" "$kind"
             rmdir "$target"
             mkdir "$target.tmp"
             refuses "temporary secret path ./$target.tmp" "$kind"
             rmdir "$target.tmp"
             ln -s missing "$target.tmp"
             refuses "temporary secret path ./$target.tmp" "$kind"
             rm "$target.tmp"
             touch "$target.tmp"
             "$kind"
           done

          export DECRYPT_LOG="$PWD/decrypt.log"
          # mkDependentGenerator multi-dep checks (including `dep_2` var name)
          rm -f a.age b.age
          if ${lib.getExe pkgs.bash} ${pairScript} </dev/null 2>err; then
            echo "mkDependentGenerator: succeeded with missing dependency" >&2
            exit 1
          fi
          grep -qF 'run `example rotate` on it first' err
          printf '%s' 'alpha' > a.age
          : > b.age
          if ${lib.getExe pkgs.bash} ${pairScript} </dev/null 2>err; then
            echo "mkDependentGenerator: succeeded with empty dependency" >&2
            exit 1
          fi
          printf '%s' 'beta' > b.age
          : > "$DECRYPT_LOG"
          combined=$(${lib.getExe pkgs.bash} ${pairScript} </dev/null)
          [ "$combined" = "alpha:beta" ]
          [ "$(wc -l < "$DECRYPT_LOG")" = "2" ]

          # Verify default app builds and references secret-manager import-token
          test -x ${defaultTokenImportApp.program}
          grep -qF 'import-token --encryptor' ${defaultTokenImportApp.program}

          # Verify mkTokenImportApp forwards encryptor, args, and raw NUL-containing stdin untouched
          export ARGS_LOG="$PWD/args.log"
          export STDIN_CAPTURE="$PWD/stdin.raw"
          printf 'left\0right\n' > raw.in
          ${stubTokenImportApp.program} --out sub/token.age --rotate --raw < raw.in
          cmp -s raw.in "$STDIN_CAPTURE"
          grep -qx 'import-token' "$ARGS_LOG"
          grep -qx -- '--encryptor' "$ARGS_LOG"
          grep -qx -- '${rageEncryptor}' "$ARGS_LOG"
          grep -qx -- '--out' "$ARGS_LOG"
          grep -qx -- 'sub/token.age' "$ARGS_LOG"
          grep -qx -- '--rotate' "$ARGS_LOG"
          grep -qx -- '--raw' "$ARGS_LOG"

          touch "$out"
        '';

    runnerFileEnvCheckFor = pkgs: let
      rendered = secretLib.mkForgejoRunnerFileEnv {
        catalog = {
          copr-token = {
            source.relative = "age/secrets/modules/repos/coppr/token.age";
            runnerFileEnv = [
              {
                env = "COPR_TOKEN_FILE";
                instances = ["nixTrusted"];
              }
            ];
          };
        };
      };
      instance = rendered.instances.nixTrusted;
    in
      assert rendered.config.age.secrets.forgejo-runner-file-env-nixTrusted-copr-token.rekeyFile
      == "age/secrets/modules/repos/coppr/token.age";
      assert rendered.config.systemd.tmpfiles.settings."10-secret-manager-forgejo-runner-file-env"."/run/secret-manager/forgejo-runner/nixTrusted/copr-token"."C+".argument
      == "/run/agenix/forgejo-runner-file-env-nixTrusted-copr-token";
      assert builtins.elem "-v /run/secret-manager/forgejo-runner/nixTrusted:/run/secret-manager/forgejo-runner/nixTrusted:ro" instance.containerOptions;
      assert builtins.elem "-e COPR_TOKEN_FILE=/run/secret-manager/forgejo-runner/nixTrusted/copr-token" instance.containerOptions;
      assert instance.validVolumes == ["/run/secret-manager/forgejo-runner/nixTrusted"];
        pkgs.runCommand "secret-manager-runner-file-env-renderer" {} "touch $out";

    generatorChecksFor = pkgs: let
      generators = secretLib.mkGenerators {rotateCommand = "example rotate";};
      nonDeprecatedGenerators = secretLib.mkGenerators {
        rotateCommand = "example rotate";
        includeDeprecated = false;
      };
      passphrasePkg = pkgs.callPackage ./passphrase-package.nix {
        passphraseSource = ../crates/secret-manager/src/passphrase.rs;
      };
      script = name: pkgs.writeText name (generators.${name} {inherit pkgs;});
      fakeDecrypt = pkgs.writeShellScript "fake-decrypt" ''
        echo "$@" >> "$DECRYPT_LOG"
        exec ${pkgs.coreutils}/bin/cat "$@"
      '';
      # The password dependency is a plaintext file and `decrypt` is `cat`.
      password = {
        name = "password";
        host = "nixos:check";
        file = "password";
      };
      minisignWith = deps:
        generators.minisign-key-pair {
          inherit pkgs lib deps;
          file = "key.age";
          decrypt = "${pkgs.coreutils}/bin/cat";
        };
      minisignScript = minisignWith [password];
      minisign = pkgs.writeText "minisign-key-pair" minisignScript;
      cifs = pkgs.writeText "cifs-credentials" (generators.cifs-credentials {
        inherit pkgs lib;
        secret.settings.username = "backup";
      });
      garageDefault = pkgs.writeText "garage-env" (generators.garage-env {
        inherit pkgs lib;
      });
      garageWithMetrics = pkgs.writeText "garage-env-metrics" (generators.garage-env {
        inherit pkgs lib;
        secret.settings.includeMetricsToken = true;
      });
      bearer = {
        name = "bearer";
        host = "nixos:check";
        file = "bearer";
      };
      detritusWith = deps: settings:
        generators.detritus-tokens {
          inherit pkgs lib deps;
          decrypt = "${fakeDecrypt}";
          secret.settings =
            {
              id = "regicide-prod";
              project = "regicide";
            }
            // settings;
        };
      detritusTokens = settings: pkgs.writeText "detritus-tokens" (detritusWith [bearer] settings);
      # A public half that cannot be written must fail before the private key
      # is emitted.
      unwritable = name:
        pkgs.writeText name (generators.${name} {
          inherit pkgs lib name;
          file = "missing/key.age";
        });
    in
      assert minisignWith {inherit password;} == minisignScript;
      assert detritusWith {inherit bearer;} {} == detritusWith [bearer] {};
      assert !(nonDeprecatedGenerators ? detritus-tokens);
      assert nonDeprecatedGenerators ? garage-env;
      assert nonDeprecatedGenerators ? cifs-credentials; {
        generator-minisign = pkgs.runCommand "secret-manager-generator-minisign" {nativeBuildInputs = [pkgs.minisign];} ''
          # Run like agenix does: inside a command substitution, where `set -e`
          # is not in force, so the generator must fail on its own.
          generate() { key=$(${lib.getExe pkgs.bash} ${minisign} </dev/null); }
          for broken in missing empty; do
            rm -f password key.pub
            if [ "$broken" = empty ]; then : > password; fi
            if generate 2>err; then
              echo "minisign-key-pair: succeeded with a $broken password secret" >&2
              exit 1
            fi
            if [ -e key.pub ]; then
              echo "minisign-key-pair: wrote key.pub with a $broken password secret" >&2
              exit 1
            fi
            if [ "$broken" = missing ]; then grep -qF 'run `example rotate` on it first' err; fi
          done
          printf '%s' 'correct-Horse.battery9' > password
          generate
          printf '%s\n' "$key" > key
          grep -q '^untrusted comment: minisign encrypted secret key' key
          echo payload > message
          printf '%s\n' 'correct-Horse.battery9' | minisign -S -s key -m message -x message.minisig
          minisign -V -p key.pub -m message -x message.minisig
          if printf 'wrong\n' | minisign -S -s key -m message -x wrong.minisig; then
            echo 'minisign-key-pair: key signed with the wrong password' >&2
            exit 1
          fi
          touch "$out"
        '';
        generator-cifs-credentials = pkgs.runCommand "secret-manager-generator-cifs-credentials" {} ''
          creds=$(${lib.getExe pkgs.bash} ${cifs} </dev/null)
          ${lib.getExe pkgs.python3} - "$creds" <<'PY'
          import string, sys
          lines = sys.argv[1].splitlines()
          assert len(lines) == 2, f"expected 2 lines, got {len(lines)}"
          assert lines[0] == "username=backup", f"unexpected username line: {lines[0]!r}"
          assert lines[1].startswith("password="), f"unexpected password line: {lines[1]!r}"
          pw = lines[1].removeprefix("password=")
          symbols = "@%_+=.,:/?-"
          alphabet = set(string.ascii_letters + string.digits + symbols)
          assert len(pw) == 48, f"expected 48-char password, got {len(pw)}"
          assert set(pw) <= alphabet, "unsafe character in cifs password"
          for cat in (string.ascii_lowercase, string.ascii_uppercase, string.digits, symbols):
              assert set(pw) & set(cat), "missing character class in cifs password"
          PY
          # Failing or empty passphrase generator must fail and emit nothing.
          for replacement in ${pkgs.coreutils}/bin/false ${pkgs.coreutils}/bin/true; do
            broken=$(mktemp)
            sed "s|${lib.getExe passphrasePkg}|$replacement|g" ${cifs} > "$broken"
            if out_bad=$(${lib.getExe pkgs.bash} "$broken" </dev/null 2>/dev/null); then
              echo "cifs-credentials: succeeded when passphrase generator was $replacement" >&2
              exit 1
            fi
            test -z "$out_bad"
            rm -f "$broken"
          done
          touch "$out"
        '';
        generator-detritus-tokens = pkgs.runCommand "secret-manager-generator-detritus-tokens" {nativeBuildInputs = [pkgs.libargon2];} ''
          generate() { tokens=$(${lib.getExe pkgs.bash} "''${1:-${detritusTokens {}}}" </dev/null); }
          export DECRYPT_LOG="$PWD/decrypt.log"
          for broken in missing empty; do
            rm -f bearer
            if [ "$broken" = empty ]; then : > bearer; fi
            if generate 2>err; then
              echo "detritus-tokens: succeeded with a $broken bearer secret" >&2
              exit 1
            fi
            if [ "$broken" = missing ]; then grep -qF 'run `example rotate` on it first' err; fi
          done
          printf '%s' 'correct-Horse.battery9' > bearer
          : > "$DECRYPT_LOG"
          generate
          if [ "$(wc -l < "$DECRYPT_LOG")" != 1 ]; then
            echo "detritus-tokens: expected exactly one decrypt, got:" >&2
            cat "$DECRYPT_LOG" >&2
            exit 1
          fi
          printf '%s\n' "$tokens" > tokens.toml
          grep -qx '\[\[token\]\]' tokens.toml
          grep -qx 'id = "regicide-prod"' tokens.toml
          grep -qx 'project = "regicide"' tokens.toml
          grep -qx 'source_prefix = "regicide/"' tokens.toml
          if grep -q 'correct-Horse' tokens.toml; then
            echo 'detritus-tokens: plaintext bearer leaked into tokens.toml' >&2
            exit 1
          fi
          # Recompute the PHC hash from its own salt: it must verify the bearer
          # and reject another one. The 22-byte salt encodes to 30 unpadded chars.
          hash=$(sed -n 's/^secret = "\(.*\)"$/\1/p' tokens.toml)
          salt=$(printf '%s==' "$(printf '%s' "$hash" | cut -d'$' -f5)" | base64 -d)
          [ "$(printf '%s' 'correct-Horse.battery9' | argon2 "$salt" -id -t 2 -m 16 -p 1 -e)" = "$hash" ]
          [ "$(printf '%s' 'wrong' | argon2 "$salt" -id -t 2 -m 16 -p 1 -e)" != "$hash" ]
          if grep -q '^can_purge' tokens.toml; then exit 1; fi
          generate ${detritusTokens {can_purge = false;}}
          if grep -q '^can_purge' <<< "$tokens"; then exit 1; fi
          generate ${detritusTokens {can_purge = true;}}
          grep -qx 'can_purge = true' <<< "$tokens"
          touch "$out"
        '';
        generator-public-key-write = pkgs.runCommand "secret-manager-generator-public-key-write" {} ''
          for script in ${unwritable "ssh-ed25519-pub"} ${unwritable "gpg-key-pair"}; do
            if key=$(${lib.getExe pkgs.bash} "$script" </dev/null); then
              echo "$script: succeeded without writing its public key" >&2
              exit 1
            fi
            test -z "$key"
          done
          touch "$out"
        '';
        generator-garage-env = pkgs.runCommand "secret-manager-generator-garage-env" {} ''
          env_default=$(${lib.getExe pkgs.bash} ${garageDefault} </dev/null)
          env_metrics=$(${lib.getExe pkgs.bash} ${garageWithMetrics} </dev/null)
          ${lib.getExe pkgs.python3} - "$env_default" "$env_metrics" <<'PY'
          import re, sys

          def parse(raw, expected_keys):
              lines = raw.splitlines()
              assert len(lines) == len(expected_keys), f"expected {len(expected_keys)} lines, got {len(lines)}"
              values = {}
              for line, key in zip(lines, expected_keys):
                  prefix = f"{key}="
                  assert line.startswith(prefix), f"unexpected line: {line!r}"
                  val = line.removeprefix(prefix)
                  assert re.fullmatch(r"[0-9a-f]{64}", val), f"{key} is not 64 lowercase hex chars"
                  values[key] = val
              assert len(set(values.values())) == len(expected_keys), "duplicate secret values generated"

          parse(sys.argv[1], ["GARAGE_RPC_SECRET", "GARAGE_ADMIN_TOKEN"])
          parse(sys.argv[2], ["GARAGE_RPC_SECRET", "GARAGE_ADMIN_TOKEN", "GARAGE_METRICS_TOKEN"])
          PY
          # Failing entropy read must fail and emit nothing.
          broken=$(mktemp)
          sed "s|${pkgs.coreutils}/bin/head|${pkgs.coreutils}/bin/false|g" ${garageDefault} > "$broken"
          if out_bad=$(${lib.getExe pkgs.bash} "$broken" </dev/null 2>/dev/null); then
            echo "garage-env: succeeded when entropy source failed" >&2
            exit 1
          fi
          test -z "$out_bad"
          rm -f "$broken"
          touch "$out"
        '';
        generator-alphabet = pkgs.runCommand "secret-manager-generator-alphabet" {} ''
          ${lib.getExe pkgs.python3} ${./tests/passphrase-alphabet.py} \
            ${lib.getExe pkgs.bash} \
            32 ${script "strong-passphrase"} \
            48 ${script "strong-passphrase-48"} \
            64 ${script "strong-passphrase-64"}
          touch "$out"
        '';
      };
  in {
    checks = forAllSystems (system: let
      pkgs = pkgsFor system;
      cargo = cargoFor system;
      testArgs =
        cargo.commonArgs
        // {
          inherit (cargo) cargoArtifacts;
          # The embedded helper scripts need a store-backed interpreter in the
          # sandbox, where /usr/bin/env is unavailable.
          postPatch = ''
            substituteInPlace crates/secret-manager/tests/rotate.rs \
              --replace-fail '#!/usr/bin/env bash' '#!${pkgs.bash}/bin/bash'
            substituteInPlace crates/secret-manager/src/encryption.rs \
              crates/secret-manager/src/rbw.rs \
              crates/secret-manager/src/token_import.rs \
              crates/secret-manager/tests/rbw_import.rs \
              crates/secret-manager/tests/github_environment_sync.rs \
              crates/secret-manager/tests/guide.rs \
              --replace-fail '#!/bin/sh' '#!${pkgs.runtimeShell}'
          '';
          # Crane's Cargo filter omits the text fixtures the tests read.
          src = lib.cleanSourceWith {
            src = ../.;
            filter = path: type:
              cargo.craneLib.filterCargoSources path type
              || path == "${toString ../.}/crates/secret-manager/tests/fixtures/gpg-public.asc"
              || path == "${toString ../.}/crates/secret-manager/tests/fixtures/rotation-catalogue.pkl"
              || path == "${toString ../.}/pkl/SecretRegistry.pkl";
          };
        };
    in
      {
        clippy = cargo.craneLib.cargoClippy (testArgs
          // {
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          });
        nextest = cargo.craneLib.cargoNextest (testArgs
          // {
            nativeBuildInputs = [pkgs.git pkgs.openssl pkgs.rage pkgs.gnupg pkgs.minisign pkgs.whois pkgs.pkl];
            # reqwest loads system roots at client construction, even for localhost HTTP tests.
            SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
            partitions = 1;
            partitionType = "count";
          });
        catalog-renderers = rendererCheckFor pkgs;
        runner-file-env-renderer = runnerFileEnvCheckFor pkgs;
        gpg-user-id = gpgUserIdCheckFor pkgs;
        paradigm2-helpers = paradigm2HelpersCheckFor pkgs;
      }
      // generatorChecksFor pkgs
      // (binstallReleaseFor system).checks);
    nixosModules = {
      secretSync = module;
      default = module;
    };

    lib = secretLib // collectLib;

    packages = forAllSystems (system: let
      pkgs = pkgsFor system;
      pklx = nix-pklx.packages.${system}.pklx;
      release = binstallReleaseFor system;
      docs = pkgs.stdenv.mkDerivation {
        pname = "secret-manager-docs";
        version = "0.1.0";
        src = ../docs;
        nativeBuildInputs = [pkgs.mdbook];
        phases = ["buildPhase" "installPhase"];
        buildPhase = ''
          mkdir docs
          cp -r --no-preserve=mode "$src"/* docs/
          mdbook build docs
        '';
        installPhase = ''
          cp -r docs/book "$out"
        '';
      };
      secret-manager-passphrase = pkgs.callPackage ./passphrase-package.nix {
        passphraseSource = ../crates/secret-manager/src/passphrase.rs;
      };
    in
      {
        inherit docs;
        inherit pklx;
        inherit secret-manager-passphrase;
        site = pkgs.runCommand "secret-manager-site" {} ''
          mkdir -p $out
          cp -rL --no-preserve=mode ${docs}/. $out/
          printf '%s\n' "secret-manager.tartanoglu.com" > $out/.domains
        '';
      }
      # Only the listed build hosts have a release bundle.
      // lib.optionalAttrs (release.releaseBundle != null) {release-bundle = release.releaseBundle;});

    # Crossbow consumers need the runtime decryptor on the target host. Keep
    # the native package surface above unchanged and publish an explicit
    # build-platform -> aarch64-linux package for target closures.
    crossPackages = forAllSystems (system:
      if system != "x86_64-linux"
      then {}
      else let
        pkgs = pkgsFor system;
        toolchain = harbor-rs.lib.mkToolchain {
          inherit pkgs;
          toolchainProfile = "nightly";
        };
        cross = harbor-rs.lib.mkCross {inherit pkgs system;};
        cargo = cargoFor system;
        targetPkgs = cross.linuxAarch64.pkgsCross;
        packages = harbor-rs.lib.mkCrossPackages {
          inherit pkgs cross;
          inherit (toolchain) craneLib;
          pname = "secret-manager";
          inherit (cargo) commonArgs;
          targets = ["aarch64-linux"];
          targetArgs."aarch64-linux" = {
            doCheck = false;
            nativeBuildInputs = [pkgs.makeWrapper];
            postInstall = ''
              if test -x "$out/bin/secret-manager"; then
                wrapProgram "$out/bin/secret-manager" \
                  --prefix PATH : ${pkgs.lib.makeBinPath [targetPkgs.rage targetPkgs.gnupg targetPkgs.gh]}
              fi
            '';
          };
        };
      in {
        aarch64-linux = {
          # canix's crossPackageFor helper selects this stable runtime name.
          "secret-manager" = packages."secret-manager-aarch64-linux";
        };
      });

    apps = forAllSystems (system:
      if system == "x86_64-darwin"
      then {}
      else {
        deploy-pages = plinth.lib.${system}.mkDeployPagesApp {
          domain = "secret-manager.tartanoglu.com";
        };
      });

    devShells = forAllSystems (system: let
      pkgs = pkgsFor system;
      toolchain = harbor-rs.lib.mkToolchain {
        inherit pkgs;
        toolchainProfile = "nightly";
      };
      cross = harbor-rs.lib.mkCross {inherit pkgs system;};
    in {
      docs = harbor-rs.lib.mkDocsShell {
        inherit pkgs cross;
        inherit (toolchain) craneLib;
        packages = [pkgs.mdbook];
        extraShellHook = ''
          echo "Documentation: mdbook serve docs"
        '';
      };
    });
  };
}
