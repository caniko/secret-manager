{
  lib,
  defaultSecretManager ? null,
}: let
  secretFileName = name: builtins.replaceStrings ["-"] ["_"] name;

  # Normalize agenix-rekey generator `deps` (passed in the same shape as
  # `generator.dependencies`: either a list or an attrset) into a list.
  normalizeGeneratorDeps = deps:
    if deps == null
    then []
    else if builtins.isAttrs deps
    then builtins.attrValues deps
    else if builtins.isList deps
    then deps
    else throw "secret-manager.lib.normalizeGeneratorDeps: expected list, attrset, or null";

  validShellIdent = name:
    builtins.isString name
    && builtins.match "[A-Za-z_][A-Za-z0-9_]*" name != null;

  # Helper for Paradigm 2 owned flakes (and built-in dependent generators) to
  # write agenix-rekey generators that consume decrypted upstream secrets.
  #
  # Handles `deps` list/attrset normalization, dependency count checks, optional
  # private temporary directory (`$tmp`) with `EXIT` cleanup, missing-file
  # diagnostics, single decryption per dependency, and non-empty checks — all
  # wrapped in a subshell safe under agenix-rekey's `set -e`-disabled execution.
  mkDependentGenerator = {
    name,
    depLabel ? "dependency",
    depVar ? "dep_value",
    depVars ? null,
    expectedDeps ? 1,
    rotateCommand ? "secret-manager rotate",
    withTempDir ? false,
    allowEmpty ? false,
    script,
  }: let
    effectiveVars =
      if depVars != null
      then depVars
      else if expectedDeps == 1
      then [depVar]
      else if expectedDeps != null
      then builtins.genList (i: "dep_${toString (i + 1)}") expectedDeps
      else null;

    expectedCount =
      if depVars != null
      then builtins.length depVars
      else expectedDeps;

    checkVars = vars:
      assert lib.assertMsg (builtins.all validShellIdent vars)
      "secret-manager.lib.mkDependentGenerator (${name}): dependency variable names must be valid POSIX shell identifiers";
      assert lib.assertMsg (builtins.length (lib.unique vars) == builtins.length vars)
      "secret-manager.lib.mkDependentGenerator (${name}): dependency variable names must be unique";
      assert lib.assertMsg (!withTempDir || !(builtins.elem "tmp" vars))
      "secret-manager.lib.mkDependentGenerator (${name}): dependency variable name `tmp` collides with withTempDir"; vars;
  in
    assert lib.assertMsg (effectiveVars == null || (checkVars effectiveVars) == effectiveVars)
    "secret-manager.lib.mkDependentGenerator (${name}): invalid dependency variable names";
    assert lib.assertMsg (expectedCount == null || (builtins.isInt expectedCount && expectedCount >= 1))
    "secret-manager.lib.mkDependentGenerator (${name}): expectedDeps must be a positive integer or null";
      args @ {
        pkgs,
        lib,
        deps,
        decrypt,
        ...
      }: let
        depList = normalizeGeneratorDeps deps;
        depCount = builtins.length depList;
        vars = checkVars (
          if effectiveVars != null
          then effectiveVars
          else builtins.genList (i: "dep_${toString (i + 1)}") depCount
        );

        countOk =
          if expectedCount != null
          then depCount == expectedCount
          else depCount >= 1;

        countMsg =
          if expectedCount == 1
          then "${name}: depend on exactly one ${depLabel} secret"
          else if expectedCount != null
          then "${name}: depend on exactly ${toString expectedCount} ${depLabel} secrets"
          else "${name}: depend on at least one ${depLabel} secret";

        # Inline escaped dependency paths directly so no internal shell path
        # variables can collide with caller-chosen `depVars`.
        decryptOne = idx: dep: let
          varName = builtins.elemAt vars idx;
          varRef = "$" + varName;
          escapedFile = lib.escapeShellArg dep.file;
          missingMsg = lib.escapeShellArg "${name}: ${depLabel} secret ${dep.file} is missing; run `${rotateCommand}` on it first";
          emptyMsg = lib.escapeShellArg "${name}: ${depLabel} secret ${dep.file} decrypted to nothing";
        in ''
          if [ ! -s ${escapedFile} ]; then
            echo ${missingMsg} >&2
            exit 1
          fi
          ${varName}=$(${decrypt} ${escapedFile}) || exit 1
          ${lib.optionalString (!allowEmpty) ''
            if [ -z "${varRef}" ]; then
              echo ${emptyMsg} >&2
              exit 1
            fi
          ''}
        '';

        tempDirPrelude = lib.optionalString withTempDir ''
          tmp=$(${pkgs.coreutils}/bin/mktemp -d) || exit 1
          trap '${pkgs.coreutils}/bin/rm -rf "$tmp"' EXIT
        '';

        decryptPrelude = lib.concatImapStrings (i: dep: decryptOne (i - 1) dep) depList;

        body = script (args
          // {
            inherit depList;
            depVars = vars;
          }
          // lib.optionalAttrs (depCount == 1) {
            dep = builtins.head depList;
            depVar = builtins.head vars;
          }
          // lib.optionalAttrs withTempDir {
            tmpVar = "tmp";
          });
      in
        assert lib.assertMsg countOk countMsg; ''
          (
          ${tempDirPrelude}${decryptPrelude}${body}
          )
        '';

  resolveGeneratorScript = {
    context,
    generator,
    algorithm,
    length,
  }:
    if generator == null
    then null
    else if builtins.isFunction generator
    then generator
    else if builtins.isString generator
    then
      if generator == ""
      then throw "${context}: generator name must not be empty"
      else if generator == "passphrase" || generator == "strong-passphrase"
      then
        if length == 32
        then "strong-passphrase"
        else if length == 48
        then "strong-passphrase-48"
        else if length == 64
        then "strong-passphrase-64"
        else throw "${context}: passphrase length must be 32|48|64"
      else if generator == "ssh-key" || generator == "ssh-ed25519"
      then
        if algorithm == "ed25519"
        then "ssh-ed25519-pub"
        else if algorithm == "rsa"
        then "ssh-rsa-pub"
        else throw "${context}: ssh algorithm must be ed25519|rsa"
      else generator
    else throw "${context}: generator must be a string, function, attrset, or null";

  # Shared generator normalization and dependency conflict validation used by
  # both `mkSecret` and `mkRuntimeSecretFile`.
  normalizeSecretGenerator = {
    context,
    generator,
    algorithm,
    length,
    dependencies,
  }: let
    isAttrs = builtins.isAttrs generator;
    rawScript =
      if isAttrs
      then
        if (generator.script or null) == null
        then throw "${context}: generator attrset must set non-null `script`"
        else generator.script
      else generator;
    script = resolveGeneratorScript {
      inherit context algorithm length;
      generator = rawScript;
    };
    config =
      if generator == null
      then
        if dependencies != null
        then throw "${context}: `dependencies` requires `generator`"
        else null
      else if isAttrs
      then
        if dependencies != null && generator ? dependencies
        then throw "${context}: set `dependencies` either on `generator.dependencies` or as top-level `dependencies`, not both"
        else
          generator
          // {inherit script;}
          // lib.optionalAttrs (dependencies != null) {inherit dependencies;}
      else
        {inherit script;}
        // lib.optionalAttrs (dependencies != null) {inherit dependencies;};
  in {
    inherit script config;
  };

  mkSecret = {
    name,
    stack,
    source,
    generator ? null,
    algorithm ? "ed25519",
    # Full OpenPGP UID ("Name <email>") for the gpg-key-pair generator.
    userId ? null,
    length ? 32,
    dependencies ? null,
    settings ? null,
    intermediary ? null,
    owner ? null,
    group ? null,
    mode ? null,
    targets ? {},
    extraConfig ? null,
  }: {
    config,
    lib,
    pkgs,
    ...
  }: let
    targetOr = attr: default: let
      value = targets.${attr} or null;
    in
      if value == null
      then default
      else value;

    t = {
      home =
        {
          env = [];
          file = null;
        }
        // targetOr "home" {};
      system =
        {
          env = null;
          file = null;
        }
        // targetOr "system" {};
      forgejo =
        {
          credential = null;
        }
        // targetOr "forgejo" {};
    };

    secretPath = config.age.secrets.${name}.path;

    normalizedGenerator = normalizeSecretGenerator {
      context = "mkSecret ${name}";
      inherit generator algorithm length dependencies;
    };
    generatorScript = normalizedGenerator.script;
    generatorConfig = normalizedGenerator.config;

    mergedSettings =
      (
        if settings != null
        then settings
        else {}
      )
      // lib.optionalAttrs (generatorScript == "gpg-key-pair" && userId != null) {
        inherit userId;
      };

    hasSettings = settings != null || (generatorScript == "gpg-key-pair" && userId != null);

    isSshKey =
      builtins.isString generatorScript
      && builtins.elem generatorScript ["ssh-ed25519-pub" "ssh-rsa-pub"];
    hasEnvTarget = (t.home.env != []) || (t.system.env != null);

    core = {
      assertions = [
        {
          assertion = source != null;
          message = "mkSecret ${name}: `source` (rekeyFile) is required";
        }
        {
          assertion = stack == "home" || (t.home.env == [] && t.home.file == null);
          message = "mkSecret ${name}: home targets set on stack=${stack}";
        }
        {
          assertion = stack == "system" || (t.system.env == null && t.system.file == null);
          message = "mkSecret ${name}: system targets set on stack=${stack}";
        }
        {
          assertion = stack == "forgejo" || t.forgejo.credential == null;
          message = "mkSecret ${name}: forgejo target set on stack=${stack}";
        }
        {
          assertion = !(isSshKey && hasEnvTarget);
          message = "mkSecret ${name}: ssh-key cannot be an env var; use a file/credential target";
        }
      ];

      age.secrets.${name} = lib.filterAttrs (_: v: v != null) ({
          name = lib.mkDefault (secretFileName name);
          rekeyFile = source;
          inherit owner group mode intermediary;
        }
        // lib.optionalAttrs (generatorConfig != null) {
          generator = generatorConfig;
        }
        // lib.optionalAttrs hasSettings {
          settings = mergedSettings;
        });
    };

    homeConfig = lib.mkMerge [
      (lib.optionalAttrs (t.home.env != []) (let
        replaceXdg = builtins.replaceStrings ["\${XDG_RUNTIME_DIR}"] ["($env.XDG_RUNTIME_DIR)"];
        bashExports = lib.concatMapStringsSep "\n" (v: "    export ${v}=\"$val\"") t.home.env;
        nuPath = replaceXdg secretPath;
        nuExports = lib.concatMapStringsSep "\n" (v: "    $env.${v} = $val") t.home.env;
      in {
        programs.bash.initExtra = ''
            if [ -f "${secretPath}" ]; then
              val=$(cat "${secretPath}")
          ${bashExports}
            fi
        '';

        programs.nushell.envFile.text = ''
            if ($"${nuPath}" | path exists) {
              let val = (open $"${nuPath}" | str trim)
          ${nuExports}
            }
        '';
      }))
      (lib.optionalAttrs (t.home.file != null) {
        age.secrets.${name} = {
          path = t.home.file.path;
          mode = t.home.file.mode or "600";
          symlink = t.home.file.symlink or false;
        };
      })
    ];

    systemConfig = lib.mkMerge [
      (lib.optionalAttrs (t.system.env != null) (let
        e = t.system.env;
        unit = "${name}-envfile";
        envFile = "/run/${unit}/env";
        envMode = e.mode or "0400";
        printfLines =
          lib.concatMapStringsSep "\n"
          (v: ''${pkgs.coreutils}/bin/printf '${v}=%s\n' "$val"'')
          e.vars;
      in {
        systemd.services = lib.mkMerge [
          {
            ${unit} = {
              description = "Render ${name} environment file";
              before = map (s: "${s}.service") e.services;
              wantedBy = map (s: "${s}.service") e.services;
              path = [pkgs.coreutils];

              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
                RuntimeDirectory = unit;
                RuntimeDirectoryMode = "0700";
              };

              script = ''
                                set -eu
                                umask 077
                                val="$(${pkgs.coreutils}/bin/tr -d '\n' < ${secretPath})"
                                tmp="${envFile}.tmp"
                                {
                ${printfLines}
                                } > "$tmp"
                                ${pkgs.coreutils}/bin/chmod ${envMode} "$tmp"
                                ${lib.optionalString (e.owner or null != null)
                  "${pkgs.coreutils}/bin/chown ${e.owner} \"$tmp\""}
                                ${pkgs.coreutils}/bin/mv "$tmp" "${envFile}"
              '';
            };
          }
          (lib.genAttrs e.services (_: {
            serviceConfig.EnvironmentFile = [envFile];
            after = ["${unit}.service"];
            requires = ["${unit}.service"];
          }))
        ];
      }))
      (lib.optionalAttrs (t.system.file != null) {
        age.secrets.${name} = lib.filterAttrs (_: v: v != null) {
          path = t.system.file.path;
          owner = t.system.file.owner or null;
          group = t.system.file.group or null;
          mode = t.system.file.mode or "0400";
          symlink = t.system.file.symlink or false;
        };
      })
    ];

    forgejoConfig = lib.optionalAttrs (t.forgejo.credential != null) (let
      c = t.forgejo.credential;
      unitName = name: "forgejo-runner-${name}";
    in {
      systemd.services = lib.genAttrs (map unitName c.instances) (_: {
        serviceConfig.LoadCredential = ["${c.name}:${secretPath}"];
      });
    });

    stackConfig =
      if stack == "home"
      then homeConfig
      else if stack == "system"
      then systemConfig
      else if stack == "forgejo"
      then forgejoConfig
      else throw "mkSecret ${name}: unknown stack ${stack}";

    extra =
      if extraConfig == null
      then {}
      else extraConfig secretPath;
  in
    lib.mkMerge [core stackConfig extra];

  mkSharedSecret = {
    source,
    generator ? null,
    algorithm ? "ed25519",
    userId ? null,
    length ? 32,
    dependencies ? null,
    settings ? null,
    intermediary ? null,
    home ? null,
    system ? null,
    forgejo ? null,
  }: let
    mkStack = stack: args:
      mkSecret ({
          inherit source generator algorithm length stack;
        }
        // lib.optionalAttrs (userId != null) {inherit userId;}
        // lib.optionalAttrs (dependencies != null) {inherit dependencies;}
        // lib.optionalAttrs (settings != null) {inherit settings;}
        // lib.optionalAttrs (intermediary != null) {inherit intermediary;}
        // args);

    optionalStack = stack: args:
      if args == null
      then {}
      else {${stack} = mkStack stack args;};
  in
    optionalStack "home" home
    // optionalStack "system" system
    // optionalStack "forgejo" forgejo;

  # Require an absolute, non-root, canonical path with no empty, `.`, or `..`
  # segments so callers cannot bypass directory guards with paths like `/run/.`.
  isCanonicalAbsPath = p:
    lib.hasPrefix "/" p
    && p != "/"
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix "//" p)
    && !(builtins.any (seg: seg == "." || seg == "..") (lib.splitString "/" p));

  # `manageDir = true` only manages direct service subdirectories inside the
  # helper-owned `/run/secret-manager/` namespace, restricted to plain literal
  # directory names that `systemd-tmpfiles` never interprets as specifiers or
  # globs.
  isOwnedRuntimeDir = dir:
    lib.hasPrefix "/run/secret-manager/" dir
    && builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" (lib.removePrefix "/run/secret-manager/" dir) != null;

  # Normalize a `..`-free absolute path by collapsing `//` and `.` segments and
  # folding the standard NixOS `/var/run` -> `/run` and `/var/lock` -> `/run/lock`
  # symlink aliases. Returns `null` for non-absolute paths or any path
  # containing a `..` segment so callers fail closed instead of emulating
  # kernel `..`-across-symlink traversal.
  normalizeRuntimeAbsPath = p: let
    raw = toString p;
    rawSegs = lib.splitString "/" raw;
    segs = builtins.filter (s: s != "" && s != ".") rawSegs;
    collapsed = "/" + builtins.concatStringsSep "/" segs;
  in
    if !(lib.hasPrefix "/" raw) || builtins.elem ".." rawSegs
    then null
    else if collapsed == "/var/run"
    then "/run"
    else if lib.hasPrefix "/var/run/" collapsed
    then "/run/" + lib.removePrefix "/var/run/" collapsed
    else if collapsed == "/var/lock"
    then "/run/lock"
    else if lib.hasPrefix "/var/lock/" collapsed
    then "/run/lock/" + lib.removePrefix "/var/lock/" collapsed
    else collapsed;

  # Default agenix generation paths: `symlink = false` must never write into
  # `age.secretsDir` (`/run/agenix`) or `age.secretsMountPoint` (`/run/agenix.d`)
  # because agenix swaps generations and deletes files written through the old
  # generation symlink.
  isAgenixGenerationPath = p: let
    norm = normalizeRuntimeAbsPath p;
  in
    norm
    == null
    || builtins.any (base: norm == base || lib.hasPrefix "${base}/" norm) [
      "/run/agenix"
      "/run/agenix.d"
    ];

  # Generic private runtime secret-file helper for Paradigm 2 owned flakes.
  #
  # Declares `age.secrets.${secretName}` with `path` and `symlink = false` so
  # agenix writes and atomically updates a private regular file directly at
  # `path` on every boot, switch, and rotation (both classic activation and
  # sysusers modes), without world-readable `0444` runner defaults.
  #
  # Place `path` outside `age.secretsDir` (default `/run/agenix`) and
  # `age.secretsMountPoint` (default `/run/agenix.d`): with `symlink = false`,
  # agenix installs into the old generation before switching generations and
  # pruning it. Use `/run/secret-manager/<service>/<file>` with
  # `manageDir = true`, or a caller-managed root-owned runtime directory such
  # as `/run/<service>/<file>` with `manageDir = false`.
  #
  # Managing a dedicated parent directory via tmpfiles is opt-in
  # (`manageDir ? false`), always derives the parent from `path`, and is
  # restricted to direct subdirectories under `/run/secret-manager/<dir>` so
  # shared runtime or system directories (such as `/run`, `/run/dbus`, or
  # `/home`) can never be re-permissioned. Because `agenix` installs and
  # `chown`s the secret as `root`, managed parent directories are always owned
  # by `root` and reject group/world-writable modes; service traversal is
  # granted separately via `dirGroup` (defaults to `group`, default mode `0710`
  # for a non-root group and `0700` for `root`). When `manageDir = false`,
  # callers must uphold the same invariant on any caller-managed parent
  # directory: keep it owned by `root` and non-writable by the unprivileged
  # service user.
  mkRuntimeSecretFile = {
    name,
    path,
    source,
    secretName ? name,
    generator ? null,
    algorithm ? "ed25519",
    length ? 32,
    dependencies ? null,
    settings ? null,
    intermediary ? null,
    owner ? "root",
    group ? "root",
    mode ? "0400",
    dirGroup ? group,
    dirMode ? null,
    tmpfilesName ? "10-secret-manager-${name}",
    manageDir ? false,
  }: let
    pathStr = toString path;
    dirStr = builtins.dirOf pathStr;
    validAccountId = v: builtins.isString v && builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" v != null;
    validFileName = v: validAccountId v && builtins.stringLength v <= 255;
    isRoot = x: x == "root" || x == "0";
    effectiveDirMode =
      if dirMode != null
      then dirMode
      else if !(isRoot dirGroup)
      then "0710"
      else "0700";

    validMode = m: builtins.isString m && builtins.match "[0-7]{3,4}" m != null;
    validDirMode = m: builtins.isString m && builtins.match "0?[0-7][0145][0145]" m != null;
    groupTraversable = m: builtins.isString m && builtins.match "0?[0-7][15][0145]" m != null;
    worldTraversable = m: builtins.isString m && builtins.match "0?[0-7][0145][15]" m != null;

    normalizedGenerator = normalizeSecretGenerator {
      context = "mkRuntimeSecretFile ${name}";
      inherit generator algorithm length dependencies;
    };
    generatorConfig = normalizedGenerator.config;

    dirTmpfilesConfig = lib.optionalAttrs manageDir {
      tmpfiles.settings =
        lib.recursiveUpdate
        {
          "10-secret-manager-root"."/run/secret-manager".d = lib.mkDefault {
            mode = "0711";
            user = "root";
            group = "root";
          };
        }
        {
          ${tmpfilesName}.${dirStr}.d = {
            mode = effectiveDirMode;
            user = "root";
            group = dirGroup;
          };
        };
    };

    ageConfig = {
      age.secrets.${secretName} = lib.filterAttrs (_: v: v != null) ({
          name = lib.mkDefault (secretFileName secretName);
          rekeyFile = source;
          path = pathStr;
          symlink = false;
          inherit owner group mode intermediary;
        }
        // lib.optionalAttrs (generatorConfig != null) {
          generator = generatorConfig;
        }
        // lib.optionalAttrs (settings != null) {
          inherit settings;
        });
    };
    pathsOverlap = na: nb:
      na
      == null
      || nb == null
      || na == "/"
      || nb == "/"
      || na == nb
      || lib.hasPrefix "${na}/" nb
      || lib.hasPrefix "${nb}/" na;

    module = {config, ...}: let
      rawSecretsDir = toString (config.age.secretsDir or "/run/agenix");
      rawSecretsMountPoint = toString (config.age.secretsMountPoint or "/run/agenix.d");
      normSecretsDir = normalizeRuntimeAbsPath rawSecretsDir;
      normSecretsMountPoint = normalizeRuntimeAbsPath rawSecretsMountPoint;
      safeFromAgenix =
        !(pathsOverlap normSecretsDir normPathStr)
        && !(pathsOverlap normSecretsDir normTmpPathStr)
        && !(pathsOverlap normSecretsMountPoint normPathStr)
        && !(pathsOverlap normSecretsMountPoint normTmpPathStr);
      guardMsg = "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` or its temporary path `${pathStr}.tmp` is unsafe with age.secretsDir (`${rawSecretsDir}`) / age.secretsMountPoint (`${rawSecretsMountPoint}`): configured agenix roots must be absolute paths without `..`, and neither `path` nor `${pathStr}.tmp` may overlap them (agenix swaps generations, creates mount directories, and deletes `symlink = false` files written there); use `/run/secret-manager/<service>/<file>` with `manageDir = true` or a caller-managed root-owned runtime directory";
      installAsService = (config.systemd.sysusers.enable or false) || (config.services.userborn.enable or false);
      secretEnabled = (config.age.enable or true) && (config.age.secrets.${secretName}.enable or true);
      otherEnabledSecrets = lib.filterAttrs (
        otherName: other:
          otherName != secretName && (other.enable or true)
      ) (config.age.secrets or {});
      collidingSecrets = builtins.attrNames (lib.filterAttrs (
          otherName: other: let
            otherSymlink = other.symlink or true;
            otherRawPathStr = toString (other.path or "${rawSecretsDir}/${other.name or otherName}");
            otherNorm = normalizeRuntimeAbsPath otherRawPathStr;
            otherTmpNorm = normalizeRuntimeAbsPath "${otherRawPathStr}.tmp";
          in
            otherNorm
            == null
            || pathsOverlap otherNorm normPathStr
            || pathsOverlap otherNorm normTmpPathStr
            || (!otherSymlink && (pathsOverlap otherTmpNorm normPathStr || pathsOverlap otherTmpNorm normTmpPathStr))
        )
        otherEnabledSecrets);
      noPathCollision = collidingSecrets == [];
      collisionMsg = "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` or its temporary path `${pathStr}.tmp` collides with enabled agenix secret(s) (or cannot be verified disjoint from non-absolute/`..` paths): ${lib.concatStringsSep ", " collidingSecrets}";
      preflightName = "secret-manager-preflight-${secretName}";
      # Activation dependencies only order snippets; abort the script to stop installation.
      preflight =
        lib.optionalString manageDir ''
          # Agenix can run before tmpfiles and before the service group exists.
          secret_manager_ensure_dir() (
            if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
              printf 'secret-manager: refusing managed directory %s: symlink or not a directory\n' "$1" >&2
              exit 1
            fi
            if [ -d "$1" ]; then
              metadata=$(stat -c '%u %a' "$1") || exit 1
              uid=''${metadata%% *}
              mode=''${metadata#* }
              if [ "$uid" != 0 ] || [ "$(( 0$mode & 07022 ))" -ne 0 ]; then
                printf 'secret-manager: refusing managed directory %s: must be root-owned without group/world write or special bits\n' "$1" >&2
                exit 1
              fi
            else
              mkdir -m "$2" "$1" || exit 1
            fi
          )
          secret_manager_ensure_dir "/run/secret-manager" 0711 || exit 1
          secret_manager_ensure_dir "${dirStr}" 0700 || exit 1
        ''
        + ''
          if [ -d "${pathStr}" ]; then
            printf '%s\n' ${lib.escapeShellArg "secret-manager.lib.mkRuntimeSecretFile (${name}): refusing to install secret onto existing directory ${pathStr}"} >&2
            exit 1
          fi
          if [ -d "${pathStr}.tmp" ] || [ -L "${pathStr}.tmp" ]; then
            printf '%s\n' ${lib.escapeShellArg "secret-manager.lib.mkRuntimeSecretFile (${name}): refusing temporary secret path ${pathStr}.tmp: directory or symlink"} >&2
            exit 1
          fi
        '';
    in {
      assertions = [
        {
          assertion = safeFromAgenix;
          message = guardMsg;
        }
        {
          assertion = !secretEnabled || noPathCollision;
          message = collisionMsg;
        }
      ];
      age.secrets.${secretName} =
        ageConfig.age.secrets.${secretName}
        // {
          path = assert lib.assertMsg safeFromAgenix guardMsg; pathStr;
        };
      system.activationScripts = lib.mkIf (secretEnabled && !installAsService) {
        ${preflightName} = {
          deps = ["specialfs"];
          text = preflight;
        };
        agenixInstall.deps = [preflightName];
      };
      systemd =
        dirTmpfilesConfig
        // {
          services = lib.mkIf (secretEnabled && installAsService) {
            agenix-install-secrets.preStart = lib.mkBefore preflight;
          };
        };
    };
    normPathStr = normalizeRuntimeAbsPath pathStr;
    normTmpPathStr = normalizeRuntimeAbsPath "${pathStr}.tmp";
    normDirStr =
      if normPathStr == null
      then null
      else builtins.dirOf normPathStr;
  in
    assert lib.assertMsg (source != null)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): `source` (rekeyFile) is required";
    assert lib.assertMsg (isCanonicalAbsPath pathStr)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` must be a canonical absolute non-root path";
    assert lib.assertMsg (
      dirStr
      != "/"
      && normPathStr != null
      && normDirStr != "/"
      && normPathStr != "/run/secret-manager"
      && normDirStr != "/run/secret-manager"
    )
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` must not target a top-level path, `/run/secret-manager`, or one of its direct children";
    # Agenix interpolates this path into a double-quoted activation script argument.
    assert lib.assertMsg (builtins.match "/[A-Za-z0-9._/@:+-]+" pathStr != null)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` must contain only shell-safe characters (letters, digits, and `._/@:+-`)";
    assert lib.assertMsg (pathStr != builtins.storeDir && !(lib.hasPrefix "${builtins.storeDir}/" pathStr))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path must be a runtime path, not in ${builtins.storeDir}";
    assert lib.assertMsg (!(isAgenixGenerationPath pathStr))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` must not be under `/run/agenix` or `/run/agenix.d` (agenix swaps generations and deletes `symlink = false` files written there); use `/run/secret-manager/<service>/<file>` with `manageDir = true` or a caller-managed root-owned runtime directory";
    assert lib.assertMsg (!manageDir || isOwnedRuntimeDir dirStr)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): manageDir = true requires a plain subdirectory name under `/run/secret-manager/` matching `[A-Za-z0-9][A-Za-z0-9._-]*` (refusing `${dirStr}`)";
    assert lib.assertMsg (validFileName secretName)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): `secretName` must match [A-Za-z0-9_][A-Za-z0-9._-]* and be at most 255 bytes";
    assert lib.assertMsg (!manageDir || validFileName tmpfilesName)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): `tmpfilesName` must match [A-Za-z0-9_][A-Za-z0-9._-]* and be at most 255 bytes";
    assert lib.assertMsg (validAccountId owner && validAccountId group && validAccountId dirGroup)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): `owner`, `group`, and `dirGroup` must be strings matching [A-Za-z0-9_][A-Za-z0-9._-]*";
    assert lib.assertMsg (validMode mode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): mode `${toString mode}` must be a 3- or 4-digit octal string";
    assert lib.assertMsg (validDirMode effectiveDirMode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): dirMode `${toString effectiveDirMode}` must be a 3- or 4-digit octal string with no special, group-write, or world-write bits";
    assert lib.assertMsg (!manageDir || (isRoot owner && isRoot group) || (!(isRoot dirGroup) && groupTraversable effectiveDirMode) || worldTraversable effectiveDirMode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): manageDir = true with non-root owner/group (`${toString owner}:${toString group}`) requires traversal via a non-root `group`/`dirGroup` or an explicit traversable `dirMode`, because managed directories are owned by `root`"; {
      path = pathStr;
      dir = dirStr;
      inherit secretName tmpfilesName module;
    };

  # Bind one runtime secret file through systemd `LoadCredential` / `%d/<name>`
  # in flakes that only need secret-manager. This accepts neither secret bytes
  # nor store-backed paths. Use nix-provenance.lib.credentials for unit
  # ownership checks, OAuth/materialization ordering, multiple credentials,
  # or public credential manifests.
  mkCredentialBinding = {
    name,
    path,
    services ? [],
  }: let
    validName =
      builtins.isString name
      && !(builtins.hasContext name)
      && name != ""
      && builtins.stringLength name <= 255
      && name != "."
      && name != ".."
      && builtins.match "[A-Za-z0-9._-]+" name != null;
    pathStr = toString path;
    validPath =
      !(builtins.hasContext pathStr)
      && isCanonicalAbsPath pathStr
      && builtins.match "[^[:cntrl:][:space:]\\\\]+" pathStr != null
      && pathStr != builtins.storeDir
      && !(lib.hasPrefix "${builtins.storeDir}/" pathStr);
    escapedPath = builtins.replaceStrings ["%"] ["%%"] pathStr;
    loadCredential = "${name}:${escapedPath}";
    unitPath = "%d/${name}";
    runtimePath = "\${CREDENTIALS_DIRECTORY}/${name}";
  in
    assert lib.assertMsg validName
    "secret-manager.lib.mkCredentialBinding: credential name must match [A-Za-z0-9._-]+, be at most 255 bytes, not be `.` or `..`, and must not carry Nix string context";
    assert lib.assertMsg validPath
    "secret-manager.lib.mkCredentialBinding: path `${pathStr}` must be an absolute runtime path outside ${builtins.storeDir} and must not carry Nix string context"; {
      inherit name loadCredential unitPath runtimePath;
      sourcePath = pathStr;
      serviceConfig = {
        LoadCredential = [loadCredential];
      };
      config = lib.optionalAttrs (services != []) {
        systemd.services = lib.genAttrs services (_: {
          serviceConfig.LoadCredential = [loadCredential];
        });
      };
    };

  pubOf = ageSrc:
    (builtins.substring 0 ((builtins.stringLength ageSrc) - 4) ageSrc) + ".pub";

  mkHomeEnvSecretModules = {
    catalog,
    mkSecret,
    resolveSource,
    extraConfig ? (_name: _entry: _path: {}),
  }: let
    envEntries = lib.filterAttrs (_name: entry: (entry.env or []) != []) catalog;
  in
    lib.mapAttrsToList (
      name: entry:
        mkSecret {
          inherit name;
          stack = "home";
          source = resolveSource entry.source;
          targets.home.env = entry.env;
          extraConfig = path: extraConfig name entry path;
        }
    )
    envEntries;

  mkSecretSyncTargets = {
    catalog,
    plain ? {},
    secretSource ? (_name: entry:
      entry.source.relative
      or (throw "secret-manager.lib.mkSecretSyncTargets: encrypted entry is missing source.relative")),
    plainSource ? (_name: entry: entry.source),
  }: let
    syncEntries = lib.filterAttrs (_name: entry: entry ? sync) catalog;
    plainSyncEntries = lib.filterAttrs (_name: entry: entry ? sync) plain;

    renderTarget = sourceAttr: name: entry: {
      name = entry.sync.target or (throw "secret-manager.lib.mkSecretSyncTargets: ${name} is missing sync.target");
      value =
        lib.filterAttrs (_: value: value != null) (builtins.removeAttrs entry.sync ["target" "__pkl_class"])
        // lib.optionalAttrs ((entry.sync.githubEnvironments or null) != null) {
          githubEnvironments = map (destination: builtins.removeAttrs destination ["__pkl_class"]) entry.sync.githubEnvironments;
        }
        // lib.optionalAttrs ((entry.sync.kubernetes or null) != null) {
          kubernetes = map (destination: lib.filterAttrs (_: value: value != null) (builtins.removeAttrs destination ["__pkl_class"])) entry.sync.kubernetes;
        }
        // {
          ${sourceAttr} =
            if sourceAttr == "secret"
            then secretSource name entry
            else plainSource name entry;
        };
    };
  in
    lib.mapAttrs' (renderTarget "secret") syncEntries
    // lib.mapAttrs' (renderTarget "source") plainSyncEntries;

  mkForgejoRunnerFileEnv = {
    catalog,
    secretSource ? (_name: entry:
      entry.source.relative
      or (throw "secret-manager.lib.mkForgejoRunnerFileEnv: encrypted entry is missing source.relative")),
    runtimeDir ? "/run/secret-manager/forgejo-runner",
    secretNamePrefix ? "forgejo-runner-file-env",
    owner ? "root",
    group ? "root",
    mode ? "0444",
  }: let
    entries =
      lib.flatten
      (lib.mapAttrsToList (
          id: entry:
            lib.concatMap (
              target:
                map (instance: {
                  inherit id entry target instance;
                  source = secretSource id entry;
                  file = "${runtimeDir}/${instance}/${id}";
                  dir = "${runtimeDir}/${instance}";
                  secretName = "${secretNamePrefix}-${instance}-${id}";
                })
                (target.instances or [])
            )
            (entry.runnerFileEnv or [])
        )
        catalog);

    byInstance =
      lib.groupBy (entry: entry.instance) entries;

    instanceRuntime = instance: instanceEntries: {
      containerOptions =
        ["-v ${runtimeDir}/${instance}:${runtimeDir}/${instance}:ro"]
        ++ map (entry: "-e ${entry.target.env}=${entry.file}") instanceEntries;
      validVolumes = ["${runtimeDir}/${instance}"];
    };
  in {
    config = {
      age.secrets =
        builtins.listToAttrs
        (map (entry:
            lib.nameValuePair entry.secretName {
              rekeyFile = entry.source;
              inherit mode;
            })
          entries);

      systemd.tmpfiles.settings."10-secret-manager-forgejo-runner-file-env" =
        builtins.listToAttrs
        (
          map (instance:
            lib.nameValuePair "${runtimeDir}/${instance}" {
              d = {
                mode = "0755";
                user = owner;
                inherit group;
              };
            })
          (lib.attrNames byInstance)
          ++ map (entry:
            lib.nameValuePair entry.file {
              "C+" = {
                argument = "/run/agenix/${entry.secretName}";
                inherit mode group;
                user = owner;
              };
            })
          entries
        );
    };

    instances = lib.mapAttrs instanceRuntime byInstance;
  };
in {
  mkAgenixStreamEncryptor = import ./stream-encryptor.nix;
  mkTokenImportApp = import ./token-import.nix {inherit defaultSecretManager;};
  mkGenerators = import ./generators.nix {
    inherit lib mkDependentGenerator;
  };
  inherit
    mkCredentialBinding
    mkDependentGenerator
    mkForgejoRunnerFileEnv
    mkHomeEnvSecretModules
    mkRuntimeSecretFile
    mkSecret
    mkSecretSyncTargets
    mkSharedSecret
    normalizeGeneratorDeps
    pubOf
    secretFileName
    ;
}
