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
      then generator.script or (throw "${context}: generator attrset must set `script`")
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

  sharedSystemDirs = ["/" "/run" "/etc" "/var" "/tmp" "/var/lib"];

  # Require an absolute, non-root, canonical path with no empty, `.`, or `..`
  # segments so callers cannot bypass directory guards with paths like `/run/.`.
  isCanonicalAbsPath = p:
    lib.hasPrefix "/" p
    && p != "/"
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix "//" p)
    && !(builtins.any (seg: seg == "." || seg == "..") (lib.splitString "/" p));

  # Generic private runtime secret-file helper for Paradigm 2 owned flakes.
  #
  # - When `source` (rekeyFile) is provided, declares `age.secrets.${secretName}`
  #   with `path` and `symlink = false` so agenix writes and atomically updates
  #   a private regular file directly at `path` on every activation/rotation.
  # - When `source` is omitted (`source == null`), copies an external runtime
  #   file from `sourcePath` using an atomic `install` + `mv -fT` systemd
  #   oneshot service (`RemainAfterExit = false`) paired with a `systemd.paths`
  #   watcher (`PathChanged = sourcePath`) so rotations and consumer restarts
  #   always replace the destination.
  # - Managing a dedicated parent directory via tmpfiles is opt-in
  #   (`manageDir ? false`) so existing shared directories like `/run` are never
  #   re-permissioned.
  mkRuntimeSecretFile = {
    name,
    path,
    source ? null,
    secretName ? name,
    sourcePath ? null,
    pkgs ? null,
    services ? [],
    generator ? null,
    algorithm ? "ed25519",
    length ? 32,
    dependencies ? null,
    settings ? null,
    intermediary ? null,
    owner ? "root",
    group ? "root",
    mode ? "0400",
    dirMode ? null,
    dir ? builtins.dirOf path,
    tmpfilesName ? "10-secret-manager-${name}",
    manageDir ? false,
  }: let
    pathStr = toString path;
    dirStr = toString dir;
    effectiveSourcePath =
      if sourcePath != null
      then toString sourcePath
      else "/run/agenix/${secretFileName secretName}";
    effectiveDirMode =
      if dirMode != null
      then dirMode
      else if owner != group
      then "0750"
      else "0700";

    validMode = m: builtins.isString m && builtins.match "[0-7]{3,4}" m != null;

    normalizedGenerator = normalizeSecretGenerator {
      context = "mkRuntimeSecretFile ${name}";
      inherit generator algorithm length dependencies;
    };
    generatorConfig = normalizedGenerator.config;

    dirTmpfilesConfig = lib.optionalAttrs manageDir {
      systemd.tmpfiles.settings.${tmpfilesName} = {
        ${dirStr}.d = {
          mode = effectiveDirMode;
          user = owner;
          inherit group;
        };
      };
    };

    ageConfig = lib.optionalAttrs (source != null) {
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

    copyUnit = "secret-manager-runtime-file-${name}";
    copyScript = ''
      set -eu
      umask 077
      dir=${lib.escapeShellArg dirStr}
      dst=${lib.escapeShellArg pathStr}
      src=${lib.escapeShellArg effectiveSourcePath}
      ${lib.optionalString manageDir ''
        ${pkgs.coreutils}/bin/install -d -m ${lib.escapeShellArg effectiveDirMode} -o ${lib.escapeShellArg owner} -g ${lib.escapeShellArg group} "$dir"
      ''}
      if [ -L "$dst" ]; then
        echo "mkRuntimeSecretFile(${name}): refusing to replace symlink $dst" >&2
        exit 1
      fi
      if [ -d "$dst" ]; then
        echo "mkRuntimeSecretFile(${name}): refusing to replace directory $dst" >&2
        exit 1
      fi
      tmp=$(${pkgs.coreutils}/bin/mktemp "$dir/.${name}.XXXXXX")
      trap '${pkgs.coreutils}/bin/rm -f -- "$tmp"' EXIT
      ${pkgs.coreutils}/bin/install -m ${lib.escapeShellArg mode} -o ${lib.escapeShellArg owner} -g ${lib.escapeShellArg group} "$src" "$tmp"
      ${pkgs.coreutils}/bin/mv -fT -- "$tmp" "$dst"
      trap - EXIT
    '';
    copyServiceConfig = lib.optionalAttrs (source == null) {
      # Refresh immediately after agenix activation swaps `/run/agenix` to a new
      # generation (which `PathChanged` on a child path under the symlink can miss).
      system.activationScripts.${copyUnit} = {
        deps = ["agenix"];
        text = ''
          if [ -e ${lib.escapeShellArg effectiveSourcePath} ] && ${
            if manageDir
            then "true"
            else "[ -d ${lib.escapeShellArg dirStr} ]"
          }; then
          ${copyScript}
          fi
        '';
      };
      systemd.paths.${copyUnit} = {
        description = "Watch ${effectiveSourcePath} for ${name} secret rotations";
        wantedBy = ["multi-user.target"];
        pathConfig = {
          PathChanged = effectiveSourcePath;
          Unit = "${copyUnit}.service";
        };
      };
      systemd.services =
        {
          ${copyUnit} = {
            description = "Materialize private runtime secret file ${name}";
            after = lib.optionals manageDir ["systemd-tmpfiles-setup.service"];
            wantedBy = ["multi-user.target"] ++ map (s: "${s}.service") services;
            before = map (s: "${s}.service") services;
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = false;
            };
            script = copyScript;
          };
        }
        // lib.genAttrs services (_: {
          after = ["${copyUnit}.service"];
          requires = ["${copyUnit}.service"];
        });
    };
  in
    assert lib.assertMsg (isCanonicalAbsPath pathStr)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path `${pathStr}` must be a canonical absolute non-root path";
    assert lib.assertMsg (!(lib.hasPrefix "${builtins.storeDir}/" pathStr))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path must be a runtime path, not in ${builtins.storeDir}";
    assert lib.assertMsg (isCanonicalAbsPath effectiveSourcePath && !(lib.hasPrefix "${builtins.storeDir}/" effectiveSourcePath))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): sourcePath `${effectiveSourcePath}` must be a canonical absolute runtime path, not in ${builtins.storeDir}";
    assert lib.assertMsg (isCanonicalAbsPath dirStr)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): dir `${dirStr}` must be a canonical absolute non-root path";
    assert lib.assertMsg (!manageDir || !(builtins.elem dirStr sharedSystemDirs))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): manageDir = true refuses shared system directory `${dirStr}`";
    assert lib.assertMsg (validMode mode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): mode `${toString mode}` must be a 3- or 4-digit octal string";
    assert lib.assertMsg (validMode effectiveDirMode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): dirMode `${toString effectiveDirMode}` must be a 3- or 4-digit octal string";
    assert lib.assertMsg (source != null || (sourcePath != null && pkgs != null))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): when `source` is omitted, pass both `sourcePath` and `pkgs` for atomic replacement"; {
      path = pathStr;
      dir = dirStr;
      inherit secretName tmpfilesName;
      sourcePath =
        if source != null
        then pathStr
        else effectiveSourcePath;
      config = ageConfig // dirTmpfilesConfig // copyServiceConfig;
    };

  # Pure path-only systemd `LoadCredential` / `%d/<name>` binding helper.
  #
  # Never accepts secret content and rejects Nix store paths so credentials are
  # only ever bound from runtime secret files (e.g. `config.age.secrets.<name>.path`).
  mkCredentialBinding = {
    name,
    path,
    services ? [],
  }: let
    validName =
      builtins.isString name
      && name != ""
      && builtins.match "[A-Za-z0-9._-]+" name != null;
    pathStr = toString path;
    validPath =
      isCanonicalAbsPath pathStr
      && !(lib.hasPrefix "${builtins.storeDir}/" pathStr);
    loadCredential = "${name}:${pathStr}";
    unitPath = "%d/${name}";
    runtimePath = "\${CREDENTIALS_DIRECTORY}/${name}";
  in
    assert lib.assertMsg validName
    "secret-manager.lib.mkCredentialBinding: credential name `${toString name}` must match [A-Za-z0-9._-]+";
    assert lib.assertMsg validPath
    "secret-manager.lib.mkCredentialBinding: path `${pathStr}` must be an absolute runtime path (not in ${builtins.storeDir})"; {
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
