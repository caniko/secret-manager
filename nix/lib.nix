{lib}: let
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
  in
    assert lib.assertMsg (effectiveVars == null || builtins.all validShellIdent effectiveVars)
    "secret-manager.lib.mkDependentGenerator (${name}): dependency variable names must be valid POSIX shell identifiers";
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
        vars =
          if effectiveVars != null
          then effectiveVars
          else builtins.genList (i: "dep_${toString (i + 1)}") depCount;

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

        decryptOne = idx: dep: let
          varName = builtins.elemAt vars idx;
          depFileVar =
            if depCount == 1
            then "dep"
            else "dep_${toString (idx + 1)}";
          depRef = "$" + depFileVar;
          varRef = "$" + varName;
        in ''
          ${depFileVar}=${lib.escapeShellArg dep.file}
          if [ ! -s "${depRef}" ]; then
            echo ${lib.escapeShellArg "${name}: ${depLabel} secret "}"${depRef}"${lib.escapeShellArg " is missing; run `"}${lib.escapeShellArg rotateCommand}${lib.escapeShellArg "` on it first"} >&2
            exit 1
          fi
          ${varName}=$(${decrypt} "${depRef}") || exit 1
          ${lib.optionalString (!allowEmpty) ''
            if [ -z "${varRef}" ]; then
              echo ${lib.escapeShellArg "${name}: ${depLabel} secret "}"${depRef}"${lib.escapeShellArg " decrypted to nothing"} >&2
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
    name,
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
      then throw "mkSecret ${name}: generator name must not be empty"
      else if generator == "passphrase" || generator == "strong-passphrase"
      then
        if length == 32
        then "strong-passphrase"
        else if length == 48
        then "strong-passphrase-48"
        else if length == 64
        then "strong-passphrase-64"
        else throw "mkSecret ${name}: passphrase length must be 32|48|64"
      else if generator == "ssh-key" || generator == "ssh-ed25519"
      then
        if algorithm == "ed25519"
        then "ssh-ed25519-pub"
        else if algorithm == "rsa"
        then "ssh-rsa-pub"
        else throw "mkSecret ${name}: ssh algorithm must be ed25519|rsa"
      else generator
    else throw "mkSecret ${name}: generator must be a string, function, attrset, or null";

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

    generatorIsAttrs = builtins.isAttrs generator;

    rawGeneratorScript =
      if generatorIsAttrs
      then generator.script or (throw "mkSecret ${name}: generator attrset must set `script`")
      else generator;

    generatorScript = resolveGeneratorScript {
      inherit name algorithm length;
      generator = rawGeneratorScript;
    };

    generatorConfig =
      if generator == null
      then
        if dependencies != null
        then throw "mkSecret ${name}: `dependencies` requires `generator`"
        else null
      else if generatorIsAttrs
      then
        if dependencies != null && generator ? dependencies
        then throw "mkSecret ${name}: set `dependencies` either on `generator.dependencies` or as top-level `dependencies`, not both"
        else
          generator
          // {script = generatorScript;}
          // lib.optionalAttrs (dependencies != null) {inherit dependencies;}
      else
        {script = generatorScript;}
        // lib.optionalAttrs (dependencies != null) {inherit dependencies;};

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

  # Generic private runtime secret-file helper for Paradigm 2 owned flakes.
  #
  # Materializes a private regular file via `systemd.tmpfiles.settings` (`C+`)
  # with private defaults (`0400` file, `0700` dir or `0750` when `owner != group`),
  # avoiding world-readable `0444` runner defaults. When `source` (rekeyFile) is
  # supplied, also declares `age.secrets.${secretName}`.
  mkRuntimeSecretFile = {
    name,
    path,
    source ? null,
    secretName ? name,
    sourcePath ? null,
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
    manageDir ? true,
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

    generatorIsAttrs = builtins.isAttrs generator;
    rawGeneratorScript =
      if generatorIsAttrs
      then generator.script or (throw "mkRuntimeSecretFile ${name}: generator attrset must set `script`")
      else generator;
    generatorScript = resolveGeneratorScript {
      inherit name algorithm length;
      generator = rawGeneratorScript;
    };
    generatorConfig =
      if generator == null
      then
        if dependencies != null
        then throw "mkRuntimeSecretFile ${name}: `dependencies` requires `generator`"
        else null
      else if generatorIsAttrs
      then
        if dependencies != null && generator ? dependencies
        then throw "mkRuntimeSecretFile ${name}: set `dependencies` either on `generator.dependencies` or as top-level `dependencies`, not both"
        else
          generator
          // {script = generatorScript;}
          // lib.optionalAttrs (dependencies != null) {inherit dependencies;}
      else
        {script = generatorScript;}
        // lib.optionalAttrs (dependencies != null) {inherit dependencies;};

    tmpfilesRules =
      lib.optionalAttrs manageDir {
        ${dirStr}.d = {
          mode = effectiveDirMode;
          user = owner;
          inherit group;
        };
      }
      // {
        ${pathStr}."C+" = {
          argument = effectiveSourcePath;
          inherit mode group;
          user = owner;
        };
      };

    ageConfig = lib.optionalAttrs (source != null) {
      age.secrets.${secretName} = lib.filterAttrs (_: v: v != null) ({
          name = lib.mkDefault (secretFileName secretName);
          rekeyFile = source;
          inherit owner group mode intermediary;
        }
        // lib.optionalAttrs (generatorConfig != null) {
          generator = generatorConfig;
        }
        // lib.optionalAttrs (settings != null) {
          inherit settings;
        });
    };
  in
    assert lib.assertMsg (lib.hasPrefix "/" pathStr && pathStr != "/")
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path must be an absolute non-root path";
    assert lib.assertMsg (!(lib.hasPrefix "${builtins.storeDir}/" pathStr))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): path must be a runtime path, not in ${builtins.storeDir}";
    assert lib.assertMsg (lib.hasPrefix "/" effectiveSourcePath && !(lib.hasPrefix "${builtins.storeDir}/" effectiveSourcePath))
    "secret-manager.lib.mkRuntimeSecretFile (${name}): sourcePath must be an absolute runtime path, not in ${builtins.storeDir}";
    assert lib.assertMsg (lib.hasPrefix "/" dirStr)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): dir must be an absolute path";
    assert lib.assertMsg (validMode mode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): mode `${toString mode}` must be a 3- or 4-digit octal string";
    assert lib.assertMsg (validMode effectiveDirMode)
    "secret-manager.lib.mkRuntimeSecretFile (${name}): dirMode `${toString effectiveDirMode}` must be a 3- or 4-digit octal string"; {
      path = pathStr;
      dir = dirStr;
      inherit secretName tmpfilesName;
      sourcePath = effectiveSourcePath;
      config =
        ageConfig
        // {
          systemd.tmpfiles.settings.${tmpfilesName} = tmpfilesRules;
        };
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
      lib.hasPrefix "/" pathStr
      && pathStr != "/"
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
  mkTokenImportApp = import ./token-import.nix;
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
