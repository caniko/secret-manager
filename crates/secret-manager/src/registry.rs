use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::io::{validate_ident, validate_slug};
use crate::pkl;
use crate::render::nix_string;

#[derive(Subcommand, Debug)]
pub enum RegistryCmd {
    /// Validate and summarize a Pkl secret registry.
    Check(CheckArgs),
    /// Export a Pkl secret registry to JSON or Nix.
    Export(ExportArgs),
}

#[derive(Subcommand, Debug)]
pub enum RunnerEnvCmd {
    /// Append a runner file-env target to a Pkl secret registry.
    Add(RunnerEnvAddArgs),
}

#[derive(Args, Debug)]
pub struct CheckArgs {
    /// Pkl registry to evaluate.
    #[arg(long, value_name = "PATH")]
    pub input: PathBuf,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// Pkl registry to evaluate.
    #[arg(long, value_name = "PATH")]
    pub input: PathBuf,

    /// Output format.
    #[arg(long, value_enum)]
    pub format: ExportFormat,

    /// Output path. Use `-` for stdout.
    #[arg(long, value_name = "PATH")]
    pub output: PathBuf,
}

#[derive(Args, Debug)]
pub struct RunnerEnvAddArgs {
    /// Pkl registry to update.
    #[arg(long, value_name = "PATH")]
    pub registry: PathBuf,

    /// Registry entry id.
    #[arg(long)]
    pub id: String,

    /// Agenix secret path, relative to the data repository root.
    #[arg(long)]
    pub secret: String,

    /// Runner instance name, for example `codeberg` or `nixTrusted`.
    #[arg(long = "instance", num_args = 1..)]
    pub instances: Vec<String>,

    /// Job-visible environment variable that points to the mounted secret file.
    #[arg(long)]
    pub env: String,

    /// Registry scope to append the entry to (defaults to the sole scope or `"default"`).
    #[arg(long)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    Json,
    Nix,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRegistry {
    #[serde(default)]
    pub scopes: BTreeMap<String, EnvRegistry>,
    /// Deprecated legacy consumer projection; prefer `scopes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_personal_pc_env: Option<EnvRegistry>,
    /// Deprecated legacy consumer projection; prefer `scopes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_personal_pc_env: Option<EnvRegistry>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct EnvRegistry {
    #[serde(default)]
    pub encrypted: BTreeMap<String, EncryptedSecret>,
    #[serde(default)]
    pub plain: BTreeMap<String, PlainSecret>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Source {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncTarget {
    pub target: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub codeberg_user: bool,
    #[serde(
        default,
        deserialize_with = "null_to_empty_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub codeberg: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_to_empty_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub codefloe: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_to_empty_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub github: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_to_empty_environments",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub github_environments: Vec<crate::sync_targets::GithubEnvironment>,
    #[serde(
        default,
        deserialize_with = "null_to_empty_kubernetes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub kubernetes: Vec<crate::sync_targets::KubernetesDestination>,
    #[serde(
        default,
        deserialize_with = "null_to_empty_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub codeberg_orgs: Vec<String>,
    #[serde(default = "default_host", skip_serializing_if = "is_default_host")]
    pub host: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RunnerFileEnvTarget {
    pub env: String,
    #[serde(default)]
    pub instances: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSecret {
    pub source: Source,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runner_file_env: Vec<RunnerFileEnvTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copr_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlainSecret {
    pub source: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncTarget>,
}

impl RegistryCmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Check(args) => args.run(),
            Self::Export(args) => args.run(),
        }
    }
}

impl RunnerEnvCmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Add(args) => args.run(),
        }
    }
}

impl CheckArgs {
    pub fn run(self) -> Result<()> {
        let registry = load_registry(&self.input)?;
        warn_deprecated_root_scopes(&registry);
        let summary = summarize(&registry);
        println!("registry: {}", self.input.display());
        println!("scopes: {}", summary.scopes);
        println!("encrypted: {}", summary.encrypted);
        println!("plain: {}", summary.plain);
        println!("sync targets: {}", summary.sync_targets);
        println!(
            "runner file env targets: {}",
            summary.runner_file_env_targets
        );
        Ok(())
    }
}

impl ExportArgs {
    pub fn run(self) -> Result<()> {
        let registry = load_registry(&self.input)?;
        warn_deprecated_root_scopes(&registry);
        let body = match self.format {
            ExportFormat::Json => serde_json::to_string_pretty(&registry)? + "\n",
            ExportFormat::Nix => render_registry_nix(&registry, &self.input),
        };
        if self.output.as_os_str() == "-" {
            print!("{body}");
        } else {
            fs::write(&self.output, body)
                .with_context(|| format!("writing {}", self.output.display()))?;
        }
        Ok(())
    }
}

impl RunnerEnvAddArgs {
    pub fn run(self) -> Result<()> {
        validate_slug(&self.id)?;
        validate_runner_env(&self.env)?;
        validate_secret_path(&self.secret)?;
        let instances = sorted_instances(&self.instances)?;
        if instances.is_empty() {
            bail!("runner file-env delivery requires at least one --instance");
        }

        let target_path = fs::canonicalize(&self.registry)
            .with_context(|| format!("resolving registry path {}", self.registry.display()))?;
        let _lock = acquire_registry_lock(&target_path)?;
        let registry = load_registry(&target_path)?;
        let scope = resolve_target_scope(&registry, self.scope.as_deref())?;
        ensure_id_absent(&registry, &self.id)?;
        let scope_exists = registry.scopes.contains_key(&scope);
        let current = fs::read_to_string(&target_path)
            .with_context(|| format!("reading {}", target_path.display()))?;
        update_and_validate_pkl_registry(
            &target_path,
            &current,
            &scope,
            scope_exists,
            &self,
            &instances,
        )?;
        eprintln!(
            "registered runner file env `{}` -> {} in scope `{}` for {}",
            self.env,
            self.secret,
            scope,
            instances.join(", ")
        );
        Ok(())
    }
}

fn warn_deprecated_root_scopes(registry: &SecretRegistry) {
    if registry.can_personal_pc_env.is_some() || registry.shared_personal_pc_env.is_some() {
        eprintln!(
            "warning: `canPersonalPcEnv` and `sharedPersonalPcEnv` are deprecated in SecretRegistry.pkl; author entries under `scopes` instead"
        );
    }
}

fn resolve_target_scope(registry: &SecretRegistry, explicit: Option<&str>) -> Result<String> {
    if let Some(scope) = explicit {
        if scope.is_empty() {
            bail!("--scope must not be empty");
        }
        return Ok(scope.to_string());
    }
    if registry.scopes.len() == 1 {
        return Ok(registry.scopes.keys().next().unwrap().clone());
    }
    if registry.scopes.is_empty() {
        return Ok("default".to_string());
    }
    // Retain the legacy `can` default for registries that carry the deprecated
    // personal-PC root projections alongside `scopes["can"]`.
    if (registry.can_personal_pc_env.is_some() || registry.shared_personal_pc_env.is_some())
        && registry.scopes.contains_key("can")
    {
        return Ok("can".to_string());
    }
    let known = registry
        .scopes
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    bail!("registry has multiple scopes ({known}); pass --scope <SCOPE>")
}

pub fn load_registry(path: &Path) -> Result<SecretRegistry> {
    let registry: SecretRegistry = pkl::load_sync(path)?;
    validate_registry(&registry)?;
    Ok(registry)
}

fn validate_registry(registry: &SecretRegistry) -> Result<()> {
    for (scope_name, scope) in &registry.scopes {
        validate_scope(scope_name, scope)?;
    }
    if let Some(scope) = &registry.can_personal_pc_env {
        validate_scope("canPersonalPcEnv", scope)?;
    }
    if let Some(scope) = &registry.shared_personal_pc_env {
        validate_scope("sharedPersonalPcEnv", scope)?;
    }
    Ok(())
}

fn validate_scope(scope_name: &str, scope: &EnvRegistry) -> Result<()> {
    for (id, entry) in &scope.encrypted {
        validate_secret_entry(scope_name, id, entry)?;
    }
    Ok(())
}

fn validate_secret_entry(scope_name: &str, id: &str, entry: &EncryptedSecret) -> Result<()> {
    if let Some(relative) = &entry.source.relative {
        validate_secret_path(relative)?;
    }
    for target in &entry.runner_file_env {
        validate_runner_env(&target.env)
            .with_context(|| format!("invalid runner file env on {scope_name}.{id}"))?;
        if target.instances.is_empty() {
            bail!("{scope_name}.{id}: runnerFileEnv target has no instances");
        }
        for instance in &target.instances {
            validate_ident(instance, "runner instance")?;
        }
    }
    Ok(())
}

fn validate_runner_env(env: &str) -> Result<()> {
    validate_ident(env, "env")?;
    if !env.ends_with("_FILE") {
        bail!("runner file-env variable `{env}` must end with _FILE");
    }
    Ok(())
}

fn validate_secret_path(path: &str) -> Result<()> {
    if path.is_empty() || path.starts_with('/') || path.contains("..") || !path.ends_with(".age") {
        bail!("secret path `{path}` must be a repo-relative .age path without `..`");
    }
    Ok(())
}

fn sorted_instances(instances: &[String]) -> Result<Vec<String>> {
    let mut sorted = BTreeSet::new();
    for instance in instances {
        validate_ident(instance, "instance")?;
        sorted.insert(instance.clone());
    }
    Ok(sorted.into_iter().collect())
}

fn ensure_id_absent(registry: &SecretRegistry, id: &str) -> Result<()> {
    for (scope_name, scope) in &registry.scopes {
        if scope.encrypted.contains_key(id) || scope.plain.contains_key(id) {
            bail!("registry id `{id}` already exists in scope `{scope_name}`");
        }
    }
    Ok(())
}

struct RegistryLock {
    file: fs::File,
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        // SAFETY: `self.file` owns a live descriptor locked by this guard.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Locate the on-disk `.git` directory for `canonical` by walking its
/// ancestors, without consulting `GIT_DIR` or other environment variables so
/// all writers targeting the same registry always share one lock file.
fn find_on_disk_git_dir(canonical: &Path) -> Option<PathBuf> {
    for ancestor in canonical.ancestors().skip(1) {
        let dot_git = ancestor.join(".git");
        let Ok(meta) = fs::symlink_metadata(&dot_git) else {
            continue;
        };
        if meta.is_dir() {
            return fs::canonicalize(&dot_git).ok();
        }
        if meta.is_file() {
            let text = fs::read_to_string(&dot_git).ok()?;
            let gitdir = text.trim().strip_prefix("gitdir:")?.trim();
            let resolved = if Path::new(gitdir).is_absolute() {
                PathBuf::from(gitdir)
            } else {
                ancestor.join(gitdir)
            };
            return fs::canonicalize(&resolved).ok();
        }
    }
    None
}

/// Derive one deterministic lock path directly from the canonical registry
/// path, independent of `GIT_DIR` or process environment variables. Inside a
/// Git repository or worktree, store the lock inside the on-disk `.git` dir so
/// working trees stay clean; otherwise fall back to a sibling dotfile.
fn registry_lock_path(registry_path: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(registry_path)
        .with_context(|| format!("resolving registry path {}", registry_path.display()))?;
    if let Some(git_dir) = find_on_disk_git_dir(&canonical) {
        let digest = fnv1a_64(canonical.as_os_str().as_encoded_bytes());
        return Ok(git_dir.join(format!("secret-manager-registry.{digest:016x}.lock")));
    }
    let parent = canonical
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("registry");
    Ok(parent.join(format!(".secret-manager-registry.{name}.lock")))
}

/// Acquire a blocking exclusive `flock` on a persistent per-registry lock file
/// so concurrent `runner-env add` invocations serialize cleanly.
fn acquire_registry_lock(registry_path: &Path) -> Result<RegistryLock> {
    let lock_path = registry_lock_path(registry_path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("opening registry lock {}", lock_path.display()))?;
    loop {
        // SAFETY: `file` owns a live descriptor for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(RegistryLock { file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err).with_context(|| format!("locking registry {}", lock_path.display()));
    }
}

fn update_and_validate_pkl_registry(
    path: &Path,
    current: &str,
    scope: &str,
    scope_exists: bool,
    args: &RunnerEnvAddArgs,
    instances: &[String],
) -> Result<()> {
    let existing_perms = fs::metadata(path)
        .with_context(|| format!("inspecting permissions of {}", path.display()))?
        .permissions();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let prefixes = candidate_class_prefixes(current, path)?;
    let scopes_span = find_top_level_scopes_span(current, path)?;
    if prefixes.is_empty() {
        bail!(
            "cannot determine SecretRegistry schema alias or `amends` header in {}; edit the registry manually",
            path.display()
        );
    }

    // Filter candidate prefixes to those whose target module may define or
    // re-export Pkl classes (failing closed on remote URIs, unreadable files,
    // or any module declaring `class`/`typealias`/`amends`/`extends`/`import`),
    // and refuse if more than one distinct schema module is referenced: `pklr`
    // does not enforce official Pkl's nominal module identity across property
    // type annotations and initializers.
    let has_inheritance = prefixes.iter().any(|c| c.prefix.is_empty());
    if let Some(inherited) = prefixes.iter().find(|c| c.prefix.is_empty()) {
        verify_inherited_scopes_chain(parent, &inherited.uri, path)?;
    }
    let schema_prefixes: Vec<(String, &CandidatePrefix)> = prefixes
        .iter()
        .filter(|c| module_may_define_classes(parent, c))
        .map(|c| (canonical_module_id(parent, &c.uri), c))
        .collect();
    if schema_prefixes.is_empty() {
        bail!(
            "cannot determine SecretRegistry schema module in {}; edit the registry manually",
            path.display()
        );
    }
    if !schema_prefixes
        .iter()
        .all(|(id, _)| id == &schema_prefixes[0].0)
    {
        bail!(
            "ambiguous SecretRegistry schema in {} (multiple distinct schema modules referenced); edit the registry manually",
            path.display()
        );
    }

    let mut last_err = None;
    for (_, candidate_prefix) in &schema_prefixes {
        let prefix = candidate_prefix.prefix.as_str();
        if let Some(span) = &scopes_span
            && !span.is_compatible_with_prefix(prefix)
        {
            last_err = Some(anyhow::anyhow!(
                "incompatible declared `scopes` type in {} for schema prefix `{prefix}`; edit the registry manually",
                path.display()
            ));
            continue;
        }
        let scope_body = render_runner_env_scope_body(
            scope,
            scope_exists,
            prefix,
            &args.id,
            &args.secret,
            &args.env,
            instances,
        );
        let candidate = splice_scopes_amendment(
            current,
            scopes_span.as_ref(),
            &scope_body,
            prefix,
            has_inheritance,
        );

        let mut temp = tempfile::Builder::new()
            .prefix(".secret-manager-registry-")
            .suffix(".pkl")
            .tempfile_in(parent)
            .with_context(|| format!("creating candidate registry in {}", parent.display()))?;
        temp.write_all(candidate.as_bytes())
            .with_context(|| format!("writing candidate registry for {}", path.display()))?;
        temp.as_file()
            .set_permissions(existing_perms.clone())
            .with_context(|| format!("preserving permissions on {}", path.display()))?;
        temp.as_file().sync_all()?;

        let updated = match load_registry(temp.path())
            .with_context(|| format!("validating updated registry for {}", path.display()))
        {
            Ok(updated) => updated,
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };
        let recorded = updated
            .scopes
            .get(scope)
            .and_then(|s| s.encrypted.get(&args.id))
            .is_some_and(|entry| {
                entry
                    .runner_file_env
                    .iter()
                    .any(|t| t.env == args.env && t.instances == instances)
            });
        if !recorded {
            last_err = Some(anyhow::anyhow!(
                "updated registry {} evaluated without recording `{}` in scope `{scope}`; refusing to modify file",
                path.display(),
                args.id
            ));
            continue;
        }

        temp.persist(path)
            .map_err(|err| anyhow::anyhow!("replacing {}: {}", path.display(), err.error))?;
        return Ok(());
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("failed to validate updated registry {}", path.display())
    }))
}

fn canonical_module_id(parent: &Path, uri: &str) -> String {
    if let Some(file_path) = uri.strip_prefix("file://") {
        return fs::canonicalize(Path::new(file_path))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| uri.to_string());
    }
    if uri.contains("://") {
        return uri.to_string();
    }
    fs::canonicalize(parent.join(uri))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| uri.to_string())
}

/// Verify that an `amends`/`extends` inheritance chain resolves locally to a
/// base module defining `SecretRegistry`'s classes (`EnvRegistry`,
/// `EncryptedSecret`, `Source`, `RunnerFileEnvTarget`) and that no module in
/// the chain narrows `scopes` to an incompatible type (such as
/// `Mapping<String, Source>`).
fn verify_inherited_scopes_chain(
    start_dir: &Path,
    initial_uri: &str,
    origin_path: &Path,
) -> Result<()> {
    let mut visited: Vec<PathBuf> = Vec::new();
    let mut cur_dir = start_dir.to_path_buf();
    let mut cur_uri = initial_uri.to_string();
    let mut found_compatible_scopes_decl = false;

    for _ in 0..8 {
        let next_path = if let Some(file_path) = cur_uri.strip_prefix("file://") {
            PathBuf::from(file_path)
        } else if cur_uri.contains("://") {
            bail!(
                "cannot verify inherited `scopes` type across remote Pkl URI `{cur_uri}` in {}; edit the registry manually",
                origin_path.display()
            );
        } else {
            cur_dir.join(&cur_uri)
        };
        let canonical = fs::canonicalize(&next_path).with_context(|| {
            format!(
                "resolving inherited Pkl module `{cur_uri}` for {}",
                origin_path.display()
            )
        })?;
        if visited.contains(&canonical) {
            bail!(
                "cyclic Pkl inheritance involving {} for {}; edit the registry manually",
                canonical.display(),
                origin_path.display()
            );
        }
        visited.push(canonical.clone());

        let src = fs::read_to_string(&canonical).with_context(|| {
            format!(
                "reading inherited Pkl module {} for {}",
                canonical.display(),
                origin_path.display()
            )
        })?;
        let cleaned = strip_pkl_comments_permissive(&src, &canonical)?;
        if contains_pkl_keyword(&cleaned, &["typealias"]) {
            bail!(
                "unsupported `typealias` in inherited Pkl module {} (referenced by {}); edit the registry manually",
                canonical.display(),
                origin_path.display()
            );
        }
        if let Some(span) = find_top_level_scopes_span_lenient(&cleaned, &canonical)? {
            if !span.is_compatible_with_prefix("") {
                bail!(
                    "incompatible inherited `scopes` type in {} (referenced by {}); edit the registry manually",
                    canonical.display(),
                    origin_path.display()
                );
            }
            if span.type_annotation.is_some() {
                found_compatible_scopes_decl = true;
            }
        }

        if let Some(parent_uri) = find_plain_inheritance_uri(&cleaned, &canonical)? {
            cur_dir = canonical
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            cur_uri = parent_uri;
            continue;
        }

        // Reached root of the inheritance chain: verify it defines the
        // SecretRegistry schema classes and a compatible `scopes` property.
        let required_classes = [
            "EnvRegistry",
            "EncryptedSecret",
            "Source",
            "RunnerFileEnvTarget",
        ];
        if !found_compatible_scopes_decl
            || !required_classes
                .iter()
                .all(|cls| has_pkl_class_decl(&cleaned, cls))
        {
            bail!(
                "inherited base module {} does not declare SecretRegistry `scopes` and schema classes for {}; edit the registry manually",
                canonical.display(),
                origin_path.display()
            );
        }
        return Ok(());
    }

    bail!(
        "Pkl inheritance chain exceeds supported depth for {}; edit the registry manually",
        origin_path.display()
    )
}

/// Skip a single-line Pkl string literal (`"..."` or `#+"..."#+`) in read-only
/// schema/parent files (such as `SecretRegistry.pkl`, which uses a single-line
/// raw regex literal in `RotationCatalogue`).
/// When `path` is `Some`, refuses triple-quoted strings, string interpolations
/// (`\(` / `\#+(`), and unterminated string literals/escapes so no scanner can
/// be desynchronized.
fn skip_any_pkl_string_end_checked(
    src: &str,
    start: usize,
    path: Option<&Path>,
) -> Result<Option<usize>> {
    let bytes = src.as_bytes();
    let mut hashes = 0usize;
    while start + hashes < bytes.len() && bytes[start + hashes] == b'#' {
        hashes += 1;
    }
    let quote_pos = start + hashes;
    if quote_pos >= bytes.len() || bytes[quote_pos] != b'"' {
        return Ok(None);
    }
    if quote_pos + 2 < bytes.len() && bytes[quote_pos + 1] == b'"' && bytes[quote_pos + 2] == b'"' {
        if let Some(path) = path {
            bail!(
                "unsupported triple-quoted Pkl string in inherited module {}; edit the registry manually",
                path.display()
            );
        }
        return Ok(Some(bytes.len()));
    }
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            if let Some(path) = path {
                bail!(
                    "unterminated Pkl string literal in inherited module {}; edit the registry manually",
                    path.display()
                );
            }
            return Ok(Some(i));
        }
        if bytes[i] == b'\\'
            && i + hashes < bytes.len()
            && (0..hashes).all(|k| bytes[i + 1 + k] == b'#')
        {
            let esc_pos = i + 1 + hashes;
            if esc_pos >= bytes.len() {
                if let Some(path) = path {
                    bail!(
                        "unterminated Pkl string escape in inherited module {}; edit the registry manually",
                        path.display()
                    );
                }
                return Ok(Some(bytes.len()));
            }
            if bytes[esc_pos] == b'(' {
                if let Some(path) = path {
                    bail!(
                        "unsupported Pkl string interpolation in inherited module {}; edit the registry manually",
                        path.display()
                    );
                }
                return Ok(Some(bytes.len()));
            }
            let ch = src[esc_pos..].chars().next().unwrap();
            i = esc_pos + ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"'
            && i + hashes < bytes.len()
            && (0..hashes).all(|k| bytes[i + 1 + k] == b'#')
        {
            return Ok(Some(i + 1 + hashes));
        }
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if let Some(path) = path {
        bail!(
            "unterminated Pkl string literal in inherited module {}; edit the registry manually",
            path.display()
        );
    }
    Ok(Some(bytes.len()))
}

fn skip_any_pkl_string_end(src: &str, start: usize) -> Option<usize> {
    skip_any_pkl_string_end_checked(src, start, None)
        .ok()
        .flatten()
}

/// Strip comments from a read-only inherited schema/parent module while
/// preserving single-line string literals (including single-line raw regexes
/// in `SecretRegistry.pkl`) and refusing backtick identifiers, triple-quoted
/// strings, interpolations, bare `#` syntax, or unterminated literals.
fn strip_pkl_comments_permissive(src: &str, path: &Path) -> Result<String> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let Some(end) = skip_pkl_block_comment(bytes, i) else {
                bail!(
                    "unterminated Pkl block comment in inherited module {}; edit the registry manually",
                    path.display()
                );
            };
            i = end;
            out.push(' ');
            continue;
        }
        if bytes[i] == b'`' {
            bail!(
                "unsupported backtick-quoted Pkl identifier in inherited module {}; edit the registry manually",
                path.display()
            );
        }
        if let Some(end) = skip_any_pkl_string_end_checked(src, i, Some(path))? {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'#' {
            bail!(
                "unsupported `#` Pkl syntax in inherited module {}; edit the registry manually",
                path.display()
            );
        }
        if bytes[i] == b'@' {
            bail!(
                "unsupported Pkl annotation in inherited module {}; edit the registry manually",
                path.display()
            );
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn find_plain_inheritance_uri(cleaned: &str, path: &Path) -> Result<Option<String>> {
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    let mut depth: usize = 0;
    let mut found: Option<String> = None;
    while i < bytes.len() {
        if let Some(end) = skip_any_pkl_string_end(cleaned, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        let at_word_start = i == 0 || is_ident_boundary_byte(bytes.get(i - 1));
        if depth == 0 && at_word_start {
            let rest = &cleaned[i..];
            let kw = if rest.starts_with("amends")
                && is_ident_boundary_byte(bytes.get(i + "amends".len()))
            {
                Some("amends")
            } else if rest.starts_with("extends")
                && is_ident_boundary_byte(bytes.get(i + "extends".len()))
            {
                Some("extends")
            } else {
                None
            };
            if let Some(kw) = kw {
                let mut j = i + kw.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let (uri, next_j) = parse_plain_pkl_uri(cleaned, j, kw, path)?;
                if found.is_some() {
                    bail!(
                        "multiple Pkl `amends`/`extends` headers in {}; edit the registry manually",
                        path.display()
                    );
                }
                found = Some(uri.to_string());
                i = next_j;
                continue;
            }
        }
        let ch = cleaned[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    Ok(found)
}

fn has_local_or_abstract_modifier_before(cleaned: &str, class_pos: usize) -> bool {
    let bytes = cleaned.as_bytes();
    let mut k = class_pos;
    loop {
        while k > 0 && bytes[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        let end = k;
        while k > 0 && !is_ident_boundary_byte(bytes.get(k - 1)) {
            k -= 1;
        }
        if k == end {
            return false;
        }
        match &cleaned[k..end] {
            "local" | "abstract" => return true,
            "open" | "external" | "hidden" | "fixed" => continue,
            _ => return false,
        }
    }
}

fn has_pkl_class_decl(cleaned: &str, class_name: &str) -> bool {
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    let mut depth: usize = 0;
    while i < bytes.len() {
        if let Some(end) = skip_any_pkl_string_end(cleaned, i) {
            i = end;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        let at_word_start = i == 0 || is_ident_boundary_byte(bytes.get(i - 1));
        if depth == 0
            && at_word_start
            && cleaned[i..].starts_with("class")
            && is_ident_boundary_byte(bytes.get(i + "class".len()))
            && !has_local_or_abstract_modifier_before(cleaned, i)
        {
            let mut j = i + "class".len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if cleaned[j..].starts_with(class_name)
                && is_ident_boundary_byte(bytes.get(j + class_name.len()))
            {
                return true;
            }
        }
        let ch = cleaned[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    false
}

/// Find a top-level `scopes` declaration (with optional `: <Type>` and/or
/// `= new Mapping<...> { ... }`) in a comment-stripped parent module, even
/// when declared without an initializer (`scopes: Mapping<String, Source>`)
/// or preceded by another declaration on the same line.
fn find_top_level_scopes_span_lenient(cleaned: &str, path: &Path) -> Result<Option<ScopesSpan>> {
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    let mut depth: usize = 0;
    let mut found: Option<ScopesSpan> = None;
    while i < bytes.len() {
        if let Some(end) = skip_any_pkl_string_end(cleaned, i) {
            i = end;
            continue;
        }
        let at_word_start = i == 0 || is_ident_boundary_byte(bytes.get(i - 1));
        let preceded_by_dot = i > 0 && bytes[i - 1] == b'.';
        if depth == 0
            && at_word_start
            && !preceded_by_dot
            && cleaned[i..].starts_with("scopes")
            && is_ident_boundary_byte(bytes.get(i + "scopes".len()))
        {
            let mut peek = i + "scopes".len();
            while peek < bytes.len() && bytes[peek].is_ascii_whitespace() {
                peek += 1;
            }
            if matches!(bytes.get(peek), Some(b':' | b'=' | b'{')) {
                let mut j = peek;
                let mut colon_pos = None;
                let mut equals_pos = None;
                let mut parsed: Option<ScopesSpan> = None;
                while j < bytes.len() {
                    if let Some(end) = skip_any_pkl_string_end(cleaned, j) {
                        j = end;
                        continue;
                    }
                    match bytes[j] {
                        b':' if colon_pos.is_none() && equals_pos.is_none() => colon_pos = Some(j),
                        b'=' if equals_pos.is_none() => equals_pos = Some(j),
                        b'{' => {
                            let type_annotation = colon_pos.map(|c| {
                                cleaned[c + 1..equals_pos.unwrap_or(j)].trim().to_string()
                            });
                            let rhs_mapping_type = match equals_pos {
                                Some(eq) => {
                                    match classify_scopes_rhs_header(&cleaned[eq + 1..j], path) {
                                        ScopesRhsKind::BareNew => None,
                                        ScopesRhsKind::TypedOrSuper(ty) => ty,
                                        ScopesRhsKind::Unsupported => bail!(
                                            "unsupported inherited `scopes` expression in {}; edit the registry manually",
                                            path.display()
                                        ),
                                    }
                                }
                                None => None,
                            };
                            parsed = Some(ScopesSpan {
                                open_brace: j,
                                close_end: j,
                                is_amendment_block: equals_pos.is_none(),
                                needs_mapping_type: false,
                                type_annotation,
                                rhs_mapping_type,
                            });
                            break;
                        }
                        b'\n' | b'\r' | b';' => {
                            // Type-only declaration without initializer, e.g.
                            // `scopes: Mapping<String, Source>`.
                            if let Some(c) = colon_pos
                                && equals_pos.is_none()
                            {
                                let type_annotation = Some(cleaned[c + 1..j].trim().to_string());
                                parsed = Some(ScopesSpan {
                                    open_brace: j,
                                    close_end: j,
                                    is_amendment_block: false,
                                    needs_mapping_type: false,
                                    type_annotation,
                                    rhs_mapping_type: None,
                                });
                                break;
                            }
                            if equals_pos.is_some() {
                                bail!(
                                    "unsupported inherited `scopes` expression in {}; edit the registry manually",
                                    path.display()
                                );
                            }
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if parsed.is_none() {
                    if let Some(c) = colon_pos
                        && equals_pos.is_none()
                    {
                        let type_annotation = Some(cleaned[c + 1..].trim().to_string());
                        parsed = Some(ScopesSpan {
                            open_brace: bytes.len(),
                            close_end: bytes.len(),
                            is_amendment_block: false,
                            needs_mapping_type: false,
                            type_annotation,
                            rhs_mapping_type: None,
                        });
                    } else if equals_pos.is_some() {
                        bail!(
                            "unsupported inherited `scopes` expression in {}; edit the registry manually",
                            path.display()
                        );
                    }
                }
                if let Some(span) = parsed {
                    if found.is_some() {
                        bail!(
                            "multiple inherited `scopes` declarations in {}; edit the registry manually",
                            path.display()
                        );
                    }
                    found = Some(span);
                }
                i = j;
                continue;
            }
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        let ch = cleaned[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    Ok(found)
}

/// Return true if the candidate module may define or re-export Pkl classes
/// (including empty classes like `class EnvRegistry {}`, older schema versions
/// without `runnerFileEnv`, or remote URIs). Only returns false when the target
/// is a readable local file that passes strict lexing and contains zero
/// `class`, `typealias`, `amends`, `extends`, or `import` keywords.
fn module_may_define_classes(parent: &Path, candidate: &CandidatePrefix) -> bool {
    let local_path = if let Some(file_path) = candidate.uri.strip_prefix("file://") {
        PathBuf::from(file_path)
    } else if candidate.uri.contains("://") {
        return true;
    } else {
        parent.join(&candidate.uri)
    };
    let Ok(src) = fs::read_to_string(&local_path) else {
        return true;
    };
    let Ok(stripped) = strip_pkl_comments_strict(&src, &local_path) else {
        return true;
    };
    contains_pkl_keyword(
        &stripped,
        &["class", "typealias", "amends", "extends", "import"],
    )
}

fn contains_pkl_keyword(stripped: &str, keywords: &[&str]) -> bool {
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = skip_any_pkl_string_end(stripped, i) {
            i = end;
            continue;
        }
        let at_word_start = i == 0 || is_ident_boundary_byte(bytes.get(i - 1));
        if at_word_start {
            let rest = &stripped[i..];
            for kw in keywords {
                if rest.starts_with(kw) && is_ident_boundary_byte(bytes.get(i + kw.len())) {
                    return true;
                }
            }
        }
        let ch = stripped[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    false
}

struct ScopesSpan {
    /// Byte offset of the first `{` of the top-level `scopes` block.
    open_brace: usize,
    /// Byte offset immediately after the last closing `}` (including chained `{ ... }`).
    close_end: usize,
    /// True when written as `scopes { ... }` without `=` (normalized to
    /// `scopes = (super.scopes) { ... }` when inheriting, or
    /// `scopes = new Mapping<String, <prefix>EnvRegistry> { ... }` when standalone).
    is_amendment_block: bool,
    /// True when written with bare `= new { ... }` (rewritten to `= new Mapping { ... }`
    /// so official Pkl can infer the amended parent type across chained `{ ... }`).
    needs_mapping_type: bool,
    /// Optional declared type annotation on `scopes` (comment-stripped).
    type_annotation: Option<String>,
    /// Optional explicit `Mapping<...>` type on the RHS `new Mapping<...>` initializer.
    rhs_mapping_type: Option<String>,
}

impl ScopesSpan {
    fn is_compatible_with_prefix(&self, prefix: &str) -> bool {
        let check = |ty: &str| is_compatible_scopes_type(ty, prefix);
        self.type_annotation.as_deref().is_none_or(check)
            && self.rhs_mapping_type.as_deref().is_none_or(check)
    }
}

fn is_compatible_scopes_type(ty: &str, prefix: &str) -> bool {
    let compact: String = ty.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == "Mapping"
        || compact == "Any"
        || compact == format!("Mapping<String,{prefix}EnvRegistry>")
        || compact == format!("Mapping<Any,{prefix}EnvRegistry>")
}

/// Insert a `{ ... }` amendment onto an existing top-level `scopes` definition
/// so both official Pkl and `pklr` accept the updated module without duplicate
/// `scopes` definitions, or append a `scopes` definition when absent.
fn splice_scopes_amendment(
    current: &str,
    span: Option<&ScopesSpan>,
    scope_body: &str,
    class_prefix: &str,
    has_inheritance: bool,
) -> String {
    if let Some(span) = span {
        let mut out = String::with_capacity(current.len() + scope_body.len() + 128);
        if span.is_amendment_block {
            out.push_str(&current[..span.open_brace]);
            if has_inheritance {
                out.push_str("= (super.scopes) ");
            } else {
                out.push_str(&format!(
                    "= new Mapping<String, {class_prefix}EnvRegistry> "
                ));
            }
            out.push_str(&current[span.open_brace..span.close_end]);
        } else if span.needs_mapping_type {
            out.push_str(&current[..span.open_brace]);
            if !out.ends_with(|c: char| c.is_ascii_whitespace()) {
                out.push(' ');
            }
            out.push_str(&format!("Mapping<String, {class_prefix}EnvRegistry> "));
            out.push_str(&current[span.open_brace..span.close_end]);
        } else {
            out.push_str(&current[..span.close_end]);
        }
        out.push_str(" {\n  // Added by `secret-manager forgejo runner-env add`.\n");
        out.push_str(scope_body);
        out.push('}');
        out.push_str(&current[span.close_end..]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }

    let mut out = current.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if has_inheritance {
        out.push_str("\n// Added by `secret-manager forgejo runner-env add`.\nscopes {\n");
    } else {
        out.push_str(&format!(
            "\n// Added by `secret-manager forgejo runner-env add`.\nscopes: Mapping<String, {class_prefix}EnvRegistry> = new Mapping<String, {class_prefix}EnvRegistry> {{\n"
        ));
    }
    out.push_str(scope_body);
    out.push_str("}\n");
    out
}

/// Advance past a Pkl block comment starting at `/*` (Pkl block comments are
/// non-nested and close at the first `*/`), returning the byte offset
/// immediately after `*/` or `None` if unterminated.
fn skip_pkl_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

/// Strip Pkl `//` line comments (terminated by LF or CR) and non-nested
/// `/* ... */` block comments under the strict-refusal grammar: only plain
/// single-line interpolation-free `"..."` string literals are allowed;
/// shebangs/raw strings (`#`), backtick identifiers, triple-quoted strings
/// (`"""..."""`), string interpolations (`\(`), and unterminated strings or
/// block comments are refused before rewriting.
fn strip_pkl_comments_strict(src: &str, path: &Path) -> Result<String> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let Some(end) = skip_pkl_block_comment(bytes, i) else {
                bail!(
                    "unterminated Pkl block comment in {}; edit the registry manually",
                    path.display()
                );
            };
            i = end;
            out.push(' ');
            continue;
        }
        if bytes[i] == b'`' {
            bail!(
                "unsupported backtick-quoted Pkl identifier in {}; edit the registry manually",
                path.display()
            );
        }
        if bytes[i] == b'#' {
            bail!(
                "unsupported raw-string Pkl syntax in {}; edit the registry manually",
                path.display()
            );
        }
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') && bytes.get(i + 2) == Some(&b'"') {
                bail!(
                    "unsupported triple-quoted Pkl string in {}; edit the registry manually",
                    path.display()
                );
            }
            out.push('"');
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                let ch = src[i..].chars().next().unwrap();
                if ch == '\n' || ch == '\r' {
                    bail!(
                        "unterminated Pkl string literal in {}; edit the registry manually",
                        path.display()
                    );
                }
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' {
                    if i >= bytes.len() {
                        bail!(
                            "unterminated Pkl string escape in {}; edit the registry manually",
                            path.display()
                        );
                    }
                    let esc = src[i..].chars().next().unwrap();
                    if esc == '(' {
                        bail!(
                            "unsupported Pkl string interpolation in {}; edit the registry manually",
                            path.display()
                        );
                    }
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                bail!(
                    "unterminated Pkl string literal in {}; edit the registry manually",
                    path.display()
                );
            }
            continue;
        }
        if bytes[i] == b'@' {
            bail!(
                "unsupported Pkl annotation in {}; edit the registry manually",
                path.display()
            );
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

enum ScopesRhsKind {
    Unsupported,
    BareNew,
    TypedOrSuper(Option<String>),
}

/// Classify the RHS header between `=` and the opening `{` of a top-level
/// `scopes` assignment (`new`, `new Mapping`, `new Mapping<...>`,
/// `(super.scopes)`), rejecting conditionals or arbitrary expressions.
fn classify_scopes_rhs_header(header: &str, path: &Path) -> ScopesRhsKind {
    let Ok(cleaned) = strip_pkl_comments_strict(header, path) else {
        return ScopesRhsKind::Unsupported;
    };
    let trimmed = cleaned.trim();
    if trimmed == "new" {
        return ScopesRhsKind::BareNew;
    }
    if trimmed == "(super.scopes)" || trimmed == "super.scopes" {
        return ScopesRhsKind::TypedOrSuper(None);
    }
    if let Some(rest) = trimmed.strip_prefix("new")
        && rest.starts_with(char::is_whitespace)
    {
        let ty = rest.trim();
        if ty == "Mapping" || (ty.starts_with("Mapping<") && ty.ends_with('>')) {
            return ScopesRhsKind::TypedOrSuper(Some(ty.to_string()));
        }
    }
    ScopesRhsKind::Unsupported
}

/// Find the span of a top-level `scopes` property (including any chained
/// `{ ... }` object amendments). Returns `Err` if a top-level `scopes`
/// definition uses an unsupported expression form (such as `if (...) ...`).
fn find_top_level_scopes_span(src: &str, path: &Path) -> Result<Option<ScopesSpan>> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut depth: usize = 0;
    let mut line_start = true;
    let mut in_scopes = false;
    let mut colon_pos: Option<usize> = None;
    let mut equals_pos: Option<usize> = None;
    let mut needs_mapping_type = false;
    let mut type_annotation: Option<String> = None;
    let mut rhs_mapping_type: Option<String> = None;
    let mut first_open_brace: Option<usize> = None;
    let mut scopes_body_started = false;
    let mut last_scopes_close: Option<usize> = None;

    while i < bytes.len() {
        // Skip line comments (terminated by LF or CR).
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Skip non-nested block comments.
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let Some(end) = skip_pkl_block_comment(bytes, i) else {
                bail!(
                    "unterminated Pkl block comment in {}; edit the registry manually",
                    path.display()
                );
            };
            i = end;
            continue;
        }
        // Skip plain string literals (strict preflight already rejected raw,
        // triple-quoted, and interpolated strings).
        if bytes[i] == b'"' {
            i = skip_plain_pkl_string(bytes, i);
            line_start = false;
            continue;
        }

        if depth == 0
            && let (Some(open_brace), Some(close_end)) = (first_open_brace, last_scopes_close)
        {
            if bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' {
                    line_start = true;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'{' {
                // Chained amendment `{ ... }` belonging to the same `scopes` property.
                depth = 1;
                in_scopes = true;
                scopes_body_started = true;
                i += 1;
                line_start = false;
                continue;
            }
            return Ok(Some(ScopesSpan {
                open_brace,
                close_end,
                is_amendment_block: equals_pos.is_none(),
                needs_mapping_type,
                type_annotation,
                rhs_mapping_type,
            }));
        }

        if depth == 0 && line_start {
            if bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r' {
                i += 1;
                continue;
            }
            if bytes[i] == b'\n' {
                i += 1;
                continue;
            }
            for modifier in ["fixed", "hidden"] {
                if src[i..].starts_with(modifier)
                    && bytes
                        .get(i + modifier.len())
                        .is_some_and(|b| b.is_ascii_whitespace())
                {
                    i += modifier.len();
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    break;
                }
            }
            if src[i..].starts_with("scopes") {
                let after = i + "scopes".len();
                let next_ok = bytes.get(after).is_some_and(|b| {
                    b.is_ascii_whitespace()
                        || matches!(b, b':' | b'=' | b'{')
                        || (*b == b'/' && matches!(bytes.get(after + 1), Some(b'/' | b'*')))
                });
                if next_ok {
                    in_scopes = true;
                    colon_pos = None;
                    equals_pos = None;
                    type_annotation = None;
                    rhs_mapping_type = None;
                    first_open_brace = None;
                    scopes_body_started = false;
                    i = after;
                    line_start = false;
                    continue;
                }
            }
            line_start = false;
        } else if depth == 0
            && !in_scopes
            && (i == 0 || is_ident_boundary_byte(bytes.get(i - 1)))
            && !(i > 0 && bytes[i - 1] == b'.')
            && src[i..].starts_with("scopes")
            && is_ident_boundary_byte(bytes.get(i + "scopes".len()))
        {
            let mut peek = i + "scopes".len();
            while peek < bytes.len() && bytes[peek].is_ascii_whitespace() {
                peek += 1;
            }
            if matches!(bytes.get(peek), Some(b':' | b'=' | b'{'))
                || (bytes.get(peek) == Some(&b'/')
                    && matches!(bytes.get(peek + 1), Some(b'/' | b'*')))
            {
                bail!(
                    "unsupported inline `scopes` syntax in {}; edit the registry manually",
                    path.display()
                );
            }
        }

        match bytes[i] {
            b':' if in_scopes
                && !scopes_body_started
                && equals_pos.is_none()
                && colon_pos.is_none() =>
            {
                colon_pos = Some(i);
            }
            b'=' if in_scopes && !scopes_body_started && equals_pos.is_none() => {
                if let Some(colon) = colon_pos {
                    let cleaned = strip_pkl_comments_strict(&src[colon + 1..i], path)?;
                    type_annotation = Some(cleaned.trim().to_string());
                }
                equals_pos = Some(i);
            }
            b'{' => {
                if in_scopes && first_open_brace.is_none() {
                    if let Some(eq) = equals_pos {
                        let header = &src[eq + 1..i];
                        match classify_scopes_rhs_header(header, path) {
                            ScopesRhsKind::BareNew => {
                                needs_mapping_type = true;
                                rhs_mapping_type = None;
                            }
                            ScopesRhsKind::TypedOrSuper(ty) => {
                                needs_mapping_type = false;
                                rhs_mapping_type = ty;
                            }
                            ScopesRhsKind::Unsupported => bail!(
                                "unsupported top-level `scopes` expression in {}; edit the registry manually",
                                path.display()
                            ),
                        }
                    } else if let Some(colon) = colon_pos {
                        let cleaned = strip_pkl_comments_strict(&src[colon + 1..i], path)?;
                        type_annotation = Some(cleaned.trim().to_string());
                    }
                    first_open_brace = Some(i);
                }
                depth += 1;
                if in_scopes {
                    scopes_body_started = true;
                }
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if in_scopes && scopes_body_started && depth == 0 {
                    last_scopes_close = Some(i + 1);
                    in_scopes = false;
                }
            }
            b'\n' | b'\r' => {
                line_start = true;
            }
            b';' if depth == 0 && !in_scopes => {
                line_start = true;
            }
            _ => {}
        }
        i += 1;
    }

    if in_scopes {
        bail!(
            "unsupported top-level `scopes` expression in {}; edit the registry manually",
            path.display()
        );
    }

    Ok(match (first_open_brace, last_scopes_close) {
        (Some(open_brace), Some(close_end)) => Some(ScopesSpan {
            open_brace,
            close_end,
            is_amendment_block: equals_pos.is_none(),
            needs_mapping_type,
            type_annotation,
            rhs_mapping_type,
        }),
        _ => None,
    })
}

/// Advance past a plain single-line `"..."` Pkl string literal starting at `"`.
fn skip_plain_pkl_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn is_pkl_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Reject import aliases that shadow Pkl built-ins or keywords referenced by
/// generated snippets (`Mapping`, `Listing`, `String`, etc.).
fn is_reserved_pkl_alias(alias: &str) -> bool {
    matches!(
        alias,
        "Any"
            | "Boolean"
            | "DataSize"
            | "Duration"
            | "Dynamic"
            | "Float"
            | "Int"
            | "List"
            | "Listing"
            | "Map"
            | "Mapping"
            | "Module"
            | "Null"
            | "Object"
            | "Pair"
            | "Regex"
            | "Set"
            | "String"
            | "Typed"
            | "false"
            | "module"
            | "new"
            | "nothing"
            | "null"
            | "outer"
            | "super"
            | "this"
            | "true"
            | "unknown"
    )
}

fn is_ident_boundary_byte(b: Option<&u8>) -> bool {
    b.is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$' || *b >= 0x80))
}

struct CandidatePrefix {
    prefix: String,
    uri: String,
}

/// Parse a plain single-line `"..."` Pkl URI literal (no backslash escapes or
/// embedded newlines; raw, triple-quoted, and interpolated strings were already
/// rejected by `strip_pkl_comments_strict`).
fn parse_plain_pkl_uri<'a>(
    stripped: &'a str,
    start: usize,
    keyword: &str,
    path: &Path,
) -> Result<(&'a str, usize)> {
    let bytes = stripped.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        bail!(
            "unsupported Pkl `{keyword}` syntax in {}; edit the registry manually",
            path.display()
        );
    }
    let uri_start = start + 1;
    let mut j = uri_start;
    while j < bytes.len() {
        match bytes[j] {
            b'"' => return Ok((&stripped[uri_start..j], j + 1)),
            b'\\' | b'\n' | b'\r' => {
                bail!(
                    "unsupported Pkl `{keyword}` URI literal in {}; edit the registry manually",
                    path.display()
                );
            }
            _ => j += 1,
        }
    }
    bail!(
        "unterminated Pkl `{keyword}` URI literal in {}; edit the registry manually",
        path.display()
    )
}

/// Collect candidate Pkl class prefixes under a strict-refusal grammar:
/// only exact plain `import "..." [as <Ident>]` and `amends|extends "..."`
/// forms are accepted; any other Pkl syntax (raw strings `#"..."#`,
/// triple-quoted strings, backtick identifiers, string interpolations `\(...)`,
/// `import*`, nested/expression `import(...)`, duplicate aliases) is rejected
/// before writing.
fn candidate_class_prefixes(current: &str, path: &Path) -> Result<Vec<CandidatePrefix>> {
    let stripped = strip_pkl_comments_strict(current, path)?;
    if contains_pkl_keyword(&stripped, &["class", "typealias"]) {
        bail!(
            "unsupported local Pkl `class`/`typealias` declaration in {}; edit the registry manually",
            path.display()
        );
    }
    let bytes = stripped.as_bytes();
    let mut prefixes: Vec<CandidatePrefix> = Vec::new();
    let mut inheritance: Option<String> = None;
    let mut i = 0;
    let mut depth: usize = 0;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            i = skip_plain_pkl_string(bytes, i);
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }

        let at_word_start = i == 0 || is_ident_boundary_byte(bytes.get(i - 1));
        let rest = &stripped[i..];
        let matched = if at_word_start
            && rest.starts_with("import")
            && is_ident_boundary_byte(bytes.get(i + "import".len()))
        {
            Some("import")
        } else if at_word_start
            && rest.starts_with("amends")
            && is_ident_boundary_byte(bytes.get(i + "amends".len()))
        {
            Some("amends")
        } else if at_word_start
            && rest.starts_with("extends")
            && is_ident_boundary_byte(bytes.get(i + "extends".len()))
        {
            Some("extends")
        } else {
            None
        };

        if let Some(kw) = matched {
            if depth != 0 {
                bail!(
                    "unsupported nested or expression Pkl `{kw}` syntax in {}; edit the registry manually",
                    path.display()
                );
            }
            let mut j = i + kw.len();
            if kw == "import" && bytes.get(j) == Some(&b'*') {
                bail!(
                    "unsupported Pkl `import*` syntax in {}; edit the registry manually",
                    path.display()
                );
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let (uri, next_j) = parse_plain_pkl_uri(&stripped, j, kw, path)?;
            j = next_j;

            if kw == "import" {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let prefix = if stripped[j..].starts_with("as")
                    && is_ident_boundary_byte(bytes.get(j + 2))
                {
                    j += 2;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let alias_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    let alias = &stripped[alias_start..j];
                    if !is_pkl_ident(alias)
                        || !is_ident_boundary_byte(bytes.get(j))
                        || is_reserved_pkl_alias(alias)
                    {
                        bail!(
                            "unsupported Pkl `import ... as` alias `{alias}` in {}; edit the registry manually",
                            path.display()
                        );
                    }
                    format!("{alias}.")
                } else {
                    // Implicit Pkl import alias: filename stem without `.pkl`.
                    let file_part = uri.rsplit('/').next().unwrap_or(uri);
                    let stem = file_part.strip_suffix(".pkl").unwrap_or(file_part);
                    if !is_pkl_ident(stem) || is_reserved_pkl_alias(stem) {
                        bail!(
                            "unsupported implicit Pkl import alias `{uri}` in {}; edit the registry manually",
                            path.display()
                        );
                    }
                    format!("{stem}.")
                };
                if prefixes.iter().any(|c| c.prefix == prefix) {
                    bail!(
                        "duplicate Pkl import alias `{prefix}` in {}; edit the registry manually",
                        path.display()
                    );
                }
                prefixes.push(CandidatePrefix {
                    prefix,
                    uri: uri.to_string(),
                });
            } else {
                if inheritance.is_some() {
                    bail!(
                        "multiple Pkl `amends`/`extends` headers in {}; edit the registry manually",
                        path.display()
                    );
                }
                inheritance = Some(uri.to_string());
            }
            i = j;
            continue;
        }

        let ch = stripped[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    if let Some(uri) = inheritance {
        prefixes.push(CandidatePrefix {
            prefix: String::new(),
            uri,
        });
    }
    Ok(prefixes)
}

fn render_runner_env_scope_body(
    scope: &str,
    scope_exists: bool,
    class_prefix: &str,
    id: &str,
    secret: &str,
    env: &str,
    instances: &[String],
) -> String {
    let source_name = secret
        .strip_prefix("age/secrets/modules/")
        .and_then(|s| s.strip_suffix(".age"))
        .unwrap_or(id);
    let scope_lit = pkl::string_literal(scope);
    let id_lit = pkl::string_literal(id);
    let source_lit = pkl::string_literal(source_name);
    let secret_lit = pkl::string_literal(secret);
    let env_lit = pkl::string_literal(env);
    let instances_list = instances
        .iter()
        .map(|v| pkl::string_literal(v))
        .collect::<Vec<_>>()
        .join("; ");
    let entry = format!(
        "      [{id_lit}] = new {class_prefix}EncryptedSecret {{\n        source = new {class_prefix}Source {{ kind = \"module\"; name = {source_lit}; relative = {secret_lit} }}\n        runnerFileEnv = new Listing {{ new {class_prefix}RunnerFileEnvTarget {{ env = {env_lit}; instances = new Listing {{ {instances_list} }} }} }}\n      }}"
    );
    if scope_exists {
        format!("  [{scope_lit}] {{\n    encrypted {{\n{entry}\n    }}\n  }}\n")
    } else {
        format!(
            "  [{scope_lit}] = new {class_prefix}EnvRegistry {{\n    encrypted {{\n{entry}\n    }}\n  }}\n"
        )
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RegistrySummary {
    scopes: usize,
    encrypted: usize,
    plain: usize,
    sync_targets: usize,
    runner_file_env_targets: usize,
}

fn summarize(registry: &SecretRegistry) -> RegistrySummary {
    let mut summary = RegistrySummary {
        scopes: registry.scopes.len(),
        ..RegistrySummary::default()
    };
    for scope in registry.scopes.values() {
        summary.encrypted += scope.encrypted.len();
        summary.plain += scope.plain.len();
        summary.sync_targets += scope
            .encrypted
            .values()
            .filter(|entry| entry.sync.is_some())
            .count();
        summary.sync_targets += scope
            .plain
            .values()
            .filter(|entry| entry.sync.is_some())
            .count();
        summary.runner_file_env_targets += scope
            .encrypted
            .values()
            .map(|entry| entry.runner_file_env.len())
            .sum::<usize>();
    }
    summary
}

fn render_registry_nix(registry: &SecretRegistry, source: &Path) -> String {
    let mut out = format!(
        "# Generated from {}; do not edit by hand.\n{{\n",
        source.display()
    );
    // Preserve deprecated root projections only when explicitly authored in a
    // legacy registry; generic `scopes`-based registries emit only `scopes`.
    if let Some(scope) = registry.can_personal_pc_env.as_ref() {
        out.push_str("  canPersonalPcEnv = ");
        render_env_registry(&mut out, scope, 2);
        out.push_str(";\n");
    }
    if let Some(scope) = registry.shared_personal_pc_env.as_ref() {
        out.push_str("  sharedPersonalPcEnv = ");
        render_env_registry(&mut out, scope, 2);
        out.push_str(";\n");
    }
    out.push_str("  scopes = ");
    render_attrset(&mut out, registry.scopes.iter(), 1, render_env_registry);
    out.push_str(";\n");
    out.push_str("}\n");
    out
}

fn render_env_registry(out: &mut String, registry: &EnvRegistry, level: usize) {
    out.push_str("{\n");
    indent(out, level + 1);
    out.push_str("encrypted = ");
    render_attrset(out, registry.encrypted.iter(), level + 1, render_encrypted);
    out.push_str(";\n");
    indent(out, level + 1);
    out.push_str("plain = ");
    render_attrset(out, registry.plain.iter(), level + 1, render_plain);
    out.push_str(";\n");
    indent(out, level);
    out.push('}');
}

fn render_attrset<'a, T, I, F>(out: &mut String, values: I, level: usize, render: F)
where
    I: Iterator<Item = (&'a String, &'a T)>,
    T: 'a,
    F: Fn(&mut String, &'a T, usize),
{
    out.push_str("{\n");
    for (name, value) in values {
        indent(out, level + 1);
        out.push_str(&format!("{} = ", nix_attr_name(name)));
        render(out, value, level + 1);
        out.push_str(";\n");
    }
    indent(out, level);
    out.push('}');
}

fn render_encrypted(out: &mut String, entry: &EncryptedSecret, level: usize) {
    out.push_str("{\n");
    render_field(out, "source", level + 1, |out| {
        render_source(out, &entry.source, level + 1)
    });
    render_string_list_field(out, "env", &entry.env, level + 1);
    if let Some(sync) = &entry.sync {
        render_field(out, "sync", level + 1, |out| {
            render_sync(out, sync, level + 1)
        });
    }
    render_field(out, "runnerFileEnv", level + 1, |out| {
        render_list(
            out,
            &entry.runner_file_env,
            level + 1,
            render_runner_file_env,
        )
    });
    if let Some(value) = &entry.docker_registry {
        render_string_field(out, "dockerRegistry", value, level + 1);
    }
    if let Some(value) = &entry.copr_file {
        render_string_field(out, "coprFile", value, level + 1);
    }
    indent(out, level);
    out.push('}');
}

fn render_plain(out: &mut String, entry: &PlainSecret, level: usize) {
    out.push_str("{\n");
    render_string_field(out, "source", &entry.source, level + 1);
    render_string_field(out, "value", &entry.value, level + 1);
    if let Some(sync) = &entry.sync {
        render_field(out, "sync", level + 1, |out| {
            render_sync(out, sync, level + 1)
        });
    }
    indent(out, level);
    out.push('}');
}

fn render_source(out: &mut String, source: &Source, level: usize) {
    out.push_str("{\n");
    render_string_field(out, "kind", &source.kind, level + 1);
    if let Some(user) = &source.user {
        render_string_field(out, "user", user, level + 1);
    }
    render_string_field(out, "name", &source.name, level + 1);
    if let Some(relative) = &source.relative {
        render_string_field(out, "relative", relative, level + 1);
    }
    indent(out, level);
    out.push('}');
}

fn render_sync(out: &mut String, sync: &SyncTarget, level: usize) {
    out.push_str("{\n");
    render_string_field(out, "target", &sync.target, level + 1);
    render_string_field(out, "name", &sync.name, level + 1);
    render_bool_field(out, "codebergUser", sync.codeberg_user, level + 1);
    if !sync.codeberg.is_empty() {
        render_string_list_field(out, "codeberg", &sync.codeberg, level + 1);
    }
    if !sync.codefloe.is_empty() {
        render_string_list_field(out, "codefloe", &sync.codefloe, level + 1);
    }
    if !sync.github.is_empty() {
        render_string_list_field(out, "github", &sync.github, level + 1);
    }
    if !sync.github_environments.is_empty() {
        render_field(out, "githubEnvironments", level + 1, |out| {
            out.push_str("[\n");
            for destination in &sync.github_environments {
                indent(out, level + 2);
                out.push_str("{\n");
                render_string_field(out, "repository", &destination.repository, level + 3);
                render_string_field(out, "environment", &destination.environment, level + 3);
                indent(out, level + 2);
                out.push_str("}\n");
            }
            indent(out, level + 1);
            out.push(']');
        });
    }
    if !sync.kubernetes.is_empty() {
        render_field(out, "kubernetes", level + 1, |out| {
            out.push_str("[\n");
            for destination in &sync.kubernetes {
                indent(out, level + 2);
                out.push_str("{\n");
                render_string_field(out, "context", &destination.context, level + 3);
                render_string_field(out, "namespace", &destination.namespace, level + 3);
                render_string_field(out, "secret", &destination.secret, level + 3);
                let format = match destination.format {
                    crate::sync_targets::KubernetesFormat::Opaque => "opaque",
                    crate::sync_targets::KubernetesFormat::Dockerconfigjson => "dockerconfigjson",
                };
                render_string_field(out, "format", format, level + 3);
                for (name, value) in [
                    ("key", &destination.key),
                    ("registry", &destination.registry),
                    ("username", &destination.username),
                    ("fieldManager", &destination.field_manager),
                ] {
                    if let Some(value) = value {
                        render_string_field(out, name, value, level + 3);
                    }
                }
                if let Some(render) = destination.render {
                    let render = match render {
                        crate::sync_targets::KubernetesRender::Raw => "raw",
                        crate::sync_targets::KubernetesRender::Sha256Hex => "sha256-hex",
                    };
                    render_string_field(out, "render", render, level + 3);
                }
                if let Some(allow_empty) = destination.allow_empty {
                    render_bool_field(out, "allowEmpty", allow_empty, level + 3);
                }
                indent(out, level + 2);
                out.push_str("}\n");
            }
            indent(out, level + 1);
            out.push(']');
        });
    }
    if !sync.codeberg_orgs.is_empty() {
        render_string_list_field(out, "codebergOrgs", &sync.codeberg_orgs, level + 1);
    }
    render_string_field(out, "host", &sync.host, level + 1);
    indent(out, level);
    out.push('}');
}

fn render_runner_file_env(out: &mut String, target: &RunnerFileEnvTarget, level: usize) {
    out.push_str("{\n");
    render_string_field(out, "env", &target.env, level + 1);
    render_string_list_field(out, "instances", &target.instances, level + 1);
    indent(out, level);
    out.push('}');
}

fn render_list<T, F>(out: &mut String, values: &[T], level: usize, render: F)
where
    F: Fn(&mut String, &T, usize),
{
    out.push_str("[\n");
    for value in values {
        indent(out, level + 1);
        render(out, value, level + 1);
        out.push('\n');
    }
    indent(out, level);
    out.push(']');
}

fn render_field<F>(out: &mut String, name: &str, level: usize, render: F)
where
    F: FnOnce(&mut String),
{
    indent(out, level);
    out.push_str(name);
    out.push_str(" = ");
    render(out);
    out.push_str(";\n");
}

fn render_string_field(out: &mut String, name: &str, value: &str, level: usize) {
    render_field(out, name, level, |out| {
        out.push('"');
        out.push_str(&nix_string(value));
        out.push('"');
    });
}

fn render_bool_field(out: &mut String, name: &str, value: bool, level: usize) {
    render_field(out, name, level, |out| {
        out.push_str(if value { "true" } else { "false" });
    });
}

fn render_string_list_field(out: &mut String, name: &str, values: &[String], level: usize) {
    render_field(out, name, level, |out| {
        out.push('[');
        for (idx, value) in values.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push('"');
            out.push_str(&nix_string(value));
            out.push('"');
        }
        out.push(']');
    });
}

fn indent(out: &mut String, level: usize) {
    out.push_str(&"  ".repeat(level));
}

fn nix_attr_name(name: &str) -> String {
    const NIX_KEYWORDS: &[&str] = &[
        "assert", "else", "if", "in", "inherit", "let", "or", "rec", "then", "with",
    ];
    let mut chars = name.chars();
    let valid_ident = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && !NIX_KEYWORDS.contains(&name);
    if valid_ident {
        name.to_string()
    } else {
        format!("\"{}\"", nix_string(name))
    }
}

fn default_host() -> String {
    "codeberg.org".to_string()
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_default_host(value: &str) -> bool {
    value == "codeberg.org"
}

fn null_to_empty_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

fn null_to_empty_kubernetes<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::sync_targets::KubernetesDestination>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<Vec<crate::sync_targets::KubernetesDestination>>::deserialize(deserializer)?
            .unwrap_or_default(),
    )
}

fn null_to_empty_environments<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::sync_targets::GithubEnvironment>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<Vec<crate::sync_targets::GithubEnvironment>>::deserialize(deserializer)?
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_env_requires_file_suffix() {
        assert!(validate_runner_env("COPR_TOKEN_FILE").is_ok());
        assert!(validate_runner_env("COPR_TOKEN").is_err());
    }

    #[test]
    fn render_nix_includes_runner_file_env() {
        let mut registry = SecretRegistry {
            scopes: BTreeMap::new(),
            can_personal_pc_env: None,
            shared_personal_pc_env: None,
        };
        registry.scopes.insert(
            "can".to_string(),
            EnvRegistry {
                encrypted: BTreeMap::from([(
                    "copr-token".to_string(),
                    EncryptedSecret {
                        source: Source {
                            kind: "module".to_string(),
                            user: None,
                            name: "repos/coppr/token".to_string(),
                            relative: Some("age/secrets/modules/repos/coppr/token.age".to_string()),
                        },
                        env: vec!["COPR_TOKEN".to_string()],
                        sync: None,
                        runner_file_env: vec![RunnerFileEnvTarget {
                            env: "COPR_TOKEN_FILE".to_string(),
                            instances: vec!["nixTrusted".to_string()],
                        }],
                        docker_registry: None,
                        copr_file: None,
                    },
                )]),
                plain: BTreeMap::new(),
            },
        );

        let rendered = render_registry_nix(&registry, Path::new("registry.pkl"));

        assert!(rendered.contains("runnerFileEnv"));
        assert!(rendered.contains("COPR_TOKEN_FILE"));
        assert!(rendered.contains("nixTrusted"));
        assert!(!rendered.contains("canPersonalPcEnv"));
        assert!(!rendered.contains("sharedPersonalPcEnv"));
    }

    #[test]
    fn deprecated_root_projections_are_omitted_unless_explicitly_authored() {
        let mut registry = SecretRegistry {
            scopes: BTreeMap::from([("team".to_string(), EnvRegistry::default())]),
            can_personal_pc_env: None,
            shared_personal_pc_env: None,
        };
        let json = serde_json::to_value(&registry).unwrap();
        assert!(json.get("canPersonalPcEnv").is_none());
        assert!(json.get("sharedPersonalPcEnv").is_none());
        assert!(json.get("scopes").is_some());

        registry.can_personal_pc_env = Some(EnvRegistry::default());
        let legacy_nix = render_registry_nix(&registry, Path::new("legacy.pkl"));
        assert!(legacy_nix.contains("canPersonalPcEnv = "));
        assert!(!legacy_nix.contains("sharedPersonalPcEnv = "));

        let block = render_runner_env_scope_body(
            "team",
            true,
            "",
            "ci-token",
            "age/secrets/modules/ci/token.age",
            "CI_TOKEN_FILE",
            &["runnerA".to_string()],
        );
        assert!(block.contains("[\"team\"] {"));
        assert!(block.contains("new EncryptedSecret {"));
        assert!(!block.contains("[\"can\"]"));

        let new_scope_block = render_runner_env_scope_body(
            "ops",
            false,
            "S.",
            "ops-token",
            "age/secrets/modules/ops/token.age",
            "OPS_TOKEN_FILE",
            &["runnerA".to_string()],
        );
        assert!(new_scope_block.contains("[\"ops\"] = new S.EnvRegistry {"));
        assert!(!new_scope_block.contains("scopes[\"ops\"]"));
    }

    #[test]
    fn resolve_target_scope_preserves_legacy_can_default_and_disambiguates_generic() {
        let legacy = SecretRegistry {
            scopes: BTreeMap::from([
                ("can".to_string(), EnvRegistry::default()),
                ("shared".to_string(), EnvRegistry::default()),
            ]),
            can_personal_pc_env: Some(EnvRegistry::default()),
            shared_personal_pc_env: Some(EnvRegistry::default()),
        };
        assert_eq!(resolve_target_scope(&legacy, None).unwrap(), "can");

        let generic_multi = SecretRegistry {
            scopes: BTreeMap::from([
                ("alpha".to_string(), EnvRegistry::default()),
                ("beta".to_string(), EnvRegistry::default()),
            ]),
            can_personal_pc_env: None,
            shared_personal_pc_env: None,
        };
        assert!(resolve_target_scope(&generic_multi, None).is_err());
        assert_eq!(
            resolve_target_scope(&generic_multi, Some("beta")).unwrap(),
            "beta"
        );

        let generic_with_default = SecretRegistry {
            scopes: BTreeMap::from([
                ("default".to_string(), EnvRegistry::default()),
                ("team".to_string(), EnvRegistry::default()),
            ]),
            can_personal_pc_env: None,
            shared_personal_pc_env: None,
        };
        assert!(resolve_target_scope(&generic_with_default, None).is_err());
    }

    #[test]
    fn runner_env_add_rejects_conditional_scopes_and_serializes_concurrent_writers() {
        let schema = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pkl/SecretRegistry.pkl");
        let schema_str = schema.display();
        let dir = tempfile::tempdir().unwrap();

        let conditional = dir.path().join("conditional.pkl");
        let original = format!(
            "amends \"{schema_str}\"\nimport \"{schema_str}\" as S\nscopes = if (false) new {{ [\"a\"] = new S.EnvRegistry {{}} }} else new {{ [\"b\"] = new S.EnvRegistry {{}} }}\n"
        );
        fs::write(&conditional, &original).unwrap();
        assert!(
            RunnerEnvAddArgs {
                registry: conditional.clone(),
                id: "demo-token".to_string(),
                secret: "age/secrets/modules/demo-token.age".to_string(),
                instances: vec!["runnerA".to_string()],
                env: "DEMO_TOKEN_FILE".to_string(),
                scope: Some("b".to_string()),
            }
            .run()
            .is_err()
        );
        assert_eq!(fs::read_to_string(&conditional).unwrap(), original);

        let shared = dir.path().join("concurrent.pkl");
        fs::write(
            &shared,
            format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\nscopes = new {{ [\"team\"] = new S.EnvRegistry {{}} }}\n"),
        )
        .unwrap();
        let handles: Vec<_> = (0..8)
            .map(|idx| {
                let path = shared.clone();
                std::thread::spawn(move || {
                    RunnerEnvAddArgs {
                        registry: path,
                        id: format!("tok-{idx}"),
                        secret: format!("age/secrets/modules/tok-{idx}.age"),
                        instances: vec!["runnerA".to_string()],
                        env: format!("TOK_{idx}_FILE"),
                        scope: Some("team".to_string()),
                    }
                    .run()
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let loaded = load_registry(&shared).unwrap();
        for idx in 0..8 {
            assert!(
                loaded.scopes["team"]
                    .encrypted
                    .contains_key(&format!("tok-{idx}")),
                "missing concurrent entry tok-{idx}"
            );
        }
    }

    #[test]
    fn runner_env_add_evaluates_for_empty_new_existing_and_legacy_scopes() {
        let schema = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pkl/SecretRegistry.pkl");
        let schema_str = schema.display();
        let dir = tempfile::tempdir().unwrap();

        for (file, header, initial, scope) in [
            (
                "empty.pkl",
                format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\n"),
                "",
                None,
            ),
            (
                "new-named.pkl",
                format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\n"),
                "scopes = new { [\"team\"] = new S.EnvRegistry {} }\n",
                Some("ops".to_string()),
            ),
            (
                "existing.pkl",
                format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\n"),
                "scopes = new { [\"team\"] = new S.EnvRegistry {} }\n",
                Some("team".to_string()),
            ),
            (
                "amend-block.pkl",
                format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\n"),
                "scopes {\n  [\"team\"] = new S.EnvRegistry {}\n}\n",
                Some("team".to_string()),
            ),
            (
                "commented-rhs.pkl",
                format!("amends \"{schema_str}\"\nimport \"{schema_str}\" as S\n"),
                "scopes = /* note */ new {\n  [\"team\"] = new S.EnvRegistry {}\n}\n",
                Some("team".to_string()),
            ),
            (
                "legacy-canix.pkl",
                format!("import \"{schema_str}\" as S\n"),
                "scopes: Mapping<String, S.EnvRegistry> = new {\n  [\"can\"] = new S.EnvRegistry {}\n  [\"shared\"] = new S.EnvRegistry {}\n}\ncanPersonalPcEnv: S.EnvRegistry = scopes[\"can\"]\nsharedPersonalPcEnv: S.EnvRegistry = scopes[\"shared\"]\n",
                None,
            ),
            (
                "standalone-import-empty.pkl",
                format!("import \"{schema_str}\" as S\n"),
                "",
                None,
            ),
            (
                "standalone-import-block.pkl",
                format!("import \"{schema_str}\" as S\n"),
                "scopes {\n  [\"team\"] = new S.EnvRegistry {}\n}\n",
                Some("team".to_string()),
            ),
            (
                "fixed-scopes.pkl",
                format!("import \"{schema_str}\" as S\n"),
                "fixed scopes: Mapping<String, S.EnvRegistry> = new {\n  [\"team\"] = new S.EnvRegistry {}\n}\n",
                Some("team".to_string()),
            ),
        ] {
            let path = dir.path().join(file);
            fs::write(&path, format!("{header}{initial}")).unwrap();
            RunnerEnvAddArgs {
                registry: path.clone(),
                id: "demo-token".to_string(),
                secret: "age/secrets/modules/demo-token.age".to_string(),
                instances: vec!["runnerA".to_string()],
                env: "DEMO_TOKEN_FILE".to_string(),
                scope: scope.clone(),
            }
            .run()
            .unwrap();
            let loaded = load_registry(&path).unwrap();
            let expected_scope = match (file, scope.as_deref()) {
                ("legacy-canix.pkl", None) => "can",
                (_, Some(s)) => s,
                (_, None) => "default",
            };
            assert!(
                loaded.scopes[expected_scope]
                    .encrypted
                    .contains_key("demo-token"),
                "missing demo-token in {file} scope {expected_scope}"
            );
            // A second add into the same file must also evaluate cleanly.
            RunnerEnvAddArgs {
                registry: path.clone(),
                id: "second-token".to_string(),
                secret: "age/secrets/modules/second-token.age".to_string(),
                instances: vec!["runnerB".to_string()],
                env: "SECOND_TOKEN_FILE".to_string(),
                scope: Some(expected_scope.to_string()),
            }
            .run()
            .unwrap();
            let loaded_twice = load_registry(&path).unwrap();
            assert!(
                loaded_twice.scopes[expected_scope]
                    .encrypted
                    .contains_key("second-token"),
                "missing second-token in {file} scope {expected_scope}"
            );
        }
    }

    #[test]
    fn runner_env_add_supports_inherited_classes_symlinks_and_preserves_mode() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let schema = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../pkl/SecretRegistry.pkl")
            .canonicalize()
            .unwrap();
        let schema_str = schema.to_str().unwrap();
        let unrelated = dir.path().join("SecretRegistry.pkl");
        fs::write(&unrelated, "team = \"team\"\n").unwrap();
        let real = dir.path().join("registry.pkl");
        fs::write(
            &real,
            format!(
                "amends \"{schema_str}\"\nimport \"SecretRegistry.pkl\" as S\nscopes = new {{ [S.team] = new EnvRegistry {{}} }}\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("alias.pkl");
        symlink(&real, &link).unwrap();

        RunnerEnvAddArgs {
            registry: link.clone(),
            id: "demo-token".to_string(),
            secret: "age/secrets/modules/demo-token.age".to_string(),
            instances: vec!["runnerA".to_string()],
            env: "DEMO_TOKEN_FILE".to_string(),
            scope: None,
        }
        .run()
        .unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let loaded = load_registry(&real).unwrap();
        assert!(loaded.scopes["team"].encrypted.contains_key("demo-token"));

        // URI, multiline, custom-alias, and implicit imports must detect aliases accurately.
        let prefixes_of = |src: &str| -> Vec<String> {
            candidate_class_prefixes(src, Path::new("test.pkl"))
                .unwrap()
                .into_iter()
                .map(|c| c.prefix)
                .collect()
        };
        assert_eq!(
            prefixes_of("import \"package://example.com/SecretRegistry.pkl\" as S\n"),
            vec!["S."]
        );
        assert_eq!(
            prefixes_of("import \"https://example.com/SecretRegistry.pkl\" as S // trailing\n"),
            vec!["S."]
        );
        assert_eq!(
            prefixes_of("import \"SecretRegistry.pkl\" as\n  S\n"),
            vec!["S."]
        );
        assert_eq!(
            prefixes_of("import\"SecretRegistry.pkl\"as\n  Registry\n"),
            vec!["Registry."]
        );
        assert_eq!(
            prefixes_of("import \"SecretRegistry.pkl\"\n"),
            vec!["SecretRegistry."]
        );
        assert_eq!(prefixes_of("amends \"SecretRegistry.pkl\"\n"), vec![""]);
        // Unsupported import/amend forms must fail closed instead of being skipped.
        for unsupported in [
            "import #\"OtherSchema.pkl\"# as Other\n",
            "import \"OtherSchema.pkl\" as `Other`\n",
            "import \"OtherSchema.pkl\"as`Other`\n",
            "import \"\"\"OtherSchema.pkl\"\"\" as Other\n",
            "import* \"Other*.pkl\" as Others\n",
            "local other = import(\"OtherSchema.pkl\")\n",
            "amends #\"SecretRegistry.pkl\"#\n",
            "extends \"\"\"SecretRegistry.pkl\"\"\"\n",
            "import \"SecretRegistry.pkl\" as S\nnote = \"\\(import(\"OtherSchema.pkl\"))\"\n",
        ] {
            assert!(
                candidate_class_prefixes(unsupported, Path::new("unsupported.pkl")).is_err(),
                "expected refusal for: {unsupported:?}"
            );
        }
        assert!(
            find_top_level_scopes_span(
                "scopes/* note */ {\n  [\"team\"] = new EnvRegistry {}\n}\n",
                Path::new("comment.pkl"),
            )
            .unwrap()
            .is_some()
        );

        // Numeric and keyword scope names must be quoted in Nix exports.
        assert_eq!(nix_attr_name("2026"), "\"2026\"");
        assert_eq!(nix_attr_name("let"), "\"let\"");
        assert_eq!(nix_attr_name("team-1"), "team-1");

        // Inside a Git repo, lock files live under `.git/` without dirtying the working tree.
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let tracked = repo.join("registry.pkl");
        fs::write(&tracked, "").unwrap();
        let lock = registry_lock_path(&tracked).unwrap();
        assert!(lock.starts_with(repo.join(".git").canonicalize().unwrap()));

        // Multiple distinct schema modules imported: refuse cleanly without modifying,
        // regardless of type annotations, initializers, or body locals.
        let two_dir = dir.path().join("two-schemas");
        fs::create_dir_all(&two_dir).unwrap();
        fs::copy(&schema, two_dir.join("SecretRegistry.pkl")).unwrap();
        fs::copy(&schema, two_dir.join("OtherSchema.pkl")).unwrap();
        // Older schema version that defines `EnvRegistry` without `runnerFileEnv`,
        // and an empty `class EnvRegistry {}` module.
        fs::write(
            two_dir.join("PreviousSchema.pkl"),
            "class Source {\n  kind: String\n  name: String\n  relative: String? = null\n}\n\
             class EncryptedSecret {\n  source: Source\n  env: Listing<String> = new {}\n}\n\
             class PlainSecret {\n  source: String\n  value: String\n}\n\
             class EnvRegistry {\n  encrypted: Mapping<String, EncryptedSecret> = new {}\n  plain: Mapping<String, PlainSecret> = new {}\n}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("EmptyClassSchema.pkl"),
            "class EnvRegistry {}\n",
        )
        .unwrap();
        for (name, src) in [
            (
                "annotated.pkl",
                "import \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes: Mapping<String, Registry.EnvRegistry> = new {\n  \
                   [\"team\"] = new Registry.EnvRegistry {}\n\
                 }\n",
            ),
            (
                "ambiguous.pkl",
                "import \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes = new Mapping {}\n",
            ),
            (
                "cr-line-comment.pkl",
                "// comment\rimport \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes: Mapping<String, Other.EnvRegistry> = new {}\n",
            ),
            (
                "non-nested-comment-two-schemas.pkl",
                "/* /* */ import \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes: Mapping<String, Other.EnvRegistry> = new {}\n",
            ),
            (
                "previous-schema-version.pkl",
                "import \"PreviousSchema.pkl\" as Previous\n\
                 import \"SecretRegistry.pkl\" as Current\n\n\
                 scopes: Mapping<String, Previous.EnvRegistry> = new {}\n",
            ),
            (
                "empty-class-schema.pkl",
                "import \"EmptyClassSchema.pkl\" as Empty\n\
                 import \"SecretRegistry.pkl\" as Current\n\n\
                 scopes: Mapping<String, Empty.EnvRegistry> = new {}\n",
            ),
        ] {
            let reg = two_dir.join(name);
            fs::write(&reg, src).unwrap();
            let err = RunnerEnvAddArgs {
                registry: reg.clone(),
                id: "demo-token".to_string(),
                secret: "age/secrets/demo.age".to_string(),
                env: "DEMO_TOKEN_FILE".to_string(),
                scope: Some("team".to_string()),
                instances: vec!["runnerA".to_string()],
            }
            .run()
            .unwrap_err();
            assert!(
                err.to_string().contains("ambiguous"),
                "{name}: unexpected err: {err:#}"
            );
            assert_eq!(fs::read_to_string(&reg).unwrap(), src);
        }

        // Incompatible declared `scopes` type on a single-schema registry must also refuse.
        let wrong_ty_reg = two_dir.join("wrong-value-type.pkl");
        let wrong_ty_src = "import \"SecretRegistry.pkl\" as Current\n\n\
                            scopes: Mapping<String, Current.Source> = new {}\n";
        fs::write(&wrong_ty_reg, wrong_ty_src).unwrap();
        let err = RunnerEnvAddArgs {
            registry: wrong_ty_reg.clone(),
            id: "demo-token".to_string(),
            secret: "age/secrets/demo.age".to_string(),
            env: "DEMO_TOKEN_FILE".to_string(),
            scope: Some("team".to_string()),
            instances: vec!["runnerA".to_string()],
        }
        .run()
        .unwrap_err();
        assert!(
            err.to_string().contains("incompatible"),
            "wrong-value-type.pkl: unexpected err: {err:#}"
        );
        assert_eq!(fs::read_to_string(&wrong_ty_reg).unwrap(), wrong_ty_src);

        // Inherited `scopes` type narrowing (e.g. parent declares `Mapping<String, Source>`)
        // or missing schema classes in parent must refuse cleanly without modifying the child.
        fs::write(
            two_dir.join("ParentBadScopes.pkl"),
            "amends \"SecretRegistry.pkl\"\nscopes: Mapping<String, Source> = new {}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("ParentMissingClasses.pkl"),
            "class EnvRegistry {}\nscopes: Mapping<String, EnvRegistry> = new {}\n",
        )
        .unwrap();
        let local_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local class RunnerFileEnvTarget",
        );
        fs::write(two_dir.join("ParentLocalClass.pkl"), local_class_schema).unwrap();
        let backtick_local_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local `marker` = \"ok\"\nlocal previous = `marker`local class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentBacktickLocalClass.pkl"),
            backtick_local_class_schema,
        )
        .unwrap();
        let backtick_abstract_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local `marker` = \"ok\"\nlocal previous = `marker`abstract class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentBacktickAbstractClass.pkl"),
            backtick_abstract_class_schema,
        )
        .unwrap();
        let interp_string_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local description = \"Schema: \\(\"class RunnerFileEnvTarget\")\"\nlocal class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentInterpStringClass.pkl"),
            interp_string_class_schema,
        )
        .unwrap();
        let raw_interp_string_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local description = #\"Schema: \\#(\"class RunnerFileEnvTarget\")\"#\nlocal class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentRawInterpStringClass.pkl"),
            raw_interp_string_class_schema,
        )
        .unwrap();
        let raw_escaped_quote_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local description = #\"a\\#\"# class RunnerFileEnvTarget \"#\nlocal class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentRawEscapedQuoteClass.pkl"),
            raw_escaped_quote_class_schema,
        )
        .unwrap();
        let backtick_fake_class_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local `class RunnerFileEnvTarget` = 1\nlocal class RunnerFileEnvTarget",
        );
        fs::write(
            two_dir.join("ParentBacktickFakeClass.pkl"),
            backtick_fake_class_schema,
        )
        .unwrap();
        let open_base = format!(
            "open module OpenBase\n{}",
            fs::read_to_string(&schema).unwrap()
        );
        fs::write(two_dir.join("OpenBase.pkl"), open_base).unwrap();
        fs::write(
            two_dir.join("ParentBacktickBraceBeforeScopes.pkl"),
            "extends \"OpenBase.pkl\"\nlocal `brace {` = 1\nscopes: Mapping<String, Source> = new {}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("ParentQuotedScopes.pkl"),
            "extends \"OpenBase.pkl\"\n`scopes`: Mapping<String, Source> = new {}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("ParentAnnotatedBadScopes.pkl"),
            "extends \"OpenBase.pkl\"\n@Deprecated {} scopes: Mapping<String, Source> = new {}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("ParentInlineBadScopes.pkl"),
            "extends \"OpenBase.pkl\"\nlocal x = 1 scopes: Mapping<String, Source> = new {}\n",
        )
        .unwrap();
        fs::write(
            two_dir.join("ParentEofExprScopes.pkl"),
            "extends \"OpenBase.pkl\"\nlocal m: Mapping<String, Source> = new {}\nscopes = m",
        )
        .unwrap();
        for parent_name in [
            "ParentBacktickBraceBeforeScopes.pkl",
            "ParentQuotedScopes.pkl",
        ] {
            let err =
                verify_inherited_scopes_chain(&two_dir, parent_name, &two_dir.join("child.pkl"))
                    .unwrap_err();
            assert!(
                err.to_string()
                    .contains("unsupported backtick-quoted Pkl identifier in inherited module"),
                "{parent_name}: unexpected guard err: {err:#}"
            );
        }
        // A preceding `$local` identifier must not be mistaken for a `local` modifier
        // on the following public `class RunnerFileEnvTarget`.
        let dollar_local_schema = fs::read_to_string(&schema).unwrap().replace(
            "class RunnerFileEnvTarget",
            "local $local = \"ok\"\nlocal marker = $local\nclass RunnerFileEnvTarget",
        );
        fs::write(two_dir.join("ParentDollarLocal.pkl"), dollar_local_schema).unwrap();
        let dollar_child = two_dir.join("child-dollar-local.pkl");
        fs::write(
            &dollar_child,
            "amends \"ParentDollarLocal.pkl\"\nscopes {\n  [\"team\"] = new EnvRegistry {}\n}\n",
        )
        .unwrap();
        RunnerEnvAddArgs {
            registry: dollar_child.clone(),
            id: "demo-token".to_string(),
            secret: "age/secrets/demo.age".to_string(),
            env: "DEMO_TOKEN_FILE".to_string(),
            scope: Some("team".to_string()),
            instances: vec!["runnerA".to_string()],
        }
        .run()
        .unwrap();
        assert!(
            load_registry(&dollar_child).unwrap().scopes["team"]
                .encrypted
                .contains_key("demo-token")
        );
        for (name, src) in [
            (
                "child-bad-inherited-scopes.pkl",
                "amends \"ParentBadScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-missing-parent-classes.pkl",
                "amends \"ParentMissingClasses.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-local-parent-class.pkl",
                "amends \"ParentLocalClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-backtick-local-class.pkl",
                "amends \"ParentBacktickLocalClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-backtick-abstract-class.pkl",
                "amends \"ParentBacktickAbstractClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-interp-string-class.pkl",
                "amends \"ParentInterpStringClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-raw-interp-string-class.pkl",
                "amends \"ParentRawInterpStringClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-raw-escaped-quote-class.pkl",
                "amends \"ParentRawEscapedQuoteClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-backtick-fake-class.pkl",
                "amends \"ParentBacktickFakeClass.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-backtick-brace-before-scopes.pkl",
                "amends \"ParentBacktickBraceBeforeScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-quoted-scopes.pkl",
                "amends \"ParentQuotedScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-annotated-bad-scopes.pkl",
                "amends \"ParentAnnotatedBadScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-inline-bad-scopes.pkl",
                "amends \"ParentInlineBadScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
            (
                "child-eof-expr-scopes.pkl",
                "amends \"ParentEofExprScopes.pkl\"\nscopes = new Mapping {}\n",
            ),
        ] {
            let reg = two_dir.join(name);
            fs::write(&reg, src).unwrap();
            let err = RunnerEnvAddArgs {
                registry: reg.clone(),
                id: "demo-token".to_string(),
                secret: "age/secrets/demo.age".to_string(),
                env: "DEMO_TOKEN_FILE".to_string(),
                scope: Some("team".to_string()),
                instances: vec!["runnerA".to_string()],
            }
            .run()
            .unwrap_err();
            assert!(
                err.to_string().contains("inherited"),
                "{name}: unexpected err: {err:#}"
            );
            assert_eq!(fs::read_to_string(&reg).unwrap(), src);
        }

        // Unsupported Pkl syntax (local class/typealias, raw strings, backtick aliases,
        // `import*`, interpolations, CR shebangs) must refuse without modifying the file.
        for (name, src) in [
            (
                "local-class.pkl",
                "import \"SecretRegistry.pkl\" as Current\n\
                 class CustomScope {}\n\
                 scopes: Mapping<String, CustomScope> = new {}\n",
            ),
            (
                "alias-mapping.pkl",
                "import \"SecretRegistry.pkl\" as Mapping\n\
                 scopes = new {\n  [\"team\"] = new Mapping.EnvRegistry {}\n}\n",
            ),
            (
                "alias-listing.pkl",
                "import \"SecretRegistry.pkl\" as Listing\n\
                 scopes = new {\n  [\"team\"] = new Listing.EnvRegistry {}\n}\n",
            ),
            (
                "alias-string.pkl",
                "import \"SecretRegistry.pkl\" as String\n\
                 scopes = new {\n  [\"team\"] = new String.EnvRegistry {}\n}\n",
            ),
            (
                "body-ambiguous.pkl",
                "import \"SecretRegistry.pkl\" as Registry\n\
                 import \"OtherSchema.pkl\" as Other\n\n\
                 typealias Scope = Registry.EnvRegistry\n\
                 scopes: Mapping<String, Scope> = new {\n  \
                   local unused = new Other.EnvRegistry {}\n\
                 }\n",
            ),
            (
                "rhs-mismatch.pkl",
                "import \"SecretRegistry.pkl\" as Registry\n\
                 import \"OtherSchema.pkl\" as Other\n\n\
                 typealias Scope = Registry.EnvRegistry\n\
                 scopes: Mapping<String, Scope> = new Mapping<String, Other.EnvRegistry> {}\n",
            ),
            (
                "raw-import.pkl",
                "import \"SecretRegistry.pkl\" as Registry\n\
                 import #\"OtherSchema.pkl\"# as Other\n\n\
                 scopes: Mapping<String, Other.EnvRegistry> = new {}\n",
            ),
            (
                "backtick-alias.pkl",
                "import \"SecretRegistry.pkl\" as Registry\n\
                 import \"OtherSchema.pkl\" as `Other`\n\n\
                 scopes: Mapping<String, `Other`.EnvRegistry> = new {}\n",
            ),
            (
                "glob-import.pkl",
                "import \"SecretRegistry.pkl\" as Registry\n\
                 import* \"Other*.pkl\" as Others\n\n\
                 scopes: Mapping<String, Registry.EnvRegistry> = new {}\n",
            ),
            (
                "adjacent-backtick.pkl",
                "module `data`import \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes: Mapping<String, Other.EnvRegistry> = new {}\n",
            ),
            (
                "interp-comment.pkl",
                r#"amends "SecretRegistry.pkl"
local note = "\(/* ) */ import("SecretRegistry.pkl").toString())"
"#,
            ),
            (
                "cr-shebang.pkl",
                "#!/usr/bin/env pkl\rmodule `data`import \"OtherSchema.pkl\" as Other\n\
                 import \"SecretRegistry.pkl\" as Registry\n\n\
                 scopes: Mapping<String, Other.EnvRegistry> = new {}\n",
            ),
            (
                "non-nested-block-comment.pkl",
                r#"/* /* */ import "OtherSchema.pkl" as Other
import "SecretRegistry.pkl" as Registry
local note = "\(import("OtherSchema.pkl"))"
scopes: Mapping<String, Other.EnvRegistry> = new {}
"#,
            ),
        ] {
            let reg = two_dir.join(name);
            fs::write(&reg, src).unwrap();
            let err = RunnerEnvAddArgs {
                registry: reg.clone(),
                id: "demo-token".to_string(),
                secret: "age/secrets/demo.age".to_string(),
                env: "DEMO_TOKEN_FILE".to_string(),
                scope: Some("team".to_string()),
                instances: vec!["runnerA".to_string()],
            }
            .run()
            .unwrap_err();
            assert!(
                err.to_string().contains("unsupported"),
                "{name}: unexpected err: {err:#}"
            );
            assert_eq!(fs::read_to_string(&reg).unwrap(), src);
        }
    }

    #[test]
    fn environment_registry_bindings_round_trip_and_render_without_loss() {
        let sync: SyncTarget = serde_json::from_value(serde_json::json!({
            "target":"publisher", "name":"TOKEN", "githubEnvironments":[{"repository":"caniko/demo", "environment":"prod/quoted\"name"}]
        })).unwrap();
        let encoded = serde_json::to_value(&sync).unwrap();
        assert_eq!(
            encoded["githubEnvironments"][0]["environment"],
            "prod/quoted\"name"
        );
        let mut nix = String::new();
        render_sync(&mut nix, &sync, 0);
        assert!(nix.contains("githubEnvironments = ["));
        assert!(nix.contains("repository = \"caniko/demo\";"));
        assert!(nix.contains("environment = \"prod/quoted\\\"name\";"));
        let omitted: SyncTarget = serde_json::from_value(
            serde_json::json!({"target":"legacy", "name":"TOKEN", "githubEnvironments":null}),
        )
        .unwrap();
        assert!(omitted.github_environments.is_empty());
    }

    #[test]
    fn render_sync_includes_codefloe_and_github() {
        let sync = SyncTarget {
            target: "ci-token".to_string(),
            name: "CI_TOKEN".to_string(),
            codeberg_user: false,
            codeberg: Vec::new(),
            codefloe: vec!["caniko/codefloe-repo".to_string()],
            github: vec!["caniko/github-repo".to_string()],
            github_environments: Vec::new(),
            kubernetes: Vec::new(),
            codeberg_orgs: Vec::new(),
            host: default_host(),
        };
        let mut rendered = String::new();
        render_sync(&mut rendered, &sync, 0);
        assert!(rendered.contains("codefloe = [\"caniko/codefloe-repo\"]"));
        assert!(rendered.contains("github = [\"caniko/github-repo\"]"));
    }
}
