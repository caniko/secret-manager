//! Idempotent provisioning and on-demand rotation for generated agenix
//! secret sources.
//!
//! Shape-agnostic: works for any `.age` source whose Nix declaration carries
//! a `generator`, whether the declaration was rendered by
//! `canix secret ... password` or written by hand. Rotation never observes
//! key material — generation runs inside `agenix generate`, so the operator
//! (and this process) stays zero-knowledge.
//!
//! Lifecycle: without `--force` this is ensure-or-preserve (a missing source
//! is created, an existing one is left byte-identical); `--force` replaces
//! an existing source. Failure safety comes in two separate stages:
//!
//! 1. Source replacement. The existing source is *copied* aside (never
//!    moved), then regenerated with `agenix generate --force-generate`.
//!    Generation flags are passed explicitly — never `-a` — and inherited
//!    auto-staging (`AGENIX_REKEY_ADD_TO_GIT`) is always stripped from
//!    rotation children, so staging happens only through the explicit
//!    `git add` calls below. A failed run leaves both worktree and index
//!    exactly as found, and the backup restores the previous bytes atomically
//!    (temp file plus rename). Fresh
//!    output must parse as an age file (binary header plus plausible body,
//!    or armored output with both delimiters), not merely be non-empty.
//!    A repo-local kernel lock — inherited only by store helpers so it
//!    outlives a killed wrapper until orphans finish — serializes whole
//!    runs; existence is re-read under the lock, and preserve mode refuses
//!    ambiguous interrupted state instead of blessing it.
//! 2. Distribution. `agenix rekey` fans the new source out to rekeyed
//!    copies. If this fails, the new source is *kept*: the failure reports
//!    "distribution incomplete" with a rekey-only retry command, instead of
//!    pretending a multi-file operation was rolled back by restoring one
//!    file.

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use crate::io::display_rel;

/// Suffix for the in-flight rotation backup. Deliberately not `.age`, so
/// agenix globs and `secret list` never pick it up.
const BACKUP_SUFFIX: &str = "rotbak";

/// Store subdirectory (relative to the repo root) that `agenix rekey`
/// fans sources out to. Used to scope distribution staging.
const REKEYED_DIR: &str = "age/rekeyed";

/// Marker the store repo root must contain. Rotation refuses to run
/// anywhere else so a stray invocation cannot scatter backups.
const REPO_MARKER: &str = "flake.nix";

/// Name of the repo-local mutual-exclusion anchor. Lives inside `.git` so
/// it never shows up in status output; on a bare checkout without a `.git`
/// directory it falls back to a dotfile at the repo root. The anchor file
/// itself persists; only the kernel lock on it serializes runs.
const LOCK_NAME: &str = "secret-manager-rotate.lock";

/// Inherited setting that makes agenix stage on its own. Stripped from
/// child environments whenever `--no-stage` is passed.
const ADD_TO_GIT_ENV: &str = "AGENIX_REKEY_ADD_TO_GIT";

/// Every age v1 file starts with this header line. Armor uses the
/// standard PEM-style prelude instead. A "successful" generate that
/// produces neither is a partial write, not a key.
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";
const AGE_ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

#[derive(Args, Debug)]
pub struct RotateArgs {
    /// Repo-relative path to the agenix-tracked .age source. A missing
    /// source is created; an existing one is preserved unless `--force`
    /// is given (the declaration must carry a `generator` either way).
    pub secret_path: String,

    /// Replace an existing source instead of preserving it.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Skip the trailing `agenix rekey`. Generation is touchless; rekey
    /// needs the FIDO2 master key, so split them when batching touches.
    #[arg(long, default_value_t = false)]
    pub no_rekey: bool,

    /// Skip `git add` staging of the rotated source and rekeyed copies.
    /// Inherited agenix auto-staging is always suppressed for rotation
    /// children; only the explicit staging calls in this command stage.
    #[arg(long, default_value_t = false)]
    pub no_stage: bool,

    /// Record when the new value expires, `YYYY-MM-DD` or `never`, in the
    /// source's `.meta.toml` sidecar. Every rotation also stamps `rotated_at`.
    #[arg(long, value_name = "YYYY-MM-DD|never", value_parser = crate::meta::parse_expires)]
    pub expires: Option<String>,
}

impl RotateArgs {
    pub fn run(&self) -> Result<()> {
        let repo_root = discover_root()?;
        let rel = contained_rel(&repo_root, &self.secret_path)?;
        let secret_path = ensure_parent(&repo_root, &rel)?;

        // Serialize whole runs (create and replace alike, across sources)
        // with a kernel-held lock BEFORE reading source state: rekey is
        // repository-wide, so per-source backups alone cannot exclude
        // interleaving, and an existence check outside the lock is stale
        // the moment another rotation starts. The lock file itself is a
        // persistent anchor and is never unlinked; the kernel releases the
        // lock when the holder exits, including on crash or kill.
        with_lock(&repo_root, || {
            self.ensure_or_rotate(&repo_root, &rel, &secret_path)
        })
    }

    fn ensure_or_rotate(&self, repo_root: &Path, rel: &Path, secret_path: &Path) -> Result<()> {
        // Re-read under the lock: a concurrent run may have created,
        // replaced, or removed the source since any earlier observation.
        let existed = try_is_regular_file(secret_path)?;
        if !existed && secret_path.symlink_metadata().is_ok() {
            bail!(
                "refusing to rotate {}: not a regular file",
                display_rel(repo_root, secret_path)
            );
        }

        if existed && !self.force {
            // Preserve means "leave byte-identical" — but only when the
            // on-disk state is unambiguous. A leftover backup means an
            // earlier run died mid-replacement (we cannot tell which copy
            // is good), and a source without an age header is already
            // damaged. Reporting either as "preserved" would bless an
            // unknown state as healthy.
            let backup_path = backup_path_for(secret_path);
            if backup_path.exists() {
                bail!(
                    "refusing to preserve {}: leftover backup {} means a previous rotation was interrupted; inspect both files, restore or remove the backup manually, then retry",
                    display_rel(repo_root, secret_path),
                    display_rel(repo_root, &backup_path)
                );
            }
            validate_usable(repo_root, secret_path).map_err(|e| {
                anyhow!(
                    "refusing to preserve {}: {e}\n  pass --force to replace it, or restore a known-good copy first",
                    display_rel(repo_root, secret_path)
                )
            })?;
            eprintln!(
                "preserved {} (already exists; pass --force to rotate)",
                display_rel(repo_root, secret_path)
            );
            eprintln!(
                "distribution untouched; run `agenix rekey -a` if recipients may be out of date."
            );
            return Ok(());
        }

        self.run_locked(repo_root, rel, secret_path, existed)
    }

    fn run_locked(
        &self,
        repo_root: &Path,
        rel: &Path,
        secret_path: &Path,
        existed: bool,
    ) -> Result<()> {
        // The sidecar records this rotation; it is restored with the source when
        // anything after the stamp fails, so it never claims a rotation that
        // did not happen. Snapshot it before any change: only a missing sidecar
        // counts as absent, so an unreadable one is never deleted on rollback.
        let sidecar = crate::meta::sidecar_path(secret_path);
        let sidecar_before = match fs::read(&sidecar) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(anyhow!(
                    "cannot read {} before rotating: {error}; nothing was changed",
                    display_rel(repo_root, &sidecar)
                ));
            }
        };
        let sidecar_rel = crate::meta::sidecar_path(rel);
        // `git add` stages the paths it can even when another is refused, so an
        // ignored path is refused here, before anything changes.
        if !self.no_stage {
            refuse_ignored(repo_root, &[rel, &sidecar_rel])?;
            refuse_unusual_index(repo_root, &[rel, &sidecar_rel])?;
        }

        let backup_path = backup_path_for(secret_path);
        // Copy (never move) the working source aside. Exclusive creation
        // fails fast on a leftover backup instead of interleaving with it.
        if existed {
            create_backup(secret_path, &backup_path, repo_root)?;
        }

        // `git add` can stage some paths and still fail (sparse-checkout
        // exclusion, an ignored path): a failure restores these two index
        // entries exactly, whatever the cause.
        let index_before = if self.no_stage {
            None
        } else {
            Some(index_snapshot(repo_root, &[rel, &sidecar_rel])?)
        };
        let outcome = regenerate(repo_root, rel, existed)
            .and_then(|()| validate_fresh(repo_root, secret_path))
            .and_then(|()| crate::meta::stamp_rotation(secret_path, self.expires.as_deref()))
            .and_then(|()| stage_sources(repo_root, &[rel, &sidecar_rel], self.no_stage));
        if let Err(e) = outcome {
            let e = match &index_before {
                Some(snapshot) => match restore_index(repo_root, snapshot) {
                    Ok(()) => e,
                    Err(r) => anyhow!("{e}\n  and restoring the index entries also failed: {r}"),
                },
                None => e,
            };
            let _ = match &sidecar_before {
                Some(bytes) => fs::write(&sidecar, bytes),
                None => fs::remove_file(&sidecar).or_else(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(error)
                    }
                }),
            };
            // Name the recovery only once it has actually happened.
            if existed {
                // Keep the original failure visible when recovery fails
                // too: a bare restore error would hide what went wrong.
                restore(secret_path, &backup_path, repo_root).map_err(|r| {
                    anyhow!("{e}\n  and restoration of the previous source also failed: {r}")
                })?;
                return Err(anyhow!("{e}\n  the previous source is restored"));
            }
            remove_partial(secret_path);
            // `symlink_metadata`, not `exists`: a dangling link is still a
            // leftover. Only NotFound proves the cleanup; any other answer
            // leaves it unverified.
            return Err(match fs::symlink_metadata(secret_path) {
                Err(m) if m.kind() == std::io::ErrorKind::NotFound => {
                    anyhow!("{e}\n  no source was created")
                }
                other => anyhow!(
                    "{e}\n  and the partial {} may remain{}; delete it before retrying",
                    display_rel(repo_root, secret_path),
                    other.err().map(|m| format!(" ({m})")).unwrap_or_default()
                ),
            });
        }
        if existed {
            remove_backup(&backup_path, repo_root)?;
        }

        if !self.no_rekey {
            distribute(repo_root, rel, self.no_stage)?;
        } else {
            eprintln!("skipped rekey — run `agenix rekey -a` before deploying.");
        }
        eprintln!(
            "{} {} (new key material generated by `agenix generate`)",
            if existed { "rotated" } else { "created" },
            display_rel(repo_root, secret_path)
        );
        Ok(())
    }
}

/// Walk up from the working directory to the store repo root. Refuses to
/// guess: without the marker there is no evidence the mutations below
/// would land in a store repo.
fn discover_root() -> Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        if dir.join(REPO_MARKER).is_file() {
            return Ok(dir);
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => bail!(
                "no {REPO_MARKER} found above the working directory; run rotate inside the store repo"
            ),
        }
    }
}

/// Resolve a caller-supplied path against the repo root, refusing anything
/// that is not a plain in-tree `.age` file. Symlink sources are refused:
/// rotation must never follow a redirect it did not create.
pub(crate) fn contained_rel(repo_root: &Path, input: &str) -> Result<PathBuf> {
    if input.is_empty() {
        bail!("rotate needs a repo-relative .age path, got an empty string");
    }
    let rel = PathBuf::from(input);
    if rel.is_absolute() {
        bail!("rotate takes a repo-relative path, got {}", rel.display());
    }
    if rel.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("rotate takes a path inside the repo, got {}", rel.display());
    }
    if rel.extension().is_none_or(|ext| ext != "age") {
        bail!("rotate expects an .age source, got {}", rel.display());
    }
    let abs = repo_root.join(&rel);
    if abs
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        bail!(
            "refusing to rotate symlink {}; point rotate at the real file",
            display_rel(repo_root, &abs)
        );
    }
    // Canonicalize the nearest existing ancestor: the parent itself may
    // not exist yet on the create path. `..` is already rejected above,
    // so walking up from an in-root lexical path always reaches the root.
    let canon_root = repo_root
        .canonicalize()
        .map_err(|e| anyhow!("cannot resolve repo root {}: {e}", repo_root.display()))?;
    let mut ancestor = abs
        .parent()
        .ok_or_else(|| anyhow!("cannot resolve parent of {}", display_rel(repo_root, &abs)))?;
    loop {
        match ancestor.canonicalize() {
            Ok(canon) => {
                if !canon.starts_with(&canon_root) {
                    bail!("rotate takes a path inside the repo, got {}", rel.display());
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or_else(|| {
                    anyhow!("cannot resolve parent of {}", display_rel(repo_root, &abs))
                })?;
            }
            Err(e) => {
                return Err(anyhow!(
                    "parent directory of {} is unreachable: {e}",
                    display_rel(repo_root, &abs)
                ));
            }
        }
    }
    Ok(rel)
}

/// Create the source's parent directory (create path), re-verifying
/// containment afterwards so a planted symlink cannot redirect it.
pub(crate) fn ensure_parent(repo_root: &Path, rel: &Path) -> Result<PathBuf> {
    let abs = repo_root.join(rel);
    let parent = abs
        .parent()
        .ok_or_else(|| anyhow!("cannot resolve parent of {}", display_rel(repo_root, &abs)))?;
    fs::create_dir_all(parent)?;
    let canon_root = repo_root
        .canonicalize()
        .map_err(|e| anyhow!("cannot resolve repo root {}: {e}", repo_root.display()))?;
    if !parent.canonicalize()?.starts_with(&canon_root) {
        bail!("rotate takes a path inside the repo, got {}", rel.display());
    }
    Ok(abs)
}

/// Repo-local mutual exclusion for whole runs, held via a kernel `flock`
/// on a persistent anchor file. The anchor is created on first use and
/// never unlinked; the kernel releases the lock when the last holder
/// exits, including on crash or kill.
///
/// The lock fd is deliberately left inheritable (CLOEXEC cleared): every
/// `agenix`/`git` child spawned below shares the same open file
/// description, so killing the wrapper does NOT release the lock while an
/// orphaned child may still be mutating the repo. A competing run then
/// keeps refusing until the orphan finishes. Dropping the guard in the
/// wrapper only closes our own fd.
struct RotationLock {
    file: Arc<fs::File>,
    may_be_inherited: Cell<bool>,
}

impl RotationLock {
    fn inherit_in(&self, command: &mut Command) {
        self.may_be_inherited.set(true);
        let file = Arc::clone(&self.file);
        // SAFETY: the command owns a reference to the file, so the descriptor
        // cannot close or be reused before fork. The child only reads the fd
        // number, calls async-signal-safe fcntl, and reads errno on failure.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

impl Drop for RotationLock {
    fn drop(&mut self) {
        // LOCK_UN affects the shared open file description, not just our fd.
        // Even a reaped child might have left a descendant with the fd. Once
        // inheritance is possible, only close and let the last close unlock.
        if !self.may_be_inherited.get() {
            // SAFETY: self.file owns the live descriptor for this lock.
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

thread_local! {
    // Scope only the commands that explicitly opt in on this thread. This
    // also covers library helpers inside the public with_store_write_lock
    // callback without changing that API. A callback can lock another store.
    static ACTIVE_LOCKS: RefCell<Vec<RotationLock>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn with_lock<T>(repo_root: &Path, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Scope;

    impl Drop for Scope {
        fn drop(&mut self) {
            ACTIVE_LOCKS.with_borrow_mut(|locks| {
                locks.pop();
            });
        }
    }

    let lock = acquire_lock(repo_root)?;
    ACTIVE_LOCKS.with_borrow_mut(|locks| locks.push(lock));
    let _scope = Scope;
    operation()
}

/// Construct a short-lived store helper command. Keep it inside the lock scope.
pub(crate) fn store_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    ACTIVE_LOCKS.with_borrow(|locks| {
        for lock in locks {
            lock.inherit_in(&mut command);
        }
    });
    command
}

fn lock_path(repo_root: &Path) -> PathBuf {
    // Resolve through Git so linked worktrees (whose `.git` is a pointer
    // file) get their own private git dir instead of colliding on — or
    // failing to create — a shared anchor. Falls back to the old
    // `.git`-directory probe when Git itself is unavailable.
    if let Ok(git_dir) = git_listing(repo_root, ["rev-parse", "--absolute-git-dir"]) {
        let dir = PathBuf::from(git_dir.trim());
        let abs = if dir.is_absolute() {
            dir
        } else {
            repo_root.join(dir)
        };
        if abs.is_dir() {
            return abs.join(LOCK_NAME);
        }
    }
    let dotgit = repo_root.join(".git");
    if dotgit.is_dir() {
        dotgit.join(LOCK_NAME)
    } else {
        repo_root.join(format!(".{LOCK_NAME}"))
    }
}

fn acquire_lock(repo_root: &Path) -> Result<RotationLock> {
    let path = lock_path(repo_root);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| {
            anyhow!(
                "cannot open rotation lock {}: {e}",
                display_rel(repo_root, &path)
            )
        })?;
    // Non-blocking: a second rotation fails fast instead of queueing
    // behind a rekey that may wait on a hardware touch.
    // Keep the CLOEXEC that std sets when opening the file. Only the forked
    // store helpers should clear it, never the parent shared by all threads.
    // SAFETY: file owns the live descriptor for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::WouldBlock {
            bail!(
                "another rotation is running (lock {} is held); wait for it to finish and retry",
                display_rel(repo_root, &path)
            );
        }
        bail!("cannot lock {}: {e}", display_rel(repo_root, &path));
    }
    Ok(RotationLock {
        file: Arc::new(file),
        may_be_inherited: Cell::new(false),
    })
}

fn backup_path_for(secret_path: &Path) -> PathBuf {
    let mut name = secret_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{BACKUP_SUFFIX}"));
    secret_path.with_file_name(name)
}

fn try_is_regular_file(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(m) => Ok(m.is_file() && !m.file_type().is_symlink()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow!("cannot stat {}: {e}", path.display())),
    }
}

/// Copy the working source to the backup path, creating it exclusively so
/// a leftover backup fails fast instead of being silently overwritten.
fn create_backup(secret_path: &Path, backup_path: &Path, repo_root: &Path) -> Result<()> {
    let mut backup = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(backup_path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow!(
                    "stale rotation backup {} — a previous rotation was interrupted; inspect it, restore or remove it manually, then retry",
                    display_rel(repo_root, backup_path)
                )
            } else {
                anyhow!(
                    "cannot create rotation backup {}: {e}",
                    display_rel(repo_root, backup_path)
                )
            }
        })?;
    let bytes = fs::read(secret_path)?;
    backup.write_all(&bytes)?;
    backup.sync_all()?;
    Ok(())
}

/// Spawn a child with inherited stdio, mirroring exec::run_in's reporting.
/// exec's runners cannot drop inherited environment entries, and agenix
/// honors auto-staging (`AGENIX_REKEY_ADD_TO_GIT`) from the environment, so
/// rotation always strips it: staging happens only through the explicit
/// `git add` calls below, on both the default and the `--no-stage` path.
pub(crate) fn run_child<'a>(
    repo_root: &Path,
    program: &str,
    args: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let args: Vec<_> = args.into_iter().collect();
    eprintln!("$ ({}) {} {}", repo_root.display(), program, args.join(" "));
    let mut cmd = store_command(program);
    cmd.args(args).current_dir(repo_root);
    if program == "agenix" {
        cmd.env_remove(ADD_TO_GIT_ENV);
    }
    let status = cmd
        .status()
        .map_err(|e| anyhow!("failed to spawn {program} in {}: {e}", repo_root.display()))?;
    if !status.success() {
        return Err(anyhow!(
            "{program} exited with status {} in {}",
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "<signal>".into()),
            repo_root.display()
        ));
    }
    Ok(())
}

/// Same shape `run_plan` uses for fresh generated secrets, minus `-a`:
/// staging is done explicitly afterwards so `--no-stage` is honored and a
/// failed run stages nothing.
fn regenerate(repo_root: &Path, rel: &Path, existed: bool) -> Result<()> {
    let rel = rel
        .to_str()
        .ok_or_else(|| anyhow!("non-utf8 secret path"))?;
    let mut args = vec!["generate"];
    if existed {
        args.push("--force-generate");
    }
    args.push(rel);
    run_child(repo_root, "agenix", args)
}

/// Smallest plausible age file: the 23-byte magic plus one recipient
/// stanza, one body line, and the MAC line total well over a hundred
/// bytes. Anything shorter with a valid header is a torn write.
/// (Full integrity still needs decryption; this is a truncation detector.)
const MIN_AGE_BYTES: usize = 64;

/// Armored age files must open AND close. A BEGIN without END is a torn
/// write even when the prefix check passes.
const AGE_ARMOR_END: &[u8] = b"-----END AGE ENCRYPTED FILE-----";

/// Check that an existing source is worth preserving: present, non-empty,
/// and carrying an age header. Used on the preserve path so an
/// interrupted earlier run is never blessed as healthy.
fn validate_usable(repo_root: &Path, secret_path: &Path) -> Result<()> {
    let bytes = fs::read(secret_path)
        .map_err(|e| anyhow!("cannot read {}: {e}", display_rel(repo_root, secret_path)))?;
    check_age_shape(&bytes).map_err(|why| {
        anyhow!(
            "{} looks damaged ({why})",
            display_rel(repo_root, secret_path)
        )
    })
}

fn check_age_shape(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() {
        return Err("empty file");
    }
    if bytes.starts_with(AGE_MAGIC) {
        if bytes.len() < MIN_AGE_BYTES {
            return Err("binary header with truncated body");
        }
        return Ok(());
    }
    if bytes.starts_with(AGE_ARMOR_BEGIN) {
        if !bytes
            .windows(AGE_ARMOR_END.len())
            .any(|w| w == AGE_ARMOR_END)
        {
            return Err("armored file without END delimiter");
        }
        return Ok(());
    }
    Err("no age file header (binary or armored)")
}

fn validate_fresh(repo_root: &Path, secret_path: &Path) -> Result<()> {
    // The caller restores the backup or removes the partial file on failure.
    let bytes = fs::read(secret_path).map_err(|e| {
        anyhow!(
            "`agenix generate` reported success but {} is missing ({e})\n  hint: agenix skips secrets without a generator; rotation needs a `generator` on the secret's Nix declaration (e.g. `generator.script = \"strong-passphrase-64\"`)",
            display_rel(repo_root, secret_path)
        )
    })?;
    check_age_shape(&bytes).map_err(|why| {
        anyhow!(
            "`agenix generate` wrote {} that fails structural checks ({why}; {}); treating it as a partial write",
            display_rel(repo_root, secret_path),
            describe_rejected(&bytes)
        )
    })?;
    Ok(())
}

/// A rejected file may be misplaced plaintext, so the first line is echoed
/// only when it is a known age header or a version-only variant of one
/// (such as the historical `age-encryption.org v1`); anything else is
/// just measured.
fn describe_rejected(bytes: &[u8]) -> String {
    const HEADERS: [&str; 2] = [
        "age-encryption.org/v1",
        "-----BEGIN AGE ENCRYPTED FILE-----",
    ];
    let first = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
    match std::str::from_utf8(first) {
        Ok(line)
            if HEADERS.contains(&line)
                || line
                    .strip_prefix("age-encryption.org")
                    .map(|v| v.strip_prefix(['/', ' ']).unwrap_or(v))
                    .and_then(|v| v.strip_prefix('v'))
                    .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit()) =>
        {
            format!("{} bytes, header {line:?}", bytes.len())
        }
        _ => format!("{} bytes, no recognised age header", bytes.len()),
    }
}

pub(crate) fn stage_source(repo_root: &Path, rel: &Path, no_stage: bool) -> Result<()> {
    if no_stage {
        return Ok(());
    }
    let rel = rel
        .to_str()
        .ok_or_else(|| anyhow!("non-utf8 secret path"))?;
    run_child(repo_root, "git", ["--literal-pathspecs", "add", "--", rel])
}

/// Fail when git ignores any of `rels`: staging would then add the others and
/// leave the index out of step with a rollback.
fn refuse_ignored(repo_root: &Path, rels: &[&Path]) -> Result<()> {
    // Check exact index membership with literal pathspecs first, then check
    // untracked paths with `check-ignore --no-index` (prefixed with `./` so
    // leading Git pathspec magic like `:(top)...` stays literal). This prevents
    // a tracked file (e.g. `star-good.age`) from masking an ignored literal
    // path containing glob characters (e.g. `star*.age`).
    let mut untracked = Vec::new();
    for rel in rels {
        let listed = store_command("git")
            .args(["--literal-pathspecs", "ls-files", "-z", "--"])
            .arg(rel)
            .current_dir(repo_root)
            .output()
            .context("running git ls-files")?;
        ensure!(
            listed.status.success(),
            "git ls-files failed ({})",
            listed.status
        );
        if listed.stdout.is_empty() {
            untracked.push(Path::new(".").join(rel));
        }
    }
    if untracked.is_empty() {
        return Ok(());
    }
    let status = store_command("git")
        .args(["check-ignore", "--no-index", "--"])
        .args(&untracked)
        .current_dir(repo_root)
        .stdout(std::process::Stdio::null())
        .status()
        .context("running git check-ignore")?;
    match status.code() {
        Some(1) => Ok(()),
        Some(0) => bail!(
            "git ignores the source or its .meta.toml sidecar; un-ignore them before rotating (nothing was changed)"
        ),
        _ => bail!("git check-ignore failed ({status})"),
    }
}

/// Rotation stages, and on failure restores, only ordinary index entries.
/// An unmerged path or an intent-to-add entry is refused before any change
/// rather than emulated: replaying its index state is not exact.
fn refuse_unusual_index(repo_root: &Path, rels: &[&Path]) -> Result<()> {
    let listed = |args: &[&str]| -> Result<String> {
        let out = store_command("git")
            .arg("--literal-pathspecs")
            .args(args)
            .arg("--")
            .args(rels)
            .current_dir(repo_root)
            .output()
            .with_context(|| format!("running git {}", args[0]))?;
        ensure!(
            out.status.success(),
            "git {} failed ({})",
            args[0],
            out.status
        );
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    // Unmerged: index stages 1-3. Intent-to-add: the only index entry that
    // `diff-files` reports as added against the worktree.
    for (args, state) in [
        (&["ls-files", "-u"][..], "unmerged"),
        (
            &["diff-files", "--name-only", "--diff-filter=A"][..],
            "intent-to-add",
        ),
    ] {
        let paths = listed(args)?;
        if !paths.is_empty() {
            bail!(
                "{} is {state} in the index; resolve it before rotating (nothing was changed)",
                paths
                    .lines()
                    .next()
                    .map(|line| line.rsplit('\t').next().unwrap_or(line))
                    .unwrap_or_default()
            );
        }
    }
    Ok(())
}

/// The index entries of some paths, to put back after a failed staging.
struct IndexSnapshot {
    /// `git ls-files -s -z` records of the paths that had an entry.
    present: Vec<u8>,
    /// Paths that had no entry.
    absent: Vec<PathBuf>,
}

fn index_snapshot(repo_root: &Path, rels: &[&Path]) -> Result<IndexSnapshot> {
    let mut snapshot = IndexSnapshot {
        present: Vec::new(),
        absent: Vec::new(),
    };
    for rel in rels {
        let listed = store_command("git")
            .args(["--literal-pathspecs", "ls-files", "-s", "-z", "--"])
            .arg(rel)
            .current_dir(repo_root)
            .output()
            .context("running git ls-files")?;
        ensure!(
            listed.status.success(),
            "git ls-files failed ({})",
            listed.status
        );
        if listed.stdout.is_empty() {
            snapshot.absent.push(rel.to_path_buf());
        } else {
            snapshot.present.extend_from_slice(&listed.stdout);
        }
    }
    Ok(snapshot)
}

/// Return the snapshot's paths to exactly their recorded index state.
fn restore_index(repo_root: &Path, snapshot: &IndexSnapshot) -> Result<()> {
    use std::io::Write;
    if !snapshot.present.is_empty() {
        let mut child = store_command("git")
            .args(["update-index", "-z", "--index-info"])
            .current_dir(repo_root)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .context("running git update-index")?;
        child
            .stdin
            .take()
            .context("git update-index stdin")?
            .write_all(&snapshot.present)?;
        let status = child.wait()?;
        ensure!(status.success(), "git update-index failed ({status})");
    }
    if !snapshot.absent.is_empty() {
        let status = store_command("git")
            .args([
                "--literal-pathspecs",
                "rm",
                "--cached",
                "-q",
                "--ignore-unmatch",
                "--",
            ])
            .args(&snapshot.absent)
            .current_dir(repo_root)
            .status()
            .context("running git rm --cached")?;
        ensure!(status.success(), "git rm --cached failed ({status})");
    }
    Ok(())
}

/// Stage several paths in one `git add`.
fn stage_sources(repo_root: &Path, rels: &[&Path], no_stage: bool) -> Result<()> {
    if no_stage {
        return Ok(());
    }
    let rels = rels
        .iter()
        .map(|rel| rel.to_str().ok_or_else(|| anyhow!("non-utf8 secret path")))
        .collect::<Result<Vec<_>>>()?;
    run_child(
        repo_root,
        "git",
        ["--literal-pathspecs", "add", "--"].into_iter().chain(rels),
    )
}

/// Content snapshot of status-listed files, keyed by repo-relative path.
/// Read failures fail the whole snapshot — except for files that simply
/// do not exist (a rekey may legitimately delete a copy, and staging that
/// deletion is correct). Staging on a guessed file set would be worse
/// than refusing.
fn snapshot_content(
    repo_root: &Path,
    names: &BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, Option<u64>>> {
    let mut snapshot = BTreeMap::new();
    for name in names {
        let abs = repo_root.join(name);
        match fs::read(&abs) {
            Ok(bytes) => {
                let mut hasher = DefaultHasher::new();
                bytes.hash(&mut hasher);
                snapshot.insert(name.clone(), Some(hasher.finish()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshot.insert(name.clone(), None);
            }
            Err(e) => {
                bail!("cannot read {}: {e}", display_rel(repo_root, &abs));
            }
        }
    }
    Ok(snapshot)
}

/// Fan the new source out to rekeyed copies. On failure the new source is
/// deliberately kept: restoring one file cannot roll back a multi-file
/// distribution, so report it as incomplete with a rekey-only retry.
/// Staging compares file *contents* before and after, so pre-existing dirt
/// and concurrent-but-identical writes are never swept in, and genuinely
/// redistributed copies are never missed.
pub(crate) fn distribute(repo_root: &Path, rel: &Path, no_stage: bool) -> Result<()> {
    let before_names = status_names(repo_root).map_err(|e| {
        anyhow!(
            "source {} updated, but distribution state is unknown: {e}; verify with `git status` and distribute with `agenix rekey -a`",
            display_rel(repo_root, &repo_root.join(rel))
        )
    })?;
    // Refuse to auto-stage into a dirty scope: with pre-existing changes
    // we cannot attribute staged bytes to this operation, and the hash
    // diff below could sweep unrelated work into the commit. The operator
    // either commits first or takes staging over with --no-stage.
    if !no_stage && !before_names.is_empty() {
        let mut listed: Vec<_> = before_names.iter().take(5).collect();
        listed.sort();
        let listed: Vec<_> = listed.iter().filter_map(|p| p.to_str()).collect();
        bail!(
            "source {} updated, but {REKEYED_DIR} already has uncommitted changes ({}); commit, stash, or re-run with --no-stage and stage manually, then distribute with `agenix rekey -a`",
            display_rel(repo_root, &repo_root.join(rel)),
            listed.join(", ")
        );
    }
    let before = snapshot_content(repo_root, &before_names).map_err(|e| {
        anyhow!(
            "source {} updated, but distribution state is unknown: {e}; verify with `git status` and distribute with `agenix rekey -a`",
            display_rel(repo_root, &repo_root.join(rel))
        )
    })?;
    // No `-a`, and inherited auto-staging is always stripped in
    // run_child: rekeyed copies are staged explicitly below.
    if let Err(e) = run_child(repo_root, "agenix", ["rekey"]) {
        return Err(anyhow!(
            "source {} updated, but distribution is incomplete: {e}\n  retry with `agenix rekey -a` (no new key will be generated)",
            display_rel(repo_root, &repo_root.join(rel))
        ));
    }
    if no_stage {
        return Ok(());
    }
    let after_names = status_names(repo_root).map_err(|e| {
        anyhow!(
            "rekey completed, but changed files could not be determined: {e}; inspect `git status` under {REKEYED_DIR} and stage the redistributed copies"
        )
    })?;
    let after = snapshot_content(repo_root, &after_names).map_err(|e| {
        anyhow!(
            "rekey completed, but changed files could not be read back: {e}; inspect `git status` under {REKEYED_DIR} and stage the redistributed copies"
        )
    })?;
    let mut fresh: Vec<&Path> = after
        .iter()
        .filter(|&(path, hash)| {
            // Scope staging to the distribution tree; the source itself was
            // staged (or deliberately not) in the replacement stage.
            path.starts_with(REKEYED_DIR) && before.get(path) != Some(hash)
        })
        .map(|(path, _)| path.as_path())
        .collect();
    fresh.sort();
    if !fresh.is_empty() {
        let refs: Vec<&str> = fresh.iter().filter_map(|p| p.to_str()).collect();
        run_child(
            repo_root,
            "git",
            ["--literal-pathspecs", "add", "--"].into_iter().chain(refs),
        )?;
    }
    Ok(())
}

/// Like [`distribute`], but scoped to one agenix secret attribute: shared
/// stores routinely carry other operations' rekeyed changes, so staging is
/// limited to `<hash>-<secret>.age` copies whose content changed.
pub(crate) fn distribute_named(
    repo_root: &Path,
    rel: &Path,
    secret: &str,
    no_stage: bool,
) -> Result<()> {
    let source = display_rel(repo_root, &repo_root.join(rel));
    let suffix = format!("-{secret}.age");
    let owned = |path: &Path| {
        path.starts_with(REKEYED_DIR)
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| is_copy_of(name, &suffix))
    };
    let snapshot = || status_names(repo_root).and_then(|names| snapshot_content(repo_root, &names));
    let before = snapshot().map_err(|e| {
        anyhow!("source {source} updated, but distribution state is unknown: {e}; verify with `git status` and distribute with `agenix rekey -a`")
    })?;
    if let Err(e) = run_child(repo_root, "agenix", ["rekey"]) {
        return Err(anyhow!(
            "source {source} updated, but distribution is incomplete: {e}\n  retry with `agenix rekey -a` (no new key will be generated)"
        ));
    }
    let after = snapshot().map_err(|e| {
        anyhow!("rekey completed, but changed files could not be determined: {e}; inspect `git status` under {REKEYED_DIR} and stage the {secret} copies")
    })?;
    let mut fresh: Vec<&str> = after
        .iter()
        .filter(|&(path, hash)| owned(path) && before.get(path) != Some(hash))
        .filter_map(|(path, _)| path.to_str())
        .collect();
    ensure!(
        !fresh.is_empty()
            || after.keys().any(|path| owned(path))
            || tracked_copy(repo_root, &suffix)?,
        "rekey produced no {REKEYED_DIR} copy of {secret}; declare the secret in the store configuration, then run `agenix rekey -a`"
    );
    fresh.sort();
    if !no_stage && !fresh.is_empty() {
        run_child(
            repo_root,
            "git",
            ["--literal-pathspecs", "add", "--"]
                .into_iter()
                .chain(fresh),
        )?;
    }
    Ok(())
}

/// Whether a committed rekeyed copy with this suffix already exists, so an
/// unchanged redistribution is not mistaken for an undeclared secret.
fn tracked_copy(repo_root: &Path, suffix: &str) -> Result<bool> {
    let paths = git_listing(repo_root, ["ls-files", "--", REKEYED_DIR])?;
    Ok(paths.lines().any(|line| {
        Path::new(line)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| is_copy_of(name, suffix))
    }))
}

/// agenix-rekey names copies `<hex hash>-<attr>.age`; a bare suffix match
/// would also claim `other-<attr>` copies, so require the exact hash prefix.
fn is_copy_of(file_name: &str, suffix: &str) -> bool {
    file_name
        .strip_suffix(suffix)
        .is_some_and(|hash| !hash.is_empty() && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Repo-relative paths with worktree or index changes, parsed from
/// NUL-delimited porcelain output. Git failures propagate: staging on a
/// guessed file set would be worse than refusing.
fn status_names(repo_root: &Path) -> Result<BTreeSet<PathBuf>> {
    let output = git_listing(
        repo_root,
        [
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            REKEYED_DIR,
        ],
    )?;
    Ok(parse_status_z(&output))
}

fn git_listing<const N: usize>(repo_root: &Path, args: [&str; N]) -> Result<String> {
    let out = store_command("git")
        .args(args)
        .current_dir(repo_root)
        .output()
        .with_context(|| format!("running git {} in {}", args[0], repo_root.display()))?;
    ensure!(
        out.status.success(),
        "git {} failed in {}: {}",
        args[0],
        repo_root.display(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn parse_status_z(output: &str) -> BTreeSet<PathBuf> {
    let mut paths = BTreeSet::new();
    // NUL-delimited v1 records look like `XY path`; renames contribute a
    // second bare path field. Both sides are staged-relevant (old deleted,
    // new added), so order questions do not matter. Paths are literal
    // here: never trim or unquote them.
    let mut fields = output.split('\0').peekable();
    while let Some(field) = fields.next() {
        if field.is_empty() {
            continue;
        }
        let (status, path) = field.split_at(field.len().min(2));
        let path = path.strip_prefix(' ').unwrap_or(path);
        if path.is_empty() {
            continue;
        }
        paths.insert(PathBuf::from(path));
        if status.starts_with(['R', 'C'])
            && let Some(other) = fields.next()
            && !other.is_empty()
        {
            paths.insert(PathBuf::from(other));
        }
        let _ = status;
    }
    paths
}

/// Restore the backup over a failed replacement atomically: bytes go to a
/// sibling temp file first, then rename over the destination, so a crash
/// mid-restore cannot leave a truncated source. The backup is kept unless
/// the rename completes; only then is it removed.
fn restore(secret_path: &Path, backup_path: &Path, repo_root: &Path) -> Result<()> {
    let mut tmp_name = secret_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    tmp_name.push(".restore-tmp");
    let tmp_path = secret_path.with_file_name(tmp_name);
    // Best effort: a stale temp file from a killed run must not block us.
    let _ = fs::remove_file(&tmp_path);
    let restore_err = (|| -> Result<()> {
        let bytes = fs::read(backup_path)?;
        let mut tmp = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        tmp.write_all(&bytes)?;
        tmp.sync_all()?;
        drop(tmp);
        fs::rename(&tmp_path, secret_path)?;
        Ok(())
    })();
    if let Err(e) = restore_err {
        let _ = fs::remove_file(&tmp_path);
        return Err(anyhow!(
            "ROTATION FAILED AND RESTORE FAILED: working source is at {}; copy it back to {} manually ({e})",
            display_rel(repo_root, backup_path),
            display_rel(repo_root, secret_path)
        ));
    }
    remove_backup(backup_path, repo_root)?;
    eprintln!(
        "rotation failed; restored {}",
        display_rel(repo_root, secret_path)
    );
    Ok(())
}

fn remove_partial(secret_path: &Path) {
    // Best effort: a failed create must not leave a partial file behind.
    // Symlink sources are refused up front, so a link here came from the
    // generator; unlink it without following it, even when it dangles.
    if fs::symlink_metadata(secret_path).is_ok_and(|m| !m.is_dir()) {
        let _ = fs::remove_file(secret_path);
    }
}

fn remove_backup(backup_path: &Path, repo_root: &Path) -> Result<()> {
    fs::remove_file(backup_path).map_err(|e| {
        anyhow!(
            "source updated, but could not drop backup {}: {e}\n  remove it manually once the new source is confirmed deployed",
            display_rel(repo_root, backup_path)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::TempDir;

    fn rooted() -> TempDir {
        TempDir::new().expect("test tempdir")
    }

    #[test]
    fn unrelated_child_does_not_retain_rotation_lock() {
        use std::process::Stdio;

        let repo = rooted();
        let mut unrelated = with_lock(&repo.path, || {
            // Exercise the close-only path even though the intended helper
            // has already exited, so LOCK_UN cannot hide inheritance bugs.
            assert!(store_command("true").status()?.success());
            std::thread::spawn(|| Command::new("cat").stdin(Stdio::piped()).spawn())
                .join()
                .unwrap()
                .context("start unrelated child")
        })
        .unwrap();
        let reacquired = acquire_lock(&repo.path);
        assert!(unrelated.wait().unwrap().success());
        assert!(reacquired.is_ok(), "unrelated child retained the lock");
    }

    #[test]
    fn intended_child_retains_rotation_lock_until_exit() {
        use std::process::Stdio;

        let repo = rooted();
        let mut child = with_lock(&repo.path, || {
            store_command("cat")
                .stdin(Stdio::piped())
                .spawn()
                .context("start store helper")
        })
        .unwrap();
        // The parent guard is gone; cat still waits for EOF on its stdin.
        let while_running = acquire_lock(&repo.path);
        assert!(child.wait().unwrap().success());
        assert!(
            while_running.is_err_and(|e| e.to_string().contains("another rotation is running"))
        );
        assert!(acquire_lock(&repo.path).is_ok());
    }

    #[test]
    fn contained_rel_rejects_escapes_absolutes_and_non_age() {
        let repo = rooted();
        for bad in [
            "../outside.age",
            "a/../../outside.age",
            "/tmp/abs.age",
            "",
            "token.txt",
            "no-extension",
        ] {
            assert!(
                contained_rel(&repo.path, bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn contained_rel_accepts_in_tree_path_with_existing_parent() {
        let repo = rooted();
        fs::create_dir_all(repo.path.join("age/secrets/hosts/atlas")).expect("mkdir");
        let rel = contained_rel(&repo.path, "age/secrets/hosts/atlas/token.age").unwrap();
        assert_eq!(rel, PathBuf::from("age/secrets/hosts/atlas/token.age"));
    }

    #[test]
    fn contained_rel_accepts_missing_parent_and_ensure_parent_creates_it() {
        let repo = rooted();
        let rel = contained_rel(&repo.path, "age/secrets/hosts/atlas/token.age").unwrap();
        let abs = ensure_parent(&repo.path, &rel).unwrap();
        assert!(abs.parent().expect("parent").is_dir());
        assert_eq!(abs, repo.path.join(&rel));
    }

    #[test]
    fn contained_rel_refuses_symlink_source() {
        let repo = rooted();
        fs::create_dir_all(repo.path.join("age/secrets/hosts/atlas")).expect("mkdir");
        fs::write(repo.path.join("real.age"), b"bytes").expect("write");
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            repo.path.join("real.age"),
            repo.path.join("age/secrets/hosts/atlas/link.age"),
        )
        .expect("symlink");
        let err = contained_rel(&repo.path, "age/secrets/hosts/atlas/link.age").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err:?}");
    }

    #[test]
    fn contained_rel_refuses_parent_symlinked_outside() {
        let repo = rooted();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/", repo.path.join("linkdir")).expect("symlink");
        let err = contained_rel(&repo.path, "linkdir/token.age").unwrap_err();
        assert!(err.to_string().contains("inside the repo"), "{err:?}");
    }

    #[test]
    fn generator_hint_only_when_generate_wrote_nothing() {
        let repo = rooted();
        let missing = validate_fresh(&repo.path, &repo.path.join("none.age")).unwrap_err();
        assert!(missing.to_string().contains("generator"), "{missing:?}");
        // An agenix failure (e.g. a failed FIDO2 assertion) is not a missing generator.
        let failed = run_child(&repo.path, "false", []).unwrap_err();
        assert!(!failed.to_string().contains("generator"), "{failed:?}");
    }

    #[test]
    fn validate_fresh_accepts_standard_v1_header() {
        let repo = rooted();
        let encrypted = repo.path.join("generated.age");
        fs::write(
            &encrypted,
            b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABC\nZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcA==\n--- c29tZS1tYWMtdmhpY2gtaXMtNDMtd2hhdGV2ZXItY2hhcnMtbG9uZw==\n",
        )
        .expect("write");
        assert!(validate_fresh(&repo.path, &encrypted).is_ok());
    }

    #[test]
    fn validate_fresh_accepts_binary_and_armored_age() {
        let repo = rooted();
        let binary = repo.path.join("binary.age");
        fs::write(
            &binary,
            b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABC\nZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcA==\n--- c29tZS1tYWMtdmhpY2gtaXMtNDMtd2hhdGV2ZXItY2hhcnMtbG9uZw==\n",
        )
        .expect("write");
        assert!(validate_fresh(&repo.path, &binary).is_ok());
        let armored = repo.path.join("armored.age");
        fs::write(
            &armored,
            b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCg==\n-----END AGE ENCRYPTED FILE-----\n",
        )
        .expect("write");
        assert!(validate_fresh(&repo.path, &armored).is_ok());
        let garbage = repo.path.join("garbage.age");
        fs::write(&garbage, b"truncated-garbage").expect("write");
        assert!(validate_fresh(&repo.path, &garbage).is_err());
    }

    #[test]
    fn validate_fresh_rejects_header_only_and_unclosed_armor() {
        let repo = rooted();
        // Magic alone is a torn write, not a key.
        let header_only = repo.path.join("header.age");
        fs::write(&header_only, b"age-encryption.org/v1\n").expect("write");
        let err = validate_fresh(&repo.path, &header_only).unwrap_err();
        assert!(err.to_string().contains("truncated"), "{err:?}");
        // Armor without its END delimiter is a torn write too.
        let unclosed = repo.path.join("unclosed.age");
        fs::write(&unclosed, b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdlCg==\n").expect("write");
        let err = validate_fresh(&repo.path, &unclosed).unwrap_err();
        assert!(err.to_string().contains("END"), "{err:?}");
    }

    #[test]
    fn validate_fresh_shows_rejected_header_without_claiming_recovery() {
        let repo = rooted();
        let typo = repo.path.join("typo.age");
        // The historical header typo: a space where `/` belongs.
        fs::write(&typo, b"age-encryption.org v1\n-> X25519 abc\n").expect("write");
        let err = validate_fresh(&repo.path, &typo).unwrap_err().to_string();
        assert!(err.contains("age-encryption.org v1"), "{err}");
        // Only the caller knows whether recovery succeeded.
        assert!(
            !err.contains("restored") && !err.contains("removed"),
            "{err}"
        );
    }

    #[test]
    fn validate_fresh_never_echoes_unrecognised_content() {
        let repo = rooted();
        let plaintext = repo.path.join("plaintext.age");
        fs::write(&plaintext, b"hunter2-generated-passphrase\n").expect("write");
        let err = validate_fresh(&repo.path, &plaintext)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("29 bytes, no recognised age header"), "{err}");
        // A public prefix with secret material appended on the same line.
        let smuggled = repo.path.join("smuggled.age");
        fs::write(
            &smuggled,
            b"age-encryption.org v1 hunter2-generated-passphrase\n",
        )
        .expect("write");
        let err = validate_fresh(&repo.path, &smuggled)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("hunter2"), "{err}");
        // Even a short tail after the public prefix is withheld unless it is
        // a lone `v<digit>` version marker.
        for line in [
            "age-encryption.orgS3cr3t",
            "age-encryption.org/123",
            "age-encryption.org 007",
            "age-encryption.org/v12",
        ] {
            let short = repo.path.join("short.age");
            fs::write(&short, format!("{line}\n")).expect("write");
            let err = validate_fresh(&repo.path, &short).unwrap_err().to_string();
            assert!(err.contains("no recognised age header"), "{err}");
        }
    }

    #[test]
    fn backup_path_keeps_sibling_name_without_age_suffix() {
        let path = Path::new("age/secrets/root/hosts/atlas/colibri_atlas_api_key.age");
        assert_eq!(
            backup_path_for(path),
            PathBuf::from("age/secrets/root/hosts/atlas/colibri_atlas_api_key.age.rotbak")
        );
    }

    #[test]
    fn parse_status_z_reads_plain_renamed_and_odd_names() {
        // `R  new` first, `old` second: both sides land in the set, so the
        // field order question cannot cause a miss either way.
        let out = "A  age/new.age\0 M age/sp ace.age\0R  age/n2.age\0age/n1.age\0?? age/u.age\0";
        let paths = parse_status_z(out);
        for want in [
            "age/new.age",
            "age/sp ace.age",
            "age/n2.age",
            "age/n1.age",
            "age/u.age",
        ] {
            assert!(paths.contains(&PathBuf::from(want)), "missing {want}");
        }
        assert_eq!(paths.len(), 5);
    }

    #[test]
    fn parse_status_z_ignores_blank_fields() {
        assert!(parse_status_z("").is_empty());
        assert!(parse_status_z("\0\0").is_empty());
    }
}
