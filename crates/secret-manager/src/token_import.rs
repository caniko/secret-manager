//! Runtime stdin-to-agenix ciphertext import over [`StreamEncryptor`].
//!
//! Designed for off-host consumers of application-minted tokens (Paradigm 2
//! cooperating flakes and scripts): secret bytes arrive exclusively over stdin,
//! stay in zeroized memory, and are piped directly into `agenix-stream-encryptor`
//! without ever reaching Nix evaluation, argv, temporary plaintext files, or
//! logs.
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Args;
use zeroize::Zeroizing;

use crate::credential_process::{MAX_BYTES, disable_core_dumps};
use crate::encryption::{StreamEncryptor, with_store_write_lock};
use crate::protection::{self, CredentialProtection};
use crate::rotate::{contained_rel, distribute, distribute_named, ensure_parent, stage_source};
use crate::store::Store;

/// Maximum accepted plaintext token size (matches [`StreamEncryptor::encrypt`]).
pub const MAX_TOKEN_BYTES: usize = MAX_BYTES / 2;

#[derive(Args, Debug, Clone)]
pub struct ImportTokenArgs {
    /// Destination encrypted `.age` path, relative to the store root.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,

    /// Atomically replace an existing encrypted source instead of refusing.
    #[arg(long)]
    pub rotate: bool,

    /// Preserve stdin bytes verbatim instead of stripping a single trailing CR/LF.
    #[arg(long)]
    pub raw: bool,

    /// Secret-store root; defaults to normal SECRET_MANAGER_STORE discovery.
    #[arg(long, value_name = "PATH")]
    pub store: Option<PathBuf>,

    /// `lib.mkAgenixStreamEncryptor` executable; defaults to SECRET_MANAGER_AGE_ENCRYPTOR.
    #[arg(long, value_name = "PATH")]
    pub encryptor: Option<PathBuf>,

    /// Skip `agenix rekey`; distribute later with `agenix rekey -a`.
    #[arg(long)]
    pub no_rekey: bool,

    /// Do not stage the encrypted source, metadata sidecar, or rekeyed copies.
    #[arg(long)]
    pub no_stage: bool,

    /// Effective agenix secret filename stem (`age.secrets.<attr>.name`,
    /// matching `*-<STEM>.age` under `age/rekeyed/`); stages only its rekeyed
    /// copies.
    #[arg(long, value_name = "STEM")]
    pub secret: Option<String>,

    /// Record when the token expires (`YYYY-MM-DD` or `never`) in `.meta.toml`.
    #[arg(long, value_name = "YYYY-MM-DD|never", value_parser = crate::meta::parse_expires)]
    pub expires: Option<String>,
}

impl ImportTokenArgs {
    pub fn run(self) -> Result<()> {
        ensure!(
            !io::stdin().is_terminal(),
            "refusing to read token from an interactive terminal; pipe the token on stdin"
        );
        protection::with_protection(
            protection::enter_scope,
            CredentialProtection::acquire,
            || self.import_from_reader(RawStdin),
        )
    }

    /// Read plaintext from `reader`, encrypt via [`StreamEncryptor`], stamp
    /// rotation metadata, and optionally stage and rekey.
    fn import_from_reader(&self, reader: impl Read) -> Result<()> {
        disable_core_dumps()?;

        let store = match &self.store {
            Some(root) => Store { root: root.clone() },
            None => Store::discover()?,
        };
        let out_str = self
            .out
            .to_str()
            .context("--out path must be valid UTF-8")?;
        let rel = contained_rel(&store.root, out_str)?;
        let out = store.root.join(&rel);

        if !self.rotate {
            ensure!(
                fs::symlink_metadata(&out).is_err(),
                "{} already exists; pass --rotate to replace it",
                out.display()
            );
        }

        let encryptor = match &self.encryptor {
            Some(path) => StreamEncryptor::new(path.clone())?,
            None => StreamEncryptor::from_env()?,
        };

        let payload = read_token(reader, self.raw)?;

        let out = with_store_write_lock(&store.root, || {
            let out = ensure_parent(&store.root, &rel)?;
            // Validate any existing metadata sidecar before replacing ciphertext
            // so a malformed sidecar leaves the previous encrypted source intact.
            crate::meta::Metadata::load(&out)?;

            if self.rotate && out.exists() {
                encryptor
                    .encrypt_replace(&out, &payload)
                    .with_context(|| format!("encrypting {}", out.display()))?;
            } else {
                encryptor.encrypt_new(&out, &payload).with_context(|| {
                    if self.rotate {
                        format!("encrypting {}", out.display())
                    } else {
                        format!(
                            "encrypting {} (pass --rotate to replace an existing secret)",
                            out.display()
                        )
                    }
                })?;
            }
            drop(payload);

            crate::meta::stamp_rotation(&out, self.expires.as_deref()).with_context(|| {
                format!(
                    "encrypted source {} was written, but updating metadata sidecar failed",
                    out.display()
                )
            })?;

            stage_source(&store.root, &rel, self.no_stage).with_context(|| {
                format!(
                    "encrypted source {} was written, but staging it failed",
                    out.display()
                )
            })?;
            let sidecar = crate::meta::sidecar_path(&out);
            if let Ok(sidecar_rel) = sidecar.strip_prefix(&store.root)
                && sidecar.exists()
            {
                stage_source(&store.root, sidecar_rel, self.no_stage).with_context(|| {
                    format!(
                        "encrypted source {} was written, but staging metadata sidecar failed",
                        out.display()
                    )
                })?;
            }

            if self.no_rekey {
                eprintln!("skipped rekey — run `agenix rekey -a` before deploying.");
            } else if let Some(secret) = &self.secret {
                distribute_named(&store.root, &rel, secret, self.no_stage).with_context(|| {
                    format!(
                        "encrypted source {} was written, but rekeying `{secret}` failed",
                        out.display()
                    )
                })?;
            } else {
                distribute(&store.root, &rel, self.no_stage).with_context(|| {
                    format!(
                        "encrypted source {} was written, but rekeying failed",
                        out.display()
                    )
                })?;
            }
            Ok(out)
        })?;

        eprintln!("encrypted token stored: {}", out.display());
        Ok(())
    }
}

/// Unbuffered reader over `STDIN_FILENO` so plaintext never passes through
/// `std::io::Stdin`'s global non-zeroized buffer.
struct RawStdin;

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(isize::MAX as usize);
        // SAFETY: `buf` is valid for writes of `len` bytes and `STDIN_FILENO`
        // is read without taking ownership of the file descriptor.
        let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), len) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

fn read_token(mut reader: impl Read, raw: bool) -> Result<Zeroizing<Vec<u8>>> {
    // Reserve the full bounded capacity upfront so Vec growth never copies
    // plaintext into a new allocation leaving old allocations unzeroized.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_TOKEN_BYTES + 1));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let limit = chunk.len().min((MAX_TOKEN_BYTES + 1) - buf.len());
        match reader.read(&mut chunk[..limit]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                ensure!(
                    buf.len() <= MAX_TOKEN_BYTES,
                    "stdin token exceeds {} KiB limit; nothing was stored",
                    MAX_TOKEN_BYTES / 1024
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("reading token from stdin"),
        }
    }
    if !raw && buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }
    ensure!(!buf.is_empty(), "stdin token is empty; nothing was stored");
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    fn rage_fixture(root: &Path) -> (PathBuf, PathBuf) {
        let identity =
            crate::credential_process::capture(&mut Command::new("rage-keygen"), None).unwrap();
        let recipient = crate::credential_process::capture(
            Command::new("rage-keygen").arg("-y"),
            Some(&identity),
        )
        .unwrap();
        let identity_path = root.join("identity.key");
        fs::write(&identity_path, &identity).unwrap();
        let encryptor = root.join("encryptor");
        fs::write(
            &encryptor,
            format!(
                "#!/bin/sh\n[ \"$1\" = encrypt ] || exit 2\nshift\nexec rage --encrypt -r '{}' \"$@\"\n",
                std::str::from_utf8(&recipient).unwrap().trim()
            ),
        )
        .unwrap();
        fs::set_permissions(&encryptor, fs::Permissions::from_mode(0o700)).unwrap();
        (identity_path, encryptor)
    }

    fn decrypt(identity: &Path, ciphertext: &Path) -> Vec<u8> {
        crate::credential_process::capture(
            Command::new("rage")
                .arg("--decrypt")
                .arg("-i")
                .arg(identity)
                .arg(ciphertext),
            None,
        )
        .unwrap()
        .to_vec()
    }

    fn args(store: &Path, encryptor: &Path, out: &str) -> ImportTokenArgs {
        ImportTokenArgs {
            out: PathBuf::from(out),
            rotate: false,
            raw: false,
            store: Some(store.to_path_buf()),
            encryptor: Some(encryptor.to_path_buf()),
            no_rekey: true,
            no_stage: true,
            secret: None,
            expires: None,
        }
    }

    #[test]
    fn imports_trims_rotates_and_keeps_only_ciphertext() {
        let root = tempfile::tempdir().unwrap();
        let (identity, encryptor) = rage_fixture(root.path());

        let token = b"app-minted-secret-token-xyz\r\n";
        let mut cmd = args(root.path(), &encryptor, "age/secrets/app/token.age");
        cmd.expires = Some("never".to_string());
        cmd.import_from_reader(Cursor::new(token)).unwrap();

        let dest = root.path().join("age/secrets/app/token.age");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let raw_bytes = fs::read(&dest).unwrap();
        assert!(!raw_bytes.windows(16).any(|w| w == b"app-minted-secre"));
        assert_eq!(decrypt(&identity, &dest), b"app-minted-secret-token-xyz");
        assert!(crate::meta::sidecar_path(&dest).exists());

        // Refuses overwrite without --rotate (without leaking unrelated flags)
        let err = args(root.path(), &encryptor, "age/secrets/app/token.age")
            .import_from_reader(Cursor::new(b"other"))
            .unwrap_err();
        let err_text = format!("{err:#}");
        assert!(!err_text.contains("other"));
        assert!(!err_text.contains("--rbw-rotate"));
        assert!(err_text.contains("--rotate"));
        assert_eq!(decrypt(&identity, &dest), b"app-minted-secret-token-xyz");

        // Malformed sidecar fails before touching existing ciphertext on --rotate
        let sidecar = crate::meta::sidecar_path(&dest);
        let saved_sidecar = fs::read_to_string(&sidecar).unwrap();
        let before_rotate = fs::read(&dest).unwrap();
        fs::write(&sidecar, "schema = [not valid toml\n").unwrap();
        let mut bad_meta_rotate = args(root.path(), &encryptor, "age/secrets/app/token.age");
        bad_meta_rotate.rotate = true;
        assert!(
            bad_meta_rotate
                .import_from_reader(Cursor::new(b"new-secret"))
                .is_err()
        );
        assert_eq!(fs::read(&dest).unwrap(), before_rotate);
        fs::write(&sidecar, saved_sidecar).unwrap();

        // Replaces atomically with --rotate and --raw preserves NUL bytes and trailing newline
        let mut rotate = args(root.path(), &encryptor, "age/secrets/app/token.age");
        rotate.rotate = true;
        rotate.raw = true;
        rotate
            .import_from_reader(Cursor::new(b"left\0right\n"))
            .unwrap();
        assert_eq!(decrypt(&identity, &dest), b"left\0right\n");
    }

    #[test]
    fn rejects_empty_oversized_traversal_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let (_identity, encryptor) = rage_fixture(root.path());

        for bad_input in [b"".as_slice(), b"\n", b"\r\n"] {
            let err = args(root.path(), &encryptor, "age/secrets/empty.age")
                .import_from_reader(Cursor::new(bad_input))
                .unwrap_err();
            assert!(format!("{err:#}").contains("empty"), "{err:#}");
            assert!(!root.path().join("age/secrets/empty.age").exists());
        }

        let oversized = vec![b'a'; MAX_TOKEN_BYTES + 1];
        assert!(
            args(root.path(), &encryptor, "age/secrets/big.age")
                .import_from_reader(Cursor::new(oversized))
                .is_err()
        );
        assert!(!root.path().join("age/secrets/big.age").exists());

        assert!(
            args(root.path(), &encryptor, "../outside.age")
                .import_from_reader(Cursor::new(b"tok"))
                .is_err()
        );

        let target = root.path().join("real.age");
        fs::write(
            &target,
            b"age-encryption.org/v1\nexisting-ciphertext-padded-above-minimum-supported-age-file-size",
        )
        .unwrap();
        let link = root.path().join("link.age");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut cmd = args(root.path(), &encryptor, "link.age");
        cmd.rotate = true;
        assert!(cmd.import_from_reader(Cursor::new(b"tok")).is_err());
    }
}
