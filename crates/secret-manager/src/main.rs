use clap::{Parser, Subcommand};

use secret_manager::env::LocalEnv;
use secret_manager::{
    add, claude_token, github_app, gpg, guide, legacy, meta, push, registry, rotate, sync,
    token_import,
};

#[derive(Parser)]
#[command(
    version,
    about = "Declarative secret management for Nix store repositories"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Add an agenix secret for a home-manager target.
    #[command(subcommand, arg_required_else_help = true)]
    Hm(add::HmCmd),

    /// Add an agenix secret for a NixOS host target.
    #[command(subcommand, arg_required_else_help = true)]
    Nixos(add::NixosCmd),

    /// Add an agenix secret for Forgejo Actions or runner credentials.
    #[command(subcommand, arg_required_else_help = true)]
    Forgejo(add::ForgejoCmd),

    /// Register public signing keys on authenticated forge accounts.
    #[command(subcommand, arg_required_else_help = true)]
    Gpg(gpg::GpgCmd),

    /// Enroll GitHub App credentials or mint account tokens into the store.
    #[command(subcommand, arg_required_else_help = true)]
    Github(github_app::GithubCmd),

    /// Store Claude Code subscription credentials into the store.
    #[command(subcommand, arg_required_else_help = true)]
    Claude(claude_token::ClaudeCmd),

    /// Validate or export Pkl secret registries.
    #[command(subcommand, arg_required_else_help = true)]
    Registry(registry::RegistryCmd),

    /// List every *.age file tracked in the repo.
    List,

    /// Classify a source without reading its encrypted value.
    Classify(meta::ClassifyArgs),

    /// Print the value-free secret inventory as JSON, or check the store layout.
    Inventory(secret_manager::inventory::InventoryArgs),

    /// Read collected sync targets and push each declared value to its
    /// declared forge Actions destinations.
    Sync(sync::SyncArgs),

    /// Decrypt an agenix secret and push it to repo Actions secret stores
    /// (Codeberg/Forgejo, Codefloe, GitHub) so workflows can read it as
    /// `${{ secrets.<NAME> }}`. The plaintext is never written to disk.
    #[command(arg_required_else_help = true)]
    Push(push::PushArgs),

    /// Decrypt an agenix secret and print the plaintext to stdout (for
    /// piping into other tools; prompts and diagnostics stay on stderr).
    #[command(arg_required_else_help = true)]
    Decrypt(push::DecryptArgs),

    /// Generate a WireGuard keypair, store the private key as an age secret,
    /// and print the public key.
    #[command(name = "wg-keygen", arg_required_else_help = true)]
    WgKeygen {
        /// Path to the agenix-tracked .age file.
        secret_path: String,
    },

    /// Bootstrap an initial legacy Rauthy agenix env file.
    ///
    /// Legacy only. On supported Rauthy versions, prefer nix-provenance's
    /// generated provisioning API key and keep server-secret setup separate.
    /// For an existing database, restore or edit the matching env file instead
    /// of regenerating `ENC_KEYS`.
    #[command(name = "rauthy-env", arg_required_else_help = true)]
    RauthyEnv(legacy::RauthyEnvArgs),

    /// Encrypt a Gerrit `.gitcookies` payload into an agenix secret.
    #[command(name = "gerrit-cookies")]
    GerritCookies(legacy::GerritCookiesArgs),

    /// Rotate a generated agenix secret source in place. The secret's Nix
    /// declaration must carry a `generator`; the previous source is restored
    /// if regeneration fails.
    #[command(name = "rotate", arg_required_else_help = true)]
    Rotate(rotate::RotateArgs),

    /// Print how to replace one credential by hand and open its provider
    /// pages; without a key, list the catalogue.
    Guide(guide::GuideArgs),

    /// Encrypt a secret token from stdin directly into an agenix `.age` source
    /// via `lib.mkAgenixStreamEncryptor` (no plaintext in argv, disk, or logs).
    #[command(name = "import-token", arg_required_else_help = true)]
    ImportToken(token_import::ImportTokenArgs),
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let env = LocalEnv;
    match cli.command {
        Command::Hm(cmd) => cmd.run(&env),
        Command::Nixos(cmd) => cmd.run(&env),
        Command::Forgejo(cmd) => cmd.run(),
        Command::Gpg(cmd) => cmd.run(),
        Command::Github(cmd) => cmd.run(),
        Command::Claude(cmd) => cmd.run(),
        Command::Registry(cmd) => cmd.run(),
        Command::List => legacy::list(),
        Command::Classify(args) => args.run(),
        Command::Inventory(args) => args.run(),
        Command::Sync(args) => args.run(),
        Command::Push(args) => args.run(),
        Command::Decrypt(args) => args.run(),
        Command::WgKeygen { secret_path } => legacy::wg_keygen(&secret_path),
        Command::RauthyEnv(args) => legacy::rauthy_env(&args),
        Command::GerritCookies(args) => legacy::gerrit_cookies(&args),
        Command::Rotate(args) => args.run(),
        Command::Guide(args) => args.run(),
        Command::ImportToken(args) => args.run(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn rbw_source_cli_rejects_conflicting_sources_and_missing_uuid() {
        let base = [
            "secret-manager",
            "hm",
            "file",
            "--shared",
            "--name",
            "fixture",
        ];
        for flags in [
            vec!["--rbw-field", "password"],
            vec!["--rbw-rotate"],
            vec![
                "--from-rbw",
                "12345678-1234-1234-1234-123456789abc",
                "--from-file",
                "plaintext",
            ],
            vec![
                "--from-rbw",
                "12345678-1234-1234-1234-123456789abc",
                "--rbw-field",
                "password",
                "--rbw-map",
                "password=password",
            ],
            vec![
                "--from-rbw",
                "12345678-1234-1234-1234-123456789abc",
                "--rbw-timeout-seconds",
                "301",
            ],
        ] {
            assert!(Cli::try_parse_from(base.into_iter().chain(flags)).is_err());
        }
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--from-rbw",
                "12345678-1234-1234-1234-123456789abc",
                "--rbw-rotate"
            ]))
            .is_ok()
        );
    }

    #[test]
    fn gpg_publish_cli_accepts_all_platforms_and_read_only_checks() {
        Cli::command().debug_assert();
        let cli = Cli::try_parse_from([
            "secret-manager",
            "gpg",
            "publish",
            "nomad.asc",
            "--codefloe",
            "--github",
            "--codeberg",
            "--check",
            "--expected-fingerprint",
            "AE014BE8DCCAC36257D6B5601FA180C8C14B2CAA",
        ])
        .unwrap();
        let Command::Gpg(gpg::GpgCmd::Publish(args)) = cli.command else {
            panic!("expected gpg publish");
        };
        assert!(args.codefloe && args.github && args.codeberg && args.check);
        assert!(!args.dry_run);
    }

    #[test]
    fn gpg_publish_cli_does_not_combine_offline_and_online_checks() {
        assert!(
            Cli::try_parse_from([
                "secret-manager",
                "gpg",
                "publish",
                "nomad.asc",
                "--github",
                "--check",
                "--dry-run",
            ])
            .is_err()
        );
    }

    #[test]
    fn import_token_cli_parses_stdin_only_flags() {
        let cli = Cli::try_parse_from([
            "secret-manager",
            "import-token",
            "--out",
            "age/secrets/app/token.age",
            "--rotate",
            "--raw",
            "--no-rekey",
            "--expires",
            "never",
        ])
        .unwrap();
        let Command::ImportToken(args) = cli.command else {
            panic!("expected import-token");
        };
        assert_eq!(
            args.out,
            std::path::PathBuf::from("age/secrets/app/token.age")
        );
        assert!(args.rotate && args.raw && args.no_rekey);
        assert_eq!(args.expires.as_deref(), Some("never"));
    }

    #[test]
    fn rauthy_env_requires_a_secret_path() {
        assert!(Cli::try_parse_from(["secret-manager", "rauthy-env"]).is_err());
        let Err(error) = Cli::try_parse_from(["secret-manager", "rauthy-env", "--no-rekey"]) else {
            panic!("rauthy-env accepted a missing secret path");
        };
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert!(error.to_string().contains("<SECRET_PATH>"));
    }

    #[test]
    fn rauthy_env_accepts_an_explicit_secret_path() {
        let path = "age/secrets/rauthy-env.age";
        let cli = Cli::try_parse_from(["secret-manager", "rauthy-env", path]).unwrap();
        let Command::RauthyEnv(args) = cli.command else {
            panic!("expected rauthy-env");
        };
        assert_eq!(args.secret_path, path);
    }

    #[test]
    fn gerrit_cookies_reports_the_empty_input_file() {
        let input = tempfile::NamedTempFile::new().unwrap();
        let input_file = input.path().to_str().unwrap();
        let error = legacy::gerrit_cookies(&legacy::GerritCookiesArgs {
            input_file: input_file.to_owned(),
            secret_path: "age/secrets/gerrit-cookies.age".to_owned(),
        })
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "no cookie lines found in {input_file} (expected 7 comma- or tab-separated fields per line)"
            )
        );
    }
}
