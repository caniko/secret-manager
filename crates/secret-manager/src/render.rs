use std::path::{Component, Path, PathBuf};

/// Historical default Nix binding the generated modules call `mkSecret`
/// through. Kept for backwards compatibility; prefer configuring
/// [`RenderLayout::lib_binding`] via [`RenderLayout::generic`] or a custom
/// [`RenderLayout`].
pub const LIB_BINDING: &str = "canixLib";

/// Repository layout and Nix binding configuration for generated secret modules.
///
/// Use [`RenderLayout::generic`] for consumer-agnostic repositories, or supply
/// custom directory templates (`{user}` and `{host}` placeholders).
/// [`RenderLayout::default`] preserves the historical default layout so
/// existing embedders produce byte-identical output until they opt in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderLayout {
    /// Nix module argument exposing `mkSecret` (e.g. `"secretManagerLib"`).
    /// Must be a Nix identifier other than a keyword or `secrets`.
    pub lib_binding: String,
    /// Directory template for per-user home modules; `{user}` is substituted.
    pub home_module_dir: String,
    /// Directory for shared home modules.
    pub shared_home_module_dir: String,
    /// Directory template for per-host NixOS modules; `{host}` is substituted.
    pub system_module_dir: String,
    /// Directory for Forgejo runner secret modules.
    pub forgejo_module_dir: String,
    /// Owner prefix written in generated public-key comment headers.
    pub comment_owner: String,
}

impl RenderLayout {
    /// Generic, consumer-agnostic repository layout.
    pub fn generic() -> Self {
        Self {
            lib_binding: "secretManagerLib".to_string(),
            home_module_dir: "home/{user}/secrets".to_string(),
            shared_home_module_dir: "home/shared/secrets".to_string(),
            system_module_dir: "hosts/{host}/secrets".to_string(),
            forgejo_module_dir: "modules/forgejo-runner-secrets".to_string(),
            comment_owner: "secret-manager".to_string(),
        }
    }

    /// Historical default layout retained for backwards-compatible embedders.
    pub fn legacy() -> Self {
        Self {
            lib_binding: LIB_BINDING.to_string(),
            home_module_dir: "home/user/{user}/repositories".to_string(),
            shared_home_module_dir: "home/user/shared".to_string(),
            system_module_dir: "root/hosts/{host}/server".to_string(),
            forgejo_module_dir: "root/modules/server/forgejo_runner_secrets".to_string(),
            comment_owner: "canix".to_string(),
        }
    }

    fn validate_lib_binding(&self) -> anyhow::Result<()> {
        let binding = self.lib_binding.as_str();
        let mut bytes = binding.bytes();
        if !matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
            || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\'' | b'-'))
        {
            anyhow::bail!("lib_binding {binding:?} must be a Nix identifier");
        }
        if matches!(
            binding,
            "assert" | "else" | "if" | "in" | "inherit" | "let" | "or" | "rec" | "then" | "with"
        ) {
            anyhow::bail!("lib_binding {binding:?} is a reserved Nix keyword");
        }
        if binding == "__curPos" {
            anyhow::bail!("lib_binding {binding:?} is a Nix built-in special identifier");
        }
        if binding == "secrets" {
            anyhow::bail!("lib_binding {binding:?} conflicts with the generated module argument");
        }
        Ok(())
    }

    fn module_dir_for(&self, target: &TargetSpec) -> PathBuf {
        match target {
            TargetSpec::Home(t) => PathBuf::from(self.home_module_dir.replace("{user}", &t.user)),
            TargetSpec::SharedHome(_) => PathBuf::from(&self.shared_home_module_dir),
            TargetSpec::System(t) => {
                PathBuf::from(self.system_module_dir.replace("{host}", &t.host))
            }
            TargetSpec::Forgejo(_) => PathBuf::from(&self.forgejo_module_dir),
        }
    }
}

impl Default for RenderLayout {
    fn default() -> Self {
        Self::legacy()
    }
}

pub(crate) fn validate_relative_module_path(path: &Path) -> anyhow::Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        anyhow::bail!(
            "expected a non-empty checkout-relative module path without `..`, got {}",
            path.display()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    Home,
    System,
    Forgejo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceExpr {
    User { user: String, slug: String },
    Host { host: String, slug: String },
    Module { subpath: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeneratorSpec {
    Passphrase { length: u32 },
    SshKey { algorithm: String },
    GpgKeyPair { user_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedModule {
    pub path: PathBuf,
    pub body: String,
    pub default_nix: PathBuf,
    pub secret_path: PathBuf,
    pub stack: Stack,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeTarget {
    pub user: String,
    pub slug: String,
    pub age_name: String,
    pub env_vars: Vec<String>,
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedHomeTarget {
    pub slug: String,
    pub age_name: String,
    pub env_vars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemTarget {
    pub host: String,
    pub slug: String,
    pub age_name: String,
    pub env_vars: Vec<String>,
    pub services: Vec<String>,
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoTarget {
    pub slug: String,
    pub age_name: String,
    pub credential_name: Option<String>,
    pub instances: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSpec {
    Home(HomeTarget),
    SharedHome(SharedHomeTarget),
    System(SystemTarget),
    Forgejo(ForgejoTarget),
}

impl TargetSpec {
    pub fn source_expr(&self) -> SourceExpr {
        match self {
            TargetSpec::Home(t) => SourceExpr::User {
                user: t.user.clone(),
                slug: t.slug.clone(),
            },
            TargetSpec::SharedHome(t) => SourceExpr::User {
                user: "shared".to_string(),
                slug: t.slug.clone(),
            },
            TargetSpec::System(t) => SourceExpr::Host {
                host: t.host.clone(),
                slug: t.slug.clone(),
            },
            TargetSpec::Forgejo(t) => SourceExpr::Module {
                subpath: format!("forgejo-runner/{}", t.slug),
            },
        }
    }

    pub fn secret_path(&self, host_dir: &Path) -> PathBuf {
        match self {
            TargetSpec::Home(t) => PathBuf::from(format!(
                "age/secrets/users/{}/{}.age",
                t.user,
                t.slug.replace('-', "_")
            )),
            TargetSpec::SharedHome(t) => PathBuf::from(format!(
                "age/secrets/users/shared/{}.age",
                t.slug.replace('-', "_")
            )),
            TargetSpec::System(t) => {
                host_dir.join(format!("{}/{}.age", t.host, t.slug.replace('-', "_")))
            }
            TargetSpec::Forgejo(t) => PathBuf::from(format!(
                "age/secrets/modules/forgejo-runner/{}.age",
                t.slug.replace('-', "_")
            )),
        }
    }

    /// The source path, in the canonical layout when `category` is given and
    /// in the historical paths otherwise.
    pub fn secret_path_for(
        &self,
        host_dir: &Path,
        category: Option<crate::layout::Category>,
    ) -> anyhow::Result<PathBuf> {
        use crate::layout::{Owner, source_path};
        let Some(category) = category else {
            return Ok(self.secret_path(host_dir));
        };
        let (owner, slug) = match self {
            TargetSpec::Home(t) => (Owner::Home(&t.user), &t.slug),
            TargetSpec::SharedHome(t) => (Owner::Home("shared"), &t.slug),
            TargetSpec::System(t) => (Owner::Host(&t.host), &t.slug),
            TargetSpec::Forgejo(t) => (Owner::Module, &t.slug),
        };
        source_path(owner, category, &slug.replace('-', "_"))
    }

    pub fn module_path(&self) -> PathBuf {
        self.module_path_in(&RenderLayout::default())
    }

    pub fn module_path_in(&self, layout: &RenderLayout) -> PathBuf {
        layout.module_dir_for(self).join(self.module_file_name())
    }

    fn module_file_name(&self) -> String {
        let slug = match self {
            TargetSpec::Home(t) => &t.slug,
            TargetSpec::SharedHome(t) => &t.slug,
            TargetSpec::System(t) => &t.slug,
            TargetSpec::Forgejo(t) => &t.slug,
        };
        format!("{}.nix", slug.replace('-', "_"))
    }

    pub fn default_nix(&self) -> PathBuf {
        self.default_nix_in(&RenderLayout::default())
    }

    pub fn default_nix_in(&self, layout: &RenderLayout) -> PathBuf {
        layout.module_dir_for(self).join("default.nix")
    }

    pub fn stack(&self) -> Stack {
        match self {
            TargetSpec::Home(_) => Stack::Home,
            TargetSpec::SharedHome(_) => Stack::Home,
            TargetSpec::System(_) => Stack::System,
            TargetSpec::Forgejo(_) => Stack::Forgejo,
        }
    }
}

pub fn render_modules(
    host_dir: &Path,
    targets: &[TargetSpec],
    generator: Option<&GeneratorSpec>,
    category: Option<crate::layout::Category>,
) -> anyhow::Result<Vec<RenderedModule>> {
    render_modules_with_layout(
        host_dir,
        targets,
        generator,
        category,
        &RenderLayout::default(),
    )
}

pub fn render_modules_with_layout(
    host_dir: &Path,
    targets: &[TargetSpec],
    generator: Option<&GeneratorSpec>,
    category: Option<crate::layout::Category>,
    layout: &RenderLayout,
) -> anyhow::Result<Vec<RenderedModule>> {
    layout.validate_lib_binding()?;
    targets
        .iter()
        .map(|target| {
            let module_dir = layout.module_dir_for(target);
            validate_relative_module_path(&module_dir)?;
            Ok(RenderedModule {
                path: module_dir.join(target.module_file_name()),
                body: render_body_with_binding(target, generator, category, &layout.lib_binding),
                default_nix: module_dir.join("default.nix"),
                secret_path: target.secret_path_for(host_dir, category)?,
                stack: target.stack(),
            })
        })
        .collect()
}

pub fn render_body(target: &TargetSpec, generator: Option<&GeneratorSpec>) -> String {
    render_body_in(target, generator, None)
}

/// [`render_body`], naming the source through the category-taking resolver
/// forms when `category` is given.
pub fn render_body_in(
    target: &TargetSpec,
    generator: Option<&GeneratorSpec>,
    category: Option<crate::layout::Category>,
) -> String {
    render_body_with_binding(target, generator, category, LIB_BINDING)
}

/// [`render_body_in`] parameterized over the consumer's [`RenderLayout`].
pub fn render_body_with_layout(
    target: &TargetSpec,
    generator: Option<&GeneratorSpec>,
    category: Option<crate::layout::Category>,
    layout: &RenderLayout,
) -> anyhow::Result<String> {
    layout.validate_lib_binding()?;
    Ok(render_body_with_binding(
        target,
        generator,
        category,
        &layout.lib_binding,
    ))
}

fn render_body_with_binding(
    target: &TargetSpec,
    generator: Option<&GeneratorSpec>,
    category: Option<crate::layout::Category>,
    binding: &str,
) -> String {
    let age_name = match target {
        TargetSpec::Home(t) => &t.age_name,
        TargetSpec::SharedHome(t) => &t.age_name,
        TargetSpec::System(t) => &t.age_name,
        TargetSpec::Forgejo(t) => &t.age_name,
    };
    let stack = match target {
        TargetSpec::Home(_) => "home",
        TargetSpec::SharedHome(_) => "home",
        TargetSpec::System(_) => "system",
        TargetSpec::Forgejo(_) => "forgejo",
    };

    let source = render_source(&target.source_expr(), category);
    let generator_lines = render_generator(generator);
    let targets = render_targets(target);

    format!(
        "{{\n  {lib},\n  secrets,\n  ...\n}}: {{\n  imports = [\n    ({lib}.mkSecret {{\n      name = \"{}\";\n      stack = \"{}\";\n      source = {};\n{}{}    }})\n  ];\n}}\n",
        nix_string(age_name),
        stack,
        source,
        generator_lines,
        targets,
        lib = binding,
    )
}

fn render_generator(generator: Option<&GeneratorSpec>) -> String {
    match generator {
        None => String::new(),
        Some(GeneratorSpec::Passphrase { length }) => {
            format!("      generator = \"passphrase\";\n      length = {length};\n")
        }
        Some(GeneratorSpec::SshKey { algorithm }) => {
            format!(
                "      generator = \"ssh-key\";\n      algorithm = \"{}\";\n",
                nix_string(algorithm)
            )
        }
        Some(GeneratorSpec::GpgKeyPair { user_id }) => {
            format!(
                "      generator = \"gpg-key-pair\";\n      userId = \"{}\";\n",
                nix_string(user_id)
            )
        }
    }
}

/// The `source = …;` line a generated module carries for `target`.
pub(crate) fn render_source_line(
    target: &TargetSpec,
    category: Option<crate::layout::Category>,
) -> String {
    format!(
        "source = {};",
        render_source(&target.source_expr(), category)
    )
}

/// The resolver call naming a source. With a category it is the canonical
/// layout's `secrets.user USER CATEGORY NAME`, `secrets.host HOST CATEGORY
/// NAME` or `secrets.module CATEGORY NAME`; a module subpath keeps only its
/// last component, the category taking the directory's place.
fn render_source(source: &SourceExpr, category: Option<crate::layout::Category>) -> String {
    let category = category.map(|c| format!(" \"{c}\"")).unwrap_or_default();
    match source {
        SourceExpr::User { user, slug } => {
            format!(
                "secrets.user \"{}\"{category} \"{}\"",
                nix_string(user),
                nix_string(slug)
            )
        }
        SourceExpr::Host { host, slug } => {
            format!(
                "secrets.host \"{}\"{category} \"{}\"",
                nix_string(host),
                nix_string(slug)
            )
        }
        SourceExpr::Module { subpath } if !category.is_empty() => {
            let name = subpath.rsplit('/').next().unwrap_or(subpath);
            format!("secrets.module{category} \"{}\"", nix_string(name))
        }
        SourceExpr::Module { subpath } => format!("secrets.module \"{}\"", nix_string(subpath)),
    }
}

fn render_targets(target: &TargetSpec) -> String {
    match target {
        TargetSpec::Home(t) => {
            let mut out = String::new();
            if !t.env_vars.is_empty() {
                out.push_str(&format!(
                    "      targets.home.env = [{}];\n",
                    render_string_list(&t.env_vars)
                ));
            }
            if let Some(path) = &t.file_path {
                out.push_str(&format!(
                    "      targets.home.file = {{\n        path = \"{}\";\n      }};\n",
                    nix_string(path)
                ));
            }
            out
        }
        TargetSpec::SharedHome(t) => {
            if t.env_vars.is_empty() {
                String::new()
            } else {
                format!(
                    "      targets.home.env = [{}];\n",
                    render_string_list(&t.env_vars)
                )
            }
        }
        TargetSpec::System(t) => {
            let mut out = String::new();
            if !t.env_vars.is_empty() {
                out.push_str(&format!(
                    "      targets.system.env = {{\n        vars = [{}];\n        services = [{}];\n      }};\n",
                    render_string_list(&t.env_vars),
                    render_string_list(&t.services)
                ));
            }
            if let Some(path) = &t.file_path {
                out.push_str(&format!(
                    "      targets.system.file = {{\n        path = \"{}\";\n      }};\n",
                    nix_string(path)
                ));
            }
            out
        }
        TargetSpec::Forgejo(t) => match &t.credential_name {
            Some(name) if !t.instances.is_empty() => format!(
                "      targets.forgejo.credential = {{\n        name = \"{}\";\n        instances = [{}];\n      }};\n",
                nix_string(name),
                render_string_list(&t.instances)
            ),
            _ => String::new(),
        },
    }
}

fn render_string_list(values: &[String]) -> String {
    values
        .iter()
        .map(|v| format!("\"{}\"", nix_string(v)))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn nix_string(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${")
}

pub fn default_forgejo_age_name(instance: &str, slug: &str) -> String {
    format!("forgejoRunner{}{}", camel(instance), camel(slug))
        .replace(|c: char| !c.is_ascii_alphanumeric(), "")
}

pub fn default_forgejo_ssh_key_age_name(slug: &str) -> String {
    format!("forgejoActions{}", camel(slug)).replace(|c: char| !c.is_ascii_alphanumeric(), "")
}

/// kebab/snake -> CamelCase. Treats `-` and `_` as boundaries; an already-cased
/// segment keeps its internal casing (`nixTrusted` -> `NixTrusted`).
pub fn camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut next_upper = true;
    for c in s.chars() {
        if c == '-' || c == '_' {
            next_upper = true;
            continue;
        }
        if next_upper {
            out.extend(c.to_uppercase());
            next_upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::DEFAULT_HOST_SECRET_DIR;

    #[test]
    fn custom_lib_binding_must_be_a_unique_nix_identifier() {
        let target = TargetSpec::SharedHome(SharedHomeTarget {
            slug: "token".into(),
            age_name: "token".into(),
            env_vars: Vec::new(),
        });
        for (binding, reason) in [
            ("secrets", "generated module argument"),
            ("__curPos", "built-in special identifier"),
            ("let", "reserved Nix keyword"),
            ("bad binding", "must be a Nix identifier"),
            ("9lib", "must be a Nix identifier"),
            ("", "must be a Nix identifier"),
        ] {
            let layout = RenderLayout {
                lib_binding: binding.into(),
                ..RenderLayout::generic()
            };
            let direct = render_body_with_layout(&target, None, None, &layout).unwrap_err();
            let batch = render_modules_with_layout(
                host_dir(),
                std::slice::from_ref(&target),
                None,
                None,
                &layout,
            )
            .unwrap_err();
            assert!(direct.to_string().contains(reason), "{direct}");
            assert_eq!(batch.to_string(), direct.to_string());
        }
        let layout = RenderLayout {
            lib_binding: "_lib-binding2'".into(),
            ..RenderLayout::generic()
        };
        let body = render_body_with_layout(&target, None, None, &layout).unwrap();
        assert!(body.starts_with("{\n  _lib-binding2',\n  secrets,"));
        assert!(body.contains("_lib-binding2'.mkSecret"));
    }

    #[test]
    fn category_selects_canonical_paths_and_resolver_forms() {
        use crate::layout::Category;
        let home = TargetSpec::Home(HomeTarget {
            user: "can".into(),
            slug: "syndb-oa-github-secret".into(),
            age_name: "can-syndb-oa-github-secret".into(),
            env_vars: vec!["OA_GITHUB_SECRET".into()],
            file_path: None,
        });
        let system = TargetSpec::System(SystemTarget {
            host: "thething".into(),
            slug: "vikunja-mailer".into(),
            age_name: "thething-vikunja-mailer".into(),
            env_vars: vec!["MAILER".into()],
            services: Vec::new(),
            file_path: None,
        });
        let forgejo = TargetSpec::Forgejo(ForgejoTarget {
            slug: "runner-token".into(),
            age_name: "actions-runner-token".into(),
            credential_name: Some("token".into()),
            instances: vec!["actions".into()],
        });
        let cases = [
            (
                &home,
                Category::Oauth,
                "age/secrets/home/can/oauth/syndb_oa_github_secret.age",
                "source = secrets.user \"can\" \"oauth\" \"syndb-oa-github-secret\";",
            ),
            (
                &system,
                Category::App,
                "age/secrets/root/hosts/thething/app/vikunja_mailer.age",
                "source = secrets.host \"thething\" \"app\" \"vikunja-mailer\";",
            ),
            (
                &forgejo,
                Category::Forge,
                "age/secrets/root/modules/forge/runner_token.age",
                "source = secrets.module \"forge\" \"runner-token\";",
            ),
        ];
        for (target, category, path, source) in cases {
            let modules = render_modules(
                host_dir(),
                std::slice::from_ref(target),
                None,
                Some(category),
            )
            .unwrap();
            assert_eq!(modules[0].secret_path, Path::new(path));
            assert!(modules[0].body.contains(source), "{}", modules[0].body);
            // Without a category: the historical path and two-argument form.
            let legacy =
                render_modules(host_dir(), std::slice::from_ref(target), None, None).unwrap();
            assert_eq!(legacy[0].secret_path, target.secret_path(host_dir()));
            assert_eq!(legacy[0].body, render_body(target, None));
        }
    }

    fn host_dir() -> &'static Path {
        Path::new(DEFAULT_HOST_SECRET_DIR)
    }

    #[test]
    fn default_name_matches_formula() {
        assert_eq!(
            default_forgejo_age_name("codeberg", "copr-token"),
            "forgejoRunnerCodebergCoprToken"
        );
        assert_eq!(
            default_forgejo_age_name("nixTrusted", "github-token"),
            "forgejoRunnerNixTrustedGithubToken"
        );
    }

    #[test]
    fn camel_preserves_internal_casing() {
        assert_eq!(camel("nixTrusted"), "NixTrusted");
        assert_eq!(camel("copr-token"), "CoprToken");
        assert_eq!(camel("atlas"), "Atlas");
        assert_eq!(camel("a_b_c"), "ABC");
    }

    #[test]
    fn render_home_mksecret_shape() {
        let got = render_body(
            &TargetSpec::Home(HomeTarget {
                user: "can".to_string(),
                slug: "kaggle-api-token".to_string(),
                age_name: "can-kaggle-api-token".to_string(),
                env_vars: vec!["KAGGLE_API_TOKEN".to_string()],
                file_path: None,
            }),
            None,
        );
        assert!(got.contains("name = \"can-kaggle-api-token\";"));
        assert!(got.contains("stack = \"home\";"));
        assert!(got.contains("source = secrets.user \"can\" \"kaggle-api-token\";"));
        assert!(got.contains("targets.home.env = [\"KAGGLE_API_TOKEN\"];"));
        assert!(got.contains("canixLib.mkSecret"));
    }

    #[test]
    fn render_shared_home_mksecret_shape() {
        let got = render_body(
            &TargetSpec::SharedHome(SharedHomeTarget {
                slug: "deepseek".to_string(),
                age_name: "shared-deepseek".to_string(),
                env_vars: vec!["DEEPSEEK_API_KEY".to_string()],
            }),
            None,
        );
        assert!(got.contains("name = \"shared-deepseek\";"));
        assert!(got.contains("stack = \"home\";"));
        assert!(got.contains("source = secrets.user \"shared\" \"deepseek\";"));
        assert!(got.contains("targets.home.env = [\"DEEPSEEK_API_KEY\"];"));
    }

    #[test]
    fn render_system_mksecret_shape() {
        let got = render_body(
            &TargetSpec::System(SystemTarget {
                host: "thething".to_string(),
                slug: "vikunja-mailer".to_string(),
                age_name: "thething-vikunja-mailer".to_string(),
                env_vars: vec!["VIKUNJA_MAILER_PASSWORD".to_string()],
                services: vec!["vikunja".to_string()],
                file_path: Some("/run/secrets/vikunja-mailer".to_string()),
            }),
            Some(&GeneratorSpec::Passphrase { length: 48 }),
        );
        assert!(got.contains("name = \"thething-vikunja-mailer\";"));
        assert!(got.contains("stack = \"system\";"));
        assert!(got.contains("source = secrets.host \"thething\" \"vikunja-mailer\";"));
        assert!(got.contains("generator = \"passphrase\";"));
        assert!(got.contains("length = 48;"));
        assert!(got.contains("vars = [\"VIKUNJA_MAILER_PASSWORD\"];"));
        assert!(got.contains("services = [\"vikunja\"];"));
        assert!(got.contains("path = \"/run/secrets/vikunja-mailer\";"));
    }

    #[test]
    fn render_forgejo_mksecret_shape() {
        let got = render_body(
            &TargetSpec::Forgejo(ForgejoTarget {
                slug: "copr-token".to_string(),
                age_name: "forgejoRunnerCodebergCoprToken".to_string(),
                credential_name: Some("copr-token".to_string()),
                instances: vec!["codeberg".to_string()],
            }),
            None,
        );
        assert!(got.contains("name = \"forgejoRunnerCodebergCoprToken\";"));
        assert!(got.contains("stack = \"forgejo\";"));
        assert!(got.contains("source = secrets.module \"forgejo-runner/copr-token\";"));
        assert!(got.contains("name = \"copr-token\";"));
        assert!(got.contains("instances = [\"codeberg\"];"));
    }

    #[test]
    fn render_forgejo_source_only_ssh_key_shape() {
        let got = render_body(
            &TargetSpec::Forgejo(ForgejoTarget {
                slug: "aur-ssh-key".to_string(),
                age_name: default_forgejo_ssh_key_age_name("aur-ssh-key"),
                credential_name: None,
                instances: Vec::new(),
            }),
            Some(&GeneratorSpec::SshKey {
                algorithm: "ed25519".to_string(),
            }),
        );
        assert!(got.contains("name = \"forgejoActionsAurSshKey\";"));
        assert!(got.contains("stack = \"forgejo\";"));
        assert!(got.contains("source = secrets.module \"forgejo-runner/aur-ssh-key\";"));
        assert!(got.contains("generator = \"ssh-key\";"));
        assert!(got.contains("algorithm = \"ed25519\";"));
        assert!(!got.contains("targets.forgejo.credential"));
    }

    #[test]
    fn render_forgejo_runner_injected_ssh_key_shape() {
        let got = render_body(
            &TargetSpec::Forgejo(ForgejoTarget {
                slug: "aur-ssh-key".to_string(),
                age_name: default_forgejo_ssh_key_age_name("aur-ssh-key"),
                credential_name: Some("AUR_SSH_KEY".to_string()),
                instances: vec!["codeberg".to_string(), "nixTrusted".to_string()],
            }),
            Some(&GeneratorSpec::SshKey {
                algorithm: "ed25519".to_string(),
            }),
        );
        assert!(got.contains("name = \"forgejoActionsAurSshKey\";"));
        assert!(got.contains("targets.forgejo.credential = {"));
        assert!(got.contains("name = \"AUR_SSH_KEY\";"));
        assert!(got.contains("instances = [\"codeberg\" \"nixTrusted\"];"));
    }

    #[test]
    fn target_paths_match_legacy_formulas() {
        let home = TargetSpec::Home(HomeTarget {
            user: "can".to_string(),
            slug: "kaggle-api-token".to_string(),
            age_name: "can-kaggle-api-token".to_string(),
            env_vars: vec!["KAGGLE_API_TOKEN".to_string()],
            file_path: None,
        });
        assert_eq!(
            home.secret_path(host_dir()),
            PathBuf::from("age/secrets/users/can/kaggle_api_token.age")
        );
        assert_eq!(
            home.module_path(),
            PathBuf::from("home/user/can/repositories/kaggle_api_token.nix")
        );

        let shared = TargetSpec::SharedHome(SharedHomeTarget {
            slug: "deepseek".to_string(),
            age_name: "shared-deepseek".to_string(),
            env_vars: vec!["DEEPSEEK_API_KEY".to_string()],
        });
        assert_eq!(
            shared.secret_path(host_dir()),
            PathBuf::from("age/secrets/users/shared/deepseek.age")
        );
        assert_eq!(
            shared.module_path(),
            PathBuf::from("home/user/shared/deepseek.nix")
        );
        assert_eq!(
            shared.default_nix(),
            PathBuf::from("home/user/shared/default.nix")
        );

        let forgejo = TargetSpec::Forgejo(ForgejoTarget {
            slug: "copr-token".to_string(),
            age_name: default_forgejo_age_name("codeberg", "copr-token"),
            credential_name: Some("copr-token".to_string()),
            instances: vec!["codeberg".to_string()],
        });
        assert_eq!(
            forgejo.secret_path(host_dir()),
            PathBuf::from("age/secrets/modules/forgejo-runner/copr_token.age")
        );
        assert_eq!(
            forgejo.module_path(),
            PathBuf::from("root/modules/server/forgejo_runner_secrets/copr_token.nix")
        );

        // Regression: slug dashes must become underscores in age file and module paths
        let dashy_home = TargetSpec::SharedHome(SharedHomeTarget {
            slug: "gmi-cloud".to_string(),
            age_name: "shared-gmi-cloud".to_string(),
            env_vars: vec!["GMI_CLOUD_API_KEY".to_string()],
        });
        assert_eq!(
            dashy_home.secret_path(host_dir()),
            PathBuf::from("age/secrets/users/shared/gmi_cloud.age")
        );
        assert_eq!(
            dashy_home.module_path(),
            PathBuf::from("home/user/shared/gmi_cloud.nix")
        );
    }

    #[test]
    fn system_secret_path_follows_host_dir_override() {
        let system = TargetSpec::System(SystemTarget {
            host: "atlas".to_string(),
            slug: "colibri-atlas-api-key".to_string(),
            age_name: "atlas-colibri-atlas-api-key".to_string(),
            env_vars: Vec::new(),
            services: Vec::new(),
            file_path: None,
        });
        assert_eq!(
            system.secret_path(host_dir()),
            PathBuf::from("age/secrets/hosts/atlas/colibri_atlas_api_key.age")
        );
        assert_eq!(
            system.secret_path(Path::new("age/secrets/root/hosts")),
            PathBuf::from("age/secrets/root/hosts/atlas/colibri_atlas_api_key.age")
        );
    }

    #[test]
    fn custom_and_generic_render_layouts_parameterize_paths_and_binding() {
        let home = TargetSpec::Home(HomeTarget {
            user: "alice".to_string(),
            slug: "api-token".to_string(),
            age_name: "alice-api-token".to_string(),
            env_vars: vec!["API_TOKEN".to_string()],
            file_path: None,
        });
        let system = TargetSpec::System(SystemTarget {
            host: "box1".to_string(),
            slug: "db-pass".to_string(),
            age_name: "box1-db-pass".to_string(),
            env_vars: Vec::new(),
            services: Vec::new(),
            file_path: Some("/run/db/pass".to_string()),
        });
        let forgejo = TargetSpec::Forgejo(ForgejoTarget {
            slug: "ci-key".to_string(),
            age_name: "ciKey".to_string(),
            credential_name: None,
            instances: Vec::new(),
        });

        let generic = RenderLayout::generic();
        let modules =
            render_modules_with_layout(host_dir(), &[home, system, forgejo], None, None, &generic)
                .unwrap();

        assert_eq!(
            modules[0].path,
            PathBuf::from("home/alice/secrets/api_token.nix")
        );
        assert_eq!(
            modules[0].default_nix,
            PathBuf::from("home/alice/secrets/default.nix")
        );
        assert!(modules[0].body.contains("secretManagerLib.mkSecret"));
        assert!(!modules[0].body.contains("canixLib"));

        assert_eq!(
            modules[1].path,
            PathBuf::from("hosts/box1/secrets/db_pass.nix")
        );
        assert_eq!(
            modules[1].default_nix,
            PathBuf::from("hosts/box1/secrets/default.nix")
        );
        assert_eq!(
            modules[2].path,
            PathBuf::from("modules/forgejo-runner-secrets/ci_key.nix")
        );
        assert_eq!(
            modules[2].default_nix,
            PathBuf::from("modules/forgejo-runner-secrets/default.nix")
        );
    }
}
