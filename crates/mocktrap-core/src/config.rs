use crate::types::{ExecMode, RuleId};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid .mocktrap.toml syntax or unknown field: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid glob pattern '{pattern}': {source}")]
    Glob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("unknown rule id in config: '{0}'")]
    UnknownRule(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
    #[serde(default)]
    pub env_bootstrap_globs: Vec<String>,
    #[serde(default)]
    pub external_mock_allowlist: Vec<String>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub max_new_waivers_per_pr: Option<usize>,
    #[serde(default)]
    pub mutate: bool,
    #[serde(default)]
    pub test_cmd: Option<String>,
    #[serde(default)]
    pub max_mutants: Option<usize>,
    #[serde(default)]
    pub mutate_budget: Option<u64>,
    #[serde(default)]
    pub per_mutant_timeout: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MocktrapConfig {
    pub raw: RawConfig,
    ignore_set: GlobSet,
    env_bootstrap_set: GlobSet,
    disabled_rules: HashSet<RuleId>,
    extra_external_mocks: Vec<String>,
    pub config_path: Option<String>,
}

const DEFAULT_ENV_BOOTSTRAP_GLOBS: &[&str] = &[
    "config.*",
    "**/config.*",
    "**/config/**",
    "env.*",
    "**/env.*",
    "settings.py",
    "**/settings.py",
    "**/settings/**",
    "main.*",
    "**/main.*",
    "cli.*",
    "**/cli.*",
    "bootstrap.*",
    "**/bootstrap.*",
    "setup.*",
    "**/setup.*",
    "vitest.config.*",
    "jest.config.*",
    "vite.config.*",
    "webpack.config.*",
    "next.config.*",
];

fn build_globset(patterns: &[String], defaults: &[&str]) -> Result<GlobSet, ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pat in defaults {
        let g = Glob::new(pat).map_err(|source| ConfigError::Glob {
            pattern: (*pat).to_string(),
            source,
        })?;
        builder.add(g);
    }
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        let g = Glob::new(trimmed).map_err(|source| ConfigError::Glob {
            pattern: trimmed.to_string(),
            source,
        })?;
        builder.add(g);
    }
    builder.build().map_err(|source| ConfigError::Glob {
        pattern: "<globset>".to_string(),
        source,
    })
}

impl Default for MocktrapConfig {
    fn default() -> Self {
        let ignore_set = GlobSet::empty();
        let env_bootstrap_set =
            build_globset(&[], DEFAULT_ENV_BOOTSTRAP_GLOBS).unwrap_or_else(|_| GlobSet::empty());
        Self {
            raw: RawConfig::default(),
            ignore_set,
            env_bootstrap_set,
            disabled_rules: HashSet::new(),
            extra_external_mocks: Vec::new(),
            config_path: None,
        }
    }
}

impl MocktrapConfig {
    pub fn from_toml_str(toml_str: &str, config_path: Option<String>) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(toml_str)?;
        let ignore_set = build_globset(&raw.ignore, &[])?;
        let env_bootstrap_set =
            build_globset(&raw.env_bootstrap_globs, DEFAULT_ENV_BOOTSTRAP_GLOBS)?;

        let mut disabled_rules = HashSet::new();
        for code in &raw.disabled_rules {
            let Some(rule) = RuleId::from_code(code) else {
                return Err(ConfigError::UnknownRule(code.clone()));
            };
            disabled_rules.insert(rule);
        }

        let extra_external_mocks = raw
            .external_mock_allowlist
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            raw,
            ignore_set,
            env_bootstrap_set,
            disabled_rules,
            extra_external_mocks,
            config_path,
        })
    }

    pub fn load_for_repo(repo_root: &Path) -> Result<Self, ConfigError> {
        for candidate in [".mocktrap.toml", "mocktrap.toml"] {
            let p = repo_root.join(candidate);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let content = fs::read_to_string(&p).map_err(|source| ConfigError::Io {
                    path: p.display().to_string(),
                    source,
                })?;
                return Self::from_toml_str(&content, Some(candidate.to_string()));
            }
        }
        Ok(Self::default())
    }

    /// Load `.mocktrap.toml` strictly from a trusted base ref (for untrusted PR / CI scans).
    /// Never reads `.mocktrap.toml` from an untrusted PR working tree.
    pub fn load_for_repo_untrusted(
        repo_root: &Path,
        base_ref: Option<&str>,
    ) -> Result<Self, ConfigError> {
        if let Some(bref) = base_ref {
            for candidate in [".mocktrap.toml", "mocktrap.toml"] {
                if let Some(content) = crate::git::read_file_at_ref(repo_root, bref, candidate) {
                    return Self::from_toml_str(&content, Some(candidate.to_string()));
                }
            }
        }
        Ok(Self::default())
    }

    pub fn with_extra_disabled(mut self, rules: &[RuleId]) -> Self {
        for &r in rules {
            self.disabled_rules.insert(r);
        }
        self
    }

    /// Returns true if `rel_path` matches a user-configured ignore glob.
    /// Never ignores protected gate/hook config files in Hook or CI mode.
    pub fn is_ignored(&self, rel_path: &str, mode: ExecMode) -> bool {
        if matches!(mode, ExecMode::Hook | ExecMode::Ci)
            && crate::git::is_protected_path(rel_path)
        {
            return false;
        }
        let norm = rel_path.replace('\\', "/");
        self.ignore_set.is_match(&norm)
    }

    pub fn is_env_bootstrap_path(&self, rel_path: &str) -> bool {
        let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
        self.env_bootstrap_set.is_match(&norm)
    }

    /// Check whether a rule is disabled. In Hook and CI modes, MT01 and MT02 are NEVER disableable.
    pub fn is_rule_disabled(&self, rule: RuleId, mode: ExecMode) -> bool {
        if matches!(mode, ExecMode::Hook | ExecMode::Ci) && rule.is_meta_evasion() {
            return false;
        }
        self.disabled_rules.contains(&rule)
    }

    pub fn extra_external_mocks(&self) -> &[String] {
        &self.extra_external_mocks
    }
}
