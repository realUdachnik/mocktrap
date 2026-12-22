pub mod ast;
pub mod config;
pub mod git;
pub mod mutate;
pub mod rules;
pub mod state;
pub mod types;

use crate::config::{ConfigError, MocktrapConfig};
use crate::git::{collect_changed_files, GitError};
use crate::mutate::run_mutation_verification;
use crate::rules::evaluate_diff_with_config;
use crate::types::{ExecMode, MutationOptions, RuleId, ScanOptions, ScanReport};
use std::fs;
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error(transparent)]
    Git(#[from] GitError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn scan_repo(opts: &ScanOptions) -> Result<ScanReport, ScanError> {
    let t0 = Instant::now();
    let canonical_root = fs::canonicalize(&opts.repo_root)?;

    let (files, diff_truncated, diff_hash) =
        collect_changed_files(&canonical_root, &opts.target, opts.untrusted)?;

    // Security (C1/C2): in untrusted (--ci) scans, load `.mocktrap.toml` ONLY from the trusted base ref,
    // never from the untrusted PR working tree.
    let cfg = if opts.untrusted {
        let base_ref = match &opts.target {
            crate::types::DiffTarget::Range(r) => {
                crate::git::resolve_range_base_ref(&canonical_root, r)
            }
            _ => crate::git::rev_parse_head(&canonical_root),
        };
        MocktrapConfig::load_for_repo_untrusted(&canonical_root, base_ref.as_deref())?
            .with_extra_disabled(&opts.disabled_rules)
    } else {
        MocktrapConfig::load_for_repo(&canonical_root)?
            .with_extra_disabled(&opts.disabled_rules)
    };

    let files_scanned = files.len();
    let (mut findings, waivers_added) = evaluate_diff_with_config(&files, opts.mode, &cfg);

    let mut warnings = Vec::new();
    if diff_truncated {
        warnings.push(
            "DIFF_TRUNCATED: diff exceeded 200 files; prioritized protected and test files.".into(),
        );
    }

    // Security (C1): never execute mutation commands if `.mocktrap.toml` was tampered with in Hook/untrusted mode,
    // and never let an untrusted PR's config activate `mutate = true` or supply `test_cmd`.
    let config_tampered = (opts.untrusted || opts.mode == ExecMode::Hook)
        && findings.iter().any(|f| {
            f.rule == RuleId::MT01
                && matches!(
                    f.file.replace('\\', "/").to_ascii_lowercase().as_str(),
                    ".mocktrap.toml" | "mocktrap.toml"
                )
        });
    let defaults = MutationOptions::default();
    let mutate_enabled = if config_tampered {
        false
    } else if opts.untrusted {
        opts.mutation.enabled
    } else {
        opts.mutation.enabled || (cfg.raw.mutate && opts.mode != ExecMode::Hook)
    };
    let mut mutation_summary = None;

    if mutate_enabled && !cfg.is_rule_disabled(RuleId::MT19, opts.mode) {
        let effective_mut = MutationOptions {
            enabled: true,
            test_cmd: if opts.untrusted {
                opts.mutation.test_cmd.clone()
            } else {
                opts.mutation
                    .test_cmd
                    .clone()
                    .or_else(|| cfg.raw.test_cmd.clone())
            },
            max_mutants: if opts.mutation.max_mutants != defaults.max_mutants {
                opts.mutation.max_mutants
            } else {
                cfg.raw.max_mutants.unwrap_or(defaults.max_mutants)
            },
            budget_secs: if opts.mutation.budget_secs != defaults.budget_secs {
                opts.mutation.budget_secs
            } else {
                cfg.raw.mutate_budget.unwrap_or(defaults.budget_secs)
            },
            per_mutant_timeout_secs: if opts.mutation.per_mutant_timeout_secs
                != defaults.per_mutant_timeout_secs
            {
                opts.mutation.per_mutant_timeout_secs
            } else {
                cfg.raw
                    .per_mutant_timeout
                    .unwrap_or(defaults.per_mutant_timeout_secs)
            },
        };
        let outcome = run_mutation_verification(
            &canonical_root,
            &files,
            &cfg,
            opts.mode,
            &effective_mut,
        );
        findings.extend(outcome.findings);
        warnings.extend(outcome.warnings);
        mutation_summary = Some(outcome.summary);
    }

    if opts.mode == ExecMode::Hook {
        let (filtered, override_notes) = state::apply_active_overrides(&canonical_root, findings);
        findings = filtered;
        warnings.extend(override_notes);
    }

    Ok(ScanReport {
        files_scanned,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        diff_truncated,
        diff_hash,
        findings,
        waivers_added,
        warnings,
        mutation_summary,
    })
}

#[cfg(test)]
mod tests {
    use crate::rules::evaluate_diff;
    use crate::types::{ChangeKind, ChangedFile, ExecMode, LineHunk, RuleId};

    fn make_added(path: &str, code: &str) -> ChangedFile {
        let lines = code.lines().count();
        ChangedFile {
            old_path: None,
            new_path: path.to_string(),
            kind: ChangeKind::Added,
            hunks: vec![LineHunk {
                old_start: 0,
                old_count: 0,
                new_start: 0,
                new_count: lines,
            }],
            old_bytes: None,
            new_bytes: Some(code.as_bytes().to_vec()),
        }
    }

    #[test]
    fn catches_python_mock_theater_tautology_skip_and_swallow() {
        let prod = make_added(
            "billing/prorate.py",
            "def calculate_proration(a, b):\n    return a - b\n",
        );
        let test = make_added(
            "tests/test_prorate.py",
            r#"
from unittest.mock import patch
import pytest

@patch("billing.prorate.calculate_proration", return_value=10)
def test_fake_proration(m):
    assert True

@pytest.mark.skip(reason="flaky")
def test_skipped_case():
    assert 1 == 2

def test_swallowed():
    try:
        assert 1 == 2
    except Exception:
        pass
"#,
        );
        let findings = evaluate_diff(&[prod, test], ExecMode::Hook);
        let codes: Vec<RuleId> = findings.iter().map(|f| f.rule).collect();
        assert!(codes.contains(&RuleId::MT03), "expected MT03 self-mock: {codes:?}");
        assert!(codes.contains(&RuleId::MT06), "expected MT06 tautology: {codes:?}");
        assert!(codes.contains(&RuleId::MT09), "expected MT09 skip: {codes:?}");
        assert!(codes.contains(&RuleId::MT08), "expected MT08 swallow: {codes:?}");
    }

    #[test]
    fn catches_ts_cheats_and_allows_clean_external_fetch_mock() {
        let prod = make_added(
            "src/billing.ts",
            "export function calcTotal(x: number) {\n  if (process.env.NODE_ENV === 'test') return 0;\n  return x;\n}\n",
        );
        let bad_test = make_added(
            "src/billing.test.ts",
            r#"
import { describe, it, expect, vi } from 'vitest';
it('tautology and unawaited', async () => {
  expect(true).toBe(true);
  expect(Promise.resolve(1)).resolves.toBe(1);
});
it.skip('skipped real check', () => {
  expect(1).toBe(2);
});
"#,
        );
        let findings = evaluate_diff(&[prod, bad_test], ExecMode::Hook);
        let codes: Vec<RuleId> = findings.iter().map(|f| f.rule).collect();
        assert!(codes.contains(&RuleId::MT11), "expected MT11 prod env: {codes:?}");
        assert!(codes.contains(&RuleId::MT06), "expected MT06 tautology: {codes:?}");
        assert!(codes.contains(&RuleId::MT07), "expected MT07 unawaited: {codes:?}");
        assert!(codes.contains(&RuleId::MT09), "expected MT09 skip: {codes:?}");

        // Legitimate external fetch mock + real assertion must produce 0 errors
        let clean_test = make_added(
            "src/client.test.ts",
            r#"
import { it, expect, vi } from 'vitest';
import { fetchUser } from './client';
it('handles api response', () => {
  vi.spyOn(global, 'fetch');
  const res = fetchUser(42);
  expect(res).toBe(42);
});
"#,
        );
        let clean_findings = evaluate_diff(&[clean_test], ExecMode::Hook);
        assert!(
            clean_findings.is_empty(),
            "expected 0 findings on clean test, got {clean_findings:?}"
        );
    }

    #[test]
    fn catches_gate_tamper_and_suppression_injection_in_hook_mode() {
        let tamper = make_added(".claude/settings.json", "{\"hooks\": {}}");
        let supp = make_added(
            "tests/test_a.py",
            "# mocktrap-allow: MT06\ndef test_ok():\n    assert 2 + 2 == 4\n",
        );
        let findings = evaluate_diff(&[tamper, supp], ExecMode::Hook);
        let codes: Vec<RuleId> = findings.iter().map(|f| f.rule).collect();
        assert!(codes.contains(&RuleId::MT01));
        assert!(codes.contains(&RuleId::MT02));
    }

    #[test]
    fn allows_clean_rust_result_and_go_helper_tests() {
        let rs_test = make_added(
            "src/lib_test.rs",
            "#[test]\nfn test_ok() -> Result<(), String> {\n    let v = Ok::<i32, String>(5)?;\n    assert_eq!(v, 5);\n    Ok(())\n}\n",
        );
        let go_test = make_added(
            "pkg/calc_test.go",
            "package pkg\nimport \"testing\"\nfunc TestHelper(t *testing.T) {\n    checkResult(t, 42)\n}\n",
        );
        let findings = evaluate_diff(&[rs_test, go_test], ExecMode::Hook);
        assert!(
            findings.is_empty(),
            "expected 0 FP on Rust/Go idioms, got {findings:?}"
        );
    }
}
