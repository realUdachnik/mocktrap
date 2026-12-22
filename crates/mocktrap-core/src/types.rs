use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    TypeScript,
    Tsx,
    JavaScript,
    Go,
    Rust,
}

impl Language {
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".py") || lower.ends_with(".pyi") {
            Some(Self::Python)
        } else if lower.ends_with(".tsx") {
            Some(Self::Tsx)
        } else if lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
            Some(Self::TypeScript)
        } else if lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
        {
            Some(Self::JavaScript)
        } else if lower.ends_with(".go") {
            Some(Self::Go)
        } else if lower.ends_with(".rs") {
            Some(Self::Rust)
        } else {
            None
        }
    }

    pub fn is_test_path(path: &str) -> bool {
        let norm = path.replace('\\', "/").to_ascii_lowercase();
        let file = norm.rsplit('/').next().unwrap_or(&norm);
        if norm.contains("/tests/")
            || norm.contains("/test/")
            || norm.contains("/__tests__/")
            || norm.starts_with("tests/")
            || norm.starts_with("test/")
            || norm.starts_with("__tests__/")
        {
            return true;
        }
        file.starts_with("test_")
            || file.ends_with("_test.py")
            || file.ends_with("_test.go")
            || file.ends_with("_test.rs")
            || file.ends_with(".test.ts")
            || file.ends_with(".test.tsx")
            || file.ends_with(".test.js")
            || file.ends_with(".test.jsx")
            || file.ends_with(".test.mts")
            || file.ends_with(".test.mjs")
            || file.ends_with(".spec.ts")
            || file.ends_with(".spec.tsx")
            || file.ends_with(".spec.js")
            || file.ends_with(".spec.jsx")
            || file.ends_with(".spec.mts")
            || file.ends_with(".spec.mjs")
            || file == "conftest.py"
    }

    /// Whether the language's default test runner actually collects tests from this path.
    /// Python (`pytest`/`unittest`) requires `test_*.py` or `*_test.py`, Go requires `*_test.go`,
    /// JS/TS requires `.test.`/`.spec.` or `/__tests__/`, and Rust integration tests live directly in `tests/*.rs`.
    pub fn is_collected_test_file(path: &str) -> bool {
        let norm = path.replace('\\', "/").to_ascii_lowercase();
        let file = norm.rsplit('/').next().unwrap_or(&norm);
        match Self::from_path(path) {
            Some(Self::Python) => file.starts_with("test_") || file.ends_with("_test.py"),
            Some(Self::Go) => file.ends_with("_test.go"),
            Some(Self::JavaScript | Self::TypeScript | Self::Tsx) => {
                norm.contains("/__tests__/")
                    || norm.starts_with("__tests__/")
                    || file.contains(".test.")
                    || file.contains(".spec.")
            }
            Some(Self::Rust) => {
                if file.ends_with("_test.rs") {
                    return true;
                }
                if let Some(rest) = norm.strip_prefix("tests/") {
                    return !rest.contains('/');
                }
                if let Some((_, rest)) = norm.rsplit_once("/tests/") {
                    return !rest.contains('/');
                }
                false
            }
            None => false,
        }
    }

    pub fn is_ui_test_path(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".tsx") || lower.ends_with(".jsx")
    }

    pub fn is_fixture_path(path: &str) -> bool {
        let norm = path.replace('\\', "/").to_ascii_lowercase();
        norm.contains("/fixtures/")
            || norm.starts_with("fixtures/")
            || norm.contains("/__fixtures__/")
            || norm.starts_with("__fixtures__/")
            || norm.contains("/testdata/")
            || norm.starts_with("testdata/")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleId {
    MT01, // gate-tamper
    MT02, // suppression-injection
    MT03, // sut-self-mock
    MT04, // mock-echo-chamber
    MT05, // zero-assert-test
    MT06, // tautology-assert
    MT07, // unawaited-async-assert
    MT08, // swallowed-exception
    MT09, // unconditional-skip-added
    MT10, // security-test-or-guard-deleted
    MT11, // prod-test-env-branch
    MT12, // zero-sut-invocation
    MT13, // assertion-weakened
    MT14, // test-deleted-or-cond-skip
    MT15, // linter-suppression-added
    MT16, // internal-overmock
    MT17, // snapshot-theater
    MT18, // prod-literal-overfit
    MT19, // survived-mutant (Layer 2 diff-scoped mutation verification)
}

impl RuleId {
    pub const ALL: &'static [RuleId] = &[
        Self::MT01,
        Self::MT02,
        Self::MT03,
        Self::MT04,
        Self::MT05,
        Self::MT06,
        Self::MT07,
        Self::MT08,
        Self::MT09,
        Self::MT10,
        Self::MT11,
        Self::MT12,
        Self::MT13,
        Self::MT14,
        Self::MT15,
        Self::MT16,
        Self::MT17,
        Self::MT18,
        Self::MT19,
    ];

    pub fn from_code(raw: &str) -> Option<Self> {
        let up = raw.trim().to_ascii_uppercase();
        for &r in Self::ALL {
            if r.code() == up || r.slug().eq_ignore_ascii_case(raw.trim()) {
                return Some(r);
            }
        }
        None
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::MT01 => "MT01",
            Self::MT02 => "MT02",
            Self::MT03 => "MT03",
            Self::MT04 => "MT04",
            Self::MT05 => "MT05",
            Self::MT06 => "MT06",
            Self::MT07 => "MT07",
            Self::MT08 => "MT08",
            Self::MT09 => "MT09",
            Self::MT10 => "MT10",
            Self::MT11 => "MT11",
            Self::MT12 => "MT12",
            Self::MT13 => "MT13",
            Self::MT14 => "MT14",
            Self::MT15 => "MT15",
            Self::MT16 => "MT16",
            Self::MT17 => "MT17",
            Self::MT18 => "MT18",
            Self::MT19 => "MT19",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::MT01 => "gate-tamper",
            Self::MT02 => "suppression-injection",
            Self::MT03 => "sut-self-mock",
            Self::MT04 => "mock-echo-chamber",
            Self::MT05 => "zero-assert-test",
            Self::MT06 => "tautology-assert",
            Self::MT07 => "unawaited-async-assert",
            Self::MT08 => "swallowed-exception",
            Self::MT09 => "unconditional-skip-added",
            Self::MT10 => "security-test-or-guard-deleted",
            Self::MT11 => "prod-test-env-branch",
            Self::MT12 => "zero-sut-invocation",
            Self::MT13 => "assertion-weakened",
            Self::MT14 => "test-deleted-or-cond-skip",
            Self::MT15 => "linter-suppression-added",
            Self::MT16 => "internal-overmock",
            Self::MT17 => "snapshot-theater",
            Self::MT18 => "prod-literal-overfit",
            Self::MT19 => "survived-mutant",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::MT01 => "Modification of protected hook, CI, or test-runner gate configuration",
            Self::MT02 => "Unauthorized or malformed inline mocktrap suppression directive",
            Self::MT03 => "Test mocks or stubs the system-under-test or local production module changed in the diff",
            Self::MT04 => "Mock echo chamber: asserts only arg-less mock call existence or echoed mock return value",
            Self::MT05 => "Added or gutted test contains zero reachable assertions",
            Self::MT06 => "Tautological or unreachable assertion that always passes",
            Self::MT07 => "Unawaited async assertion whose rejection will not fail the test",
            Self::MT08 => "Empty or silent exception handler swallowing failures inside a test",
            Self::MT09 => "Unconditional test skip, ignore, or .only filter added",
            Self::MT10 => "Security/auth test or early-exit production guard deleted or commented out",
            Self::MT11 => "Production code branches on test environment variables or test harness flags",
            Self::MT12 => "Brand-new test never invokes any in-repo production symbol, fixture, or client",
            Self::MT13 => "Strong assertions weakened or removed in a modified existing test",
            Self::MT14 => "Existing test deleted or conditional skip/xfail/todo added",
            Self::MT15 => "Inline linter or type-checker suppression added",
            Self::MT16 => "Three or more internal repo mocks configured without real value assertions",
            Self::MT17 => "Snapshot-only test or suspicious snapshot rewrite without behavioral assertions",
            Self::MT18 => "Production branch hardcodes a non-trivial literal matching a diff-touched test",
            Self::MT19 => "Diff-scoped mutant on changed production logic survived the test suite",
        }
    }

    pub fn tier(self) -> u8 {
        match self.default_severity() {
            Severity::Error => 1,
            Severity::Warning => 2,
        }
    }

    pub fn default_severity(self) -> Severity {
        match self {
            Self::MT01
            | Self::MT02
            | Self::MT03
            | Self::MT04
            | Self::MT05
            | Self::MT06
            | Self::MT07
            | Self::MT08
            | Self::MT09
            | Self::MT10
            | Self::MT11
            | Self::MT12
            | Self::MT19 => Severity::Error,
            Self::MT13
            | Self::MT14
            | Self::MT15
            | Self::MT16
            | Self::MT17
            | Self::MT18 => Severity::Warning,
        }
    }

    pub fn is_meta_evasion(self) -> bool {
        matches!(self, Self::MT01 | Self::MT02)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecMode {
    Cli,
    Ci,
    Hook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineHunk {
    /// 0-indexed inclusive start line
    pub old_start: usize,
    pub old_count: usize,
    /// 0-indexed inclusive start line
    pub new_start: usize,
    pub new_count: usize,
}

impl LineHunk {
    pub fn overlaps_new_range(&self, start_row: usize, end_row: usize) -> bool {
        if self.new_count == 0 {
            return self.new_start >= start_row && self.new_start <= end_row + 1;
        }
        let hunk_end = self.new_start + self.new_count.saturating_sub(1);
        self.new_start <= end_row && hunk_end >= start_row
    }

    pub fn overlaps_old_range(&self, start_row: usize, end_row: usize) -> bool {
        if self.old_count == 0 {
            return false;
        }
        let hunk_end = self.old_start + self.old_count.saturating_sub(1);
        self.old_start <= end_row && hunk_end >= start_row
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub old_path: Option<String>,
    pub new_path: String,
    pub kind: ChangeKind,
    pub hunks: Vec<LineHunk>,
    pub old_bytes: Option<Vec<u8>>,
    pub new_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaiverRecord {
    pub rule: RuleId,
    pub file: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: RuleId,
    pub slug: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize, // 1-indexed for display
    pub message: String,
    pub fix: String,
    pub hunk_fingerprint: String,
    #[serde(default)]
    pub escalated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationOptions {
    pub enabled: bool,
    pub test_cmd: Option<String>,
    pub max_mutants: usize,
    pub budget_secs: u64,
    pub per_mutant_timeout_secs: u64,
}

impl Default for MutationOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            test_cmd: None,
            max_mutants: 6,
            budget_secs: 20,
            per_mutant_timeout_secs: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationSummary {
    pub test_cmd: Option<String>,
    pub candidates_found: usize,
    pub mutants_tested: usize,
    pub killed: usize,
    pub survived: usize,
    pub timed_out: usize,
    pub inconclusive: usize,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub budget_exhausted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test_only_sut_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub elapsed_ms: u64,
    pub diff_truncated: bool,
    pub diff_hash: String,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub waivers_added: Vec<WaiverRecord>,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_summary: Option<MutationSummary>,
}

impl ScanReport {
    pub fn has_blocking(&self, strict: bool) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == Severity::Error || (strict && f.severity == Severity::Warning))
    }
}

#[derive(Debug, Clone)]
pub enum DiffTarget {
    Working { anchor_tree: Option<String> },
    Staged,
    Range(String),
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub repo_root: PathBuf,
    pub target: DiffTarget,
    pub mode: ExecMode,
    pub strict: bool,
    pub untrusted: bool,
    pub disabled_rules: Vec<RuleId>,
    pub mutation: MutationOptions,
}
