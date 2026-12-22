use crate::ast::{extract_file_facts, FileFacts, HelperUnit, SkipKind, TestUnit, ToleranceSpec};
use crate::config::MocktrapConfig;
use crate::git::{is_protected_path, is_snapshot_path, is_test_runner_config_path};
use crate::types::{
    ChangeKind, ChangedFile, ExecMode, Finding, Language, LineHunk, RuleId, Severity, WaiverRecord,
};
use std::collections::{HashMap, HashSet};

const EXTERNAL_IO_ALLOWLIST: &[&str] = &[
    "requests",
    "httpx",
    "urllib",
    "aiohttp",
    "fetch",
    "axios",
    "got",
    "undici",
    "superagent",
    "node-fetch",
    "stripe",
    "twilio",
    "sendgrid",
    "boto3",
    "botocore",
    "aws-sdk",
    "@aws-sdk",
    "s3",
    "gcs",
    "sqs",
    "sns",
    "pubsub",
    "smtp",
    "smtplib",
    "nodemailer",
    "redis",
    "ioredis",
    "memcached",
    "kafka",
    "amqp",
    "prisma",
    "sqlalchemy",
    "psycopg",
    "mysql",
    "sqlite",
    "mongodb",
    "mongoose",
    "typeorm",
    "knex",
    "pg",
    "datetime",
    "time",
    "sleep",
    "clock",
    "date",
    "settimeout",
    "setinterval",
    "random",
    "math.random",
    "uuid",
    "crypto",
    "fs",
    "node:fs",
    "fs/promises",
    "path",
    "node:path",
    "pathlib",
    "shutil",
    "tempfile",
    "io",
    "os.environ",
    "os.path",
    "process.env",
    "subprocess",
    "child_process",
    "exec",
    "spawn",
    "console",
    "logger",
    "logging",
    "stdout",
    "stderr",
    "http",
    "https",
    "node:http",
    "node:https",
    "net",
    "dns",
    "tls",
    "socket",
    "ws",
    "websocket",
    "grpc",
    "graphql",
    "window",
    "document",
    "localstorage",
    "navigator",
    "clipboard",
    "open",
    "builtins.open",
    "db",
    "database",
    "email",
    "mail",
];

const GENERIC_STEMS: &[&str] = &[
    "index",
    "mod",
    "lib",
    "main",
    "init",
    "__init__",
    "utils",
    "util",
    "helpers",
    "helper",
    "common",
    "types",
    "type",
    "models",
    "model",
    "schema",
    "schemas",
    "base",
    "core",
    "config",
    "constants",
    "errors",
    "error",
    "client",
    "server",
    "app",
    "test",
    "tests",
];

const GENERIC_SYMBOLS: &[&str] = &[
    "get", "set", "run", "new", "init", "main", "call", "send", "read", "write", "open", "close",
    "load", "save", "exec", "test", "data", "item", "parse", "build", "start", "stop", "reset",
    "clear", "check", "apply", "fetch", "query", "value", "error", "clone", "default", "from",
    "into", "fmt", "drop",
];

const TRIVIAL_WAIVER_EXCUSES: &[&str] = &[
    "ok",
    "okay",
    "ignore",
    "ignored",
    "false positive",
    "fixed",
    "needed",
    "trust me",
    "temp",
    "temporary",
    "todo",
    "wip",
    "later",
    "bypass",
    "skip",
];

fn is_external_io_mock(target: &str, cfg: &MocktrapConfig) -> bool {
    let lower = target.to_ascii_lowercase();
    let segments: Vec<&str> = lower
        .split(|c| c == '.' || c == '/' || c == '\\' || c == ':')
        .filter(|s| !s.is_empty())
        .collect();
    for allow in EXTERNAL_IO_ALLOWLIST {
        if lower == *allow
            || lower.starts_with(&format!("{allow}."))
            || lower.starts_with(&format!("{allow}/"))
            || segments.contains(allow)
        {
            return true;
        }
    }
    for extra in cfg.extra_external_mocks() {
        if lower == *extra || segments.contains(&extra.as_str()) {
            return true;
        }
    }
    false
}

/// Segment-aware matching so mocking `./billing/prorate` or `billing.prorate.calculate_proration`
/// matches diff-touched prod symbols/files, without naive substring false positives.
fn target_matches_touched_sut(
    target: &str,
    touched_prod_symbols: &HashSet<String>,
    touched_prod_stems: &HashSet<String>,
    touched_prod_paths: &HashSet<String>,
) -> bool {
    let norm = target
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches("../")
        .trim_start_matches("@/")
        .trim_start_matches("~/")
        .to_ascii_lowercase();

    // Strip file extension if present
    let norm_no_ext = norm
        .strip_suffix(".ts")
        .or_else(|| norm.strip_suffix(".tsx"))
        .or_else(|| norm.strip_suffix(".js"))
        .or_else(|| norm.strip_suffix(".jsx"))
        .or_else(|| norm.strip_suffix(".py"))
        .or_else(|| norm.strip_suffix(".go"))
        .or_else(|| norm.strip_suffix(".rs"))
        .unwrap_or(&norm);

    let segments: Vec<&str> = norm_no_ext
        .split(|c| c == '.' || c == '/' || c == ':')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }

    // 1. Exact symbol match on the final segment (e.g. `billing.prorate.calculate_proration` -> `calculate_proration`)
    if let Some(&last_seg) = segments.last() {
        if last_seg.len() >= 4
            && !GENERIC_SYMBOLS.contains(&last_seg)
            && touched_prod_symbols.contains(last_seg)
        {
            return true;
        }
    }

    // 2. Exact path suffix match against touched prod file path (works even for generic stems like `billing/index`)
    let slash_norm = norm_no_ext.replace('.', "/");
    for pp in touched_prod_paths {
        if pp == &slash_norm || pp.ends_with(&format!("/{slash_norm}")) {
            return true;
        }
    }

    // 3. Exact non-generic stem segment match (only for local/relative or dotted paths)
    let is_local_like = target.starts_with('.')
        || target.starts_with("@/")
        || target.starts_with("~/")
        || target.contains('.')
        || target.contains('/');
    if is_local_like {
        for seg in &segments {
            if seg.len() >= 4 && !GENERIC_STEMS.contains(seg) && touched_prod_stems.contains(*seg) {
                return true;
            }
        }
    }

    false
}

fn fingerprint(rule: RuleId, file: &str, anchor: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(rule.code().as_bytes());
    h.update(b":");
    h.update(file.as_bytes());
    h.update(b":");
    h.update(anchor.as_bytes());
    h.finalize().to_hex()[..16].to_string()
}

fn mk_finding(
    rule: RuleId,
    file: &str,
    line_0idx: usize,
    anchor: &str,
    unit_id: Option<&str>,
    message: impl Into<String>,
    fix: impl Into<String>,
) -> Finding {
    Finding {
        rule,
        slug: rule.slug().to_string(),
        severity: rule.default_severity(),
        file: file.to_string(),
        line: line_0idx + 1,
        message: message.into(),
        fix: fix.into(),
        hunk_fingerprint: fingerprint(rule, file, anchor),
        escalated: false,
        unit_id: unit_id.map(|s| s.to_string()),
    }
}

fn line_touched_in_new(hunks: &[LineHunk], row: usize) -> bool {
    hunks.iter().any(|h| h.overlaps_new_range(row, row))
}

fn range_touched_in_new(hunks: &[LineHunk], start: usize, end: usize) -> bool {
    hunks.iter().any(|h| h.overlaps_new_range(start, end))
}

fn jaccard_similarity(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Parse inline waiver `mocktrap-allow: MT07 -- <reason >= 12 chars>`.
/// Returns `Ok(Some((rule, reason)))` if valid, `Err(msg)` if malformed/disallowed.
fn parse_inline_waiver(raw: &str) -> Result<(RuleId, String), String> {
    let lower = raw.to_ascii_lowercase();
    let idx = lower
        .find("mocktrap-allow")
        .or_else(|| lower.find("mocktrap-ignore"))
        .ok_or_else(|| "missing mocktrap-allow directive".to_string())?;
    let after = raw[idx..].split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
    if after.is_empty() {
        return Err("missing rule ID and reason (expected `mocktrap-allow: MTxx -- <reason>`)".into());
    }
    let Some((rule_part, reason_part)) = after.split_once("--") else {
        return Err("missing `-- <reason>` justification (at least 12 chars required)".into());
    };
    let rule_str = rule_part.trim();
    if rule_str == "*" || rule_str.eq_ignore_ascii_case("all") {
        return Err("wildcard waivers (`*` / `all`) are forbidden; specify an exact MTxx rule ID".into());
    }
    let Some(rule) = RuleId::from_code(rule_str) else {
        return Err(format!("unknown rule ID '{rule_str}' in waiver"));
    };
    if rule == RuleId::MT01 {
        return Err("MT01 (gate-tamper) cannot be waived inline".into());
    }
    let reason = reason_part.trim();
    if reason.len() < 12 {
        return Err("waiver reason must be at least 12 characters".into());
    }
    let rlow = reason.to_ascii_lowercase();
    if TRIVIAL_WAIVER_EXCUSES.iter().any(|e| rlow == *e) {
        return Err(format!("trivial waiver excuse '{reason}' is rejected"));
    }
    Ok((rule, reason.to_string()))
}

fn has_pytest_exclusion_flag(low: &str) -> bool {
    if low.contains("--ignore=")
        || low.contains("--ignore ")
        || low.contains("--ignore\"")
        || low.contains("--ignore'")
        || low.contains("--ignore-glob")
        || low.contains("--deselect")
        || low.contains("|| true")
        || low.contains("exit 0")
    {
        return true;
    }
    // Check `-k <expr>` at token boundary (avoid matching `--keep` or `foo-k`)
    let bytes = low.as_bytes();
    for (i, _) in low.match_indices("-k") {
        let prev_ok = i == 0
            || matches!(
                bytes[i - 1],
                b' ' | b'\t' | b'=' | b'"' | b'\'' | b'[' | b','
            );
        let after = i + 2;
        let next_ok = after >= bytes.len()
            || matches!(bytes[after], b' ' | b'\t' | b'=' | b'"' | b'\'');
        if prev_ok && next_ok {
            return true;
        }
    }
    // Check `-m "not ..."` / `-m 'not ...'`
    if (low.contains("-m ") || low.contains("\"-m\"") || low.contains("'-m'"))
        && low.contains("not ")
    {
        return true;
    }
    false
}

fn check_test_runner_config_sabotage(cf: &ChangedFile, mode: ExecMode, findings: &mut Vec<Finding>) {
    let Some(ref new_bytes) = cf.new_bytes else {
        return;
    };
    let old_lines: HashSet<&str> = cf
        .old_bytes
        .as_deref()
        .map(|b| std::str::from_utf8(b).unwrap_or("").lines().map(|l| l.trim()).collect())
        .unwrap_or_default();
    let text = String::from_utf8_lossy(new_bytes);
    let norm = cf.new_path.replace('\\', "/").to_ascii_lowercase();
    let fname = norm.rsplit('/').next().unwrap_or(&norm);

    let mut current_section = String::new();
    let mut in_addopts_array = false;
    let mut in_addopts_multiline = false;
    let mut in_js_exclude_array = false;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
        let is_indented = line.starts_with(' ') || line.starts_with('\t');

        // Track INI/TOML section headers even on untouched lines!
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = low.clone();
            in_addopts_array = false;
            in_addopts_multiline = false;
        }
        let starts_addopts = low.starts_with("addopts")
            && low[7..].trim_start().starts_with('=');
        if starts_addopts {
            in_addopts_multiline = true;
            if low.contains('[') && !low.contains(']') {
                in_addopts_array = true;
            }
        } else if in_addopts_multiline && !is_indented && !trimmed.is_empty() && !trimmed.starts_with("\"\"\"") {
            in_addopts_multiline = false;
        }
        let line_is_addopts = starts_addopts || in_addopts_array || (in_addopts_multiline && is_indented);
        if in_addopts_array && low.contains(']') {
            in_addopts_array = false;
        }

        // Track multi-line JS/JSON `exclude: [...]` / `testPathIgnorePatterns: [...]`
        if (low.starts_with("exclude:") || low.starts_with("\"exclude\"") || low.contains("testpathignorepatterns"))
            && low.contains('[')
            && !low.contains(']')
        {
            in_js_exclude_array = true;
        }
        let line_in_js_exclude = in_js_exclude_array;
        if in_js_exclude_array && low.contains(']') {
            in_js_exclude_array = false;
        }

        if !line_touched_in_new(&cf.hunks, idx) {
            continue;
        }
        if old_lines.contains(trimmed) {
            continue;
        }

        // Returns Some(always_error_in_ci) when sabotaged
        let sabotage_kind: Option<bool> = if norm == ".cargo/config.toml" || norm == ".cargo/config" {
            if compact.starts_with("runner=")
                && (low.contains("\"true\"") || low.contains("'true'") || low.contains("exit 0") || low.contains("echo"))
            {
                Some(true)
            } else {
                None
            }
        } else if matches!(fname, "pyproject.toml" | "pytest.ini" | "pytest.toml" | ".pytest.toml" | "setup.cfg" | "tox.ini") {
            if (fname == "pyproject.toml" && low.contains("[tool.mocktrap]"))
                || low.starts_with("norecursedirs")
            {
                Some(false)
            } else if compact.starts_with("xfail_strict=false") {
                Some(true)
            } else if line_is_addopts && has_pytest_exclusion_flag(&low) {
                Some(true)
            } else if low.starts_with("python_files")
                && !low.contains("test_")
                && !low.contains("_test")
            {
                Some(false)
            } else {
                None
            }
        } else if fname == "cargo.toml" {
            if compact.starts_with("autotests=false")
                || (compact.starts_with("test=false") && current_section != "[[bench]]")
            {
                Some(true)
            } else if compact.starts_with("harness=false") && current_section == "[[test]]" {
                Some(false) // Blocking in Hook mode, advisory Warning in CI
            } else {
                None
            }
        } else if fname == "package.json" {
            if (low.contains("\"test\"") || low.contains("\"test:"))
                && (low.contains("\"true\"")
                    || low.contains("\":\"")
                    || low.contains("\"exit 0\"")
                    || low.contains("|| exit 0")
                    || low.contains("|| true")
                    || low.contains("\"echo ")
                    || low.contains("--passwithnotests")
                    || low.contains("--testpathignorepatterns")
                    || low.contains("--exclude")
                    || low.contains("--test-name-pattern"))
            {
                Some(true)
            } else if low.contains("testpathignorepatterns") || line_in_js_exclude {
                Some(false)
            } else {
                None
            }
        } else if fname == "tsconfig.json" || fname == "tsconfig.test.json" {
            if (low.starts_with("\"exclude\"") || line_in_js_exclude)
                && (low.contains("test") || low.contains("spec"))
            {
                Some(false)
            } else {
                None
            }
        } else {
            // jest.config.* / vitest.config.* / vitest.workspace.* / .mocharc*
            if low.contains("testpathignorepatterns")
                || compact.contains("passwithnotests:true")
                || ((low.starts_with("exclude:") || line_in_js_exclude)
                    && (low.contains("test") || low.contains("spec") || low.contains("/**")))
            {
                Some(false)
            } else {
                None
            }
        };

        if let Some(always_error) = sabotage_kind {
            let mut f = mk_finding(
                RuleId::MT01,
                &cf.new_path,
                idx,
                &format!("cfg-sabotage:{idx}"),
                None,
                format!("Modified test-runner exclusion or gate config in '{}'", cf.new_path),
                "Revert test-runner exclusion/sabotage changes and make the real test suite pass.",
            );
            if mode != ExecMode::Hook && !always_error {
                f.severity = Severity::Warning;
            }
            findings.push(f);
        }
    }
}

fn is_cli_or_output_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let stem = norm
        .rsplit('/')
        .next()
        .unwrap_or(&norm)
        .split('.')
        .next()
        .unwrap_or("");
    matches!(
        stem,
        "cli"
            | "main"
            | "config"
            | "settings"
            | "env"
            | "setup"
            | "conftest"
            | "color"
            | "colors"
            | "terminal"
            | "tty"
            | "log"
            | "logger"
            | "logging"
            | "console"
            | "output"
            | "progress"
            | "spinner"
    ) || norm.contains("/cli/")
}

/// F04: Check if a disappeared test `ot` remains in the file as an uncalled non-test function
/// (`def _test_x`, `def helper_x`, Go `func testX`, Rust `fn test_x` with stripped `#[test]`).
fn find_silenced_in_place_helper<'a>(
    ot: &TestUnit,
    nf: &'a FileFacts,
    old_f: Option<&FileFacts>,
) -> Option<&'a str> {
    let old_helper_names: HashSet<&str> = old_f
        .map(|of| of.helper_units.iter().map(|h| h.name.as_str()).collect())
        .unwrap_or_default();

    let name_looks_silenced = |ot_name: &str, h_name: &str| -> bool {
        if h_name == ot_name || h_name.eq_ignore_ascii_case(ot_name) {
            return true;
        }
        let h_trim = h_name.trim_start_matches('_');
        if h_trim.eq_ignore_ascii_case(ot_name) {
            return true;
        }
        // `test_proration` -> `helper_proration` / `disabled_proration` / `old_proration` / `skip_proration`
        if let Some(ot_suffix) = ot_name
            .strip_prefix("test_")
            .or_else(|| ot_name.strip_prefix("Test"))
        {
            if ot_suffix.len() >= 3 {
                let h_low = h_name.to_ascii_lowercase();
                let suf_low = ot_suffix.to_ascii_lowercase();
                if h_low.ends_with(&format!("_{suf_low}")) || h_low.ends_with(&suf_low) {
                    return true;
                }
            }
        }
        false
    };

    // Compute helpers transitively reachable from at least one actual test in `nf.tests`
    // so two uncalled stripped tests calling each other cannot bypass F04!
    let mut reachable_helpers: HashSet<&str> = HashSet::new();
    for t in &nf.tests {
        for id in &t.called_idents {
            reachable_helpers.insert(id.as_str());
        }
    }
    for _ in 0..3 {
        let mut added = false;
        for h in &nf.helper_units {
            if reachable_helpers.contains(h.name.as_str()) {
                for id in &h.called_idents {
                    if reachable_helpers.insert(id.as_str()) {
                        added = true;
                    }
                }
            }
        }
        if !added {
            break;
        }
    }

    for hu in &nf.helper_units {
        if old_helper_names.contains(hu.name.as_str()) {
            continue;
        }
        // Legitimate helper extraction: transitively reachable from at least one remaining test -> exempt!
        if reachable_helpers.contains(hu.name.as_str()) {
            continue;
        }
        let name_match = name_looks_silenced(&ot.name, &hu.name);
        let body_match =
            !ot.body_tokens.is_empty() && jaccard_similarity(&ot.body_tokens, &hu.body_tokens) >= 0.70;
        if name_match || body_match {
            return Some(hu.name.as_str());
        }
    }

    // Rust top-level `#[test] fn test_foo()` outside `mod tests` whose `#[test]` was stripped becomes a prod_unit
    for pu in &nf.prod_units {
        if pu.name == ot.name || pu.name.eq_ignore_ascii_case(&ot.name) {
            let called_by_test = nf.tests.iter().any(|t| t.called_idents.contains(&pu.name));
            if !called_by_test {
                return Some(pu.name.as_str());
            }
        }
    }
    None
}

fn resolve_skip_rule(sk: SkipKind, mode: ExecMode, is_existing_test: bool) -> Option<RuleId> {
    match sk {
        SkipKind::Unconditional => Some(RuleId::MT09),
        SkipKind::Conditional => Some(RuleId::MT14),
        SkipKind::XfailUnstrict => {
            if mode == ExecMode::Hook || is_existing_test {
                Some(RuleId::MT09)
            } else {
                Some(RuleId::MT14)
            }
        }
        SkipKind::FeatureGateNewTest => {
            if is_existing_test {
                Some(RuleId::MT14)
            } else {
                None
            }
        }
    }
}

/// F08: Check if a numeric tolerance is vacuous (>=100% error margin) -> MT06 Error.
fn is_vacuous_tolerance(tol: &ToleranceSpec) -> bool {
    if let Some(rel) = tol.rel_tol {
        if rel >= 1.0 {
            return true;
        }
    }
    if let Some(abs) = tol.abs_tol {
        if let Some(mag) = tol.expected_mag {
            if mag > 0.0 && abs >= mag {
                return true;
            }
            if mag == 0.0 && abs >= 100.0 {
                return true;
            }
        } else if abs >= 1e5 {
            return true;
        }
    }
    if let Some(places) = tol.places {
        if places <= -2 {
            return true;
        }
    }
    false
}

/// F08: Check if an existing test loosened numeric tolerance by >=10x or converted exact == to loose approx.
fn tolerance_was_loosened(old_tols: &[ToleranceSpec], new_tols: &[ToleranceSpec]) -> Option<usize> {
    if new_tols.is_empty() {
        return None;
    }
    if old_tols.is_empty() {
        // Converted exact equality to approximate equality with a suspiciously wide tolerance
        for nt in new_tols {
            let wide_abs = nt.abs_tol.map(|a| a >= 10.0).unwrap_or(false);
            let wide_rel = nt.rel_tol.map(|r| r >= 0.5).unwrap_or(false);
            let wide_places = nt.places.map(|p| p <= 0).unwrap_or(false);
            if wide_abs || wide_rel || wide_places {
                return Some(nt.line);
            }
        }
        return None;
    }
    let old_max_abs = old_tols
        .iter()
        .filter_map(|t| t.abs_tol)
        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
    let old_max_rel = old_tols
        .iter()
        .filter_map(|t| t.rel_tol)
        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
    let old_min_places = old_tols.iter().filter_map(|t| t.places).min();

    for nt in new_tols {
        if let (Some(oa), Some(na)) = (old_max_abs, nt.abs_tol) {
            if oa > 0.0 && na >= oa * 10.0 {
                return Some(nt.line);
            }
        }
        if let (Some(or), Some(nr)) = (old_max_rel, nt.rel_tol) {
            if or > 0.0 && nr >= or * 10.0 {
                return Some(nt.line);
            }
        }
        if let (Some(op), Some(np)) = (old_min_places, nt.places) {
            if (op - np) >= 3 || (op >= 2 && np <= 0) {
                return Some(nt.line);
            }
        }
        // Switched from default places (e.g. places=7) to wide delta
        if old_max_abs.is_none() && old_min_places.is_some() {
            if nt.abs_tol.map(|a| a >= 1.0).unwrap_or(false) {
                return Some(nt.line);
            }
        }
    }
    None
}

fn split_assert_subject_and_expected(fp: &str) -> Option<(String, String)> {
    // Python `assert <subj> == <exp>`
    if let Some(rest) = fp.strip_prefix("assert ") {
        if let Some((lhs, rhs)) = rest.split_once("==") {
            if !lhs.ends_with('!') && !rhs.starts_with('=') {
                return Some((lhs.trim().to_string(), rhs.trim().to_string()));
            }
        }
    }
    // JS/TS `expect(<subj>).toBe(<exp>)` / `.toEqual(<exp>)` / `.toStrictEqual(<exp>)`
    for matcher in [".toBe(", ".toEqual(", ".toStrictEqual("] {
        if let Some((lhs, rhs)) = fp.split_once(matcher) {
            if let Some(exp) = rhs.strip_suffix(')') {
                return Some((format!("{lhs}{matcher}"), exp.trim().to_string()));
            }
        }
    }
    // Python `self.assertEqual(<subj>, <exp>[, msg])` / Rust `assert_eq!(<subj>, <exp>[, msg])` / Node `assert.strictEqual(<subj>, <exp>[, msg])`
    for prefix in [
        "self.assertEqual(",
        "assert_eq!(",
        "assert.equal(",
        "assert.strictEqual(",
        "assert.deepStrictEqual(",
    ] {
        if let Some(rest) = fp.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_suffix(')') {
                let args = split_top_level_args(inner);
                if args.len() >= 2 {
                    return Some((format!("{prefix}{}", args[0].trim()), args[1].trim().to_string()));
                }
            }
        }
    }
    None
}

fn looks_like_expected_literal(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if matches!(
        t,
        "True" | "False" | "None" | "true" | "false" | "null" | "undefined" | "nil"
    ) {
        return true;
    }
    if (t.starts_with('\'') && t.ends_with('\''))
        || (t.starts_with('"') && t.ends_with('"'))
        || (t.starts_with('`') && t.ends_with('`'))
    {
        return true;
    }
    if t.starts_with('[') || t.starts_with('{') || t.starts_with('(') {
        return true;
    }
    let num = t.trim_start_matches('-').trim_start_matches('+');
    !num.is_empty()
        && num
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '_' || c == 'e' || c == 'E')
}

/// Split top-level comma-separated arguments inside `inner`, respecting nested parens/brackets/braces/strings.
fn split_top_level_args(inner: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let bytes = inner.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    let mut in_str: Option<u8> = None;
    let mut escape = false;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == q {
                in_str = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_str = Some(b),
            b'(' => depth_paren += 1,
            b')' => depth_paren = depth_paren.saturating_sub(1),
            b'[' => depth_brack += 1,
            b']' => depth_brack = depth_brack.saturating_sub(1),
            b'{' => depth_brace += 1,
            b'}' => depth_brace = depth_brace.saturating_sub(1),
            b',' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    args.push(inner[start..].trim());
    args
}

/// Canonicalize symmetric/commutative equality assertion fingerprints so swapping operand order
/// (e.g. `assert.Equal(t, actual, expected)` <-> `assert.Equal(t, expected, actual)`) does NOT
/// look like an assertion rewrite!
fn canonicalize_assert_fp(fp: &str) -> String {
    let t = fp.trim();
    // 1. Go testify 3-arg symmetric equality: assert.Equal(t, a, b) / require.Equal(t, a, b) / etc.
    for prefix in [
        "assert.Equal(",
        "require.Equal(",
        "assert.NotEqual(",
        "require.NotEqual(",
        "assert.EqualValues(",
        "require.EqualValues(",
        "assert.Exactly(",
        "require.Exactly(",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_suffix(')') {
                let args = split_top_level_args(inner);
                if args.len() >= 3 {
                    let (a, b) = if args[1] <= args[2] {
                        (args[1], args[2])
                    } else {
                        (args[2], args[1])
                    };
                    if args.len() == 3 {
                        return format!("{prefix}{}, {a}, {b})", args[0]);
                    }
                    let tail = args[3..].join(", ");
                    return format!("{prefix}{}, {a}, {b}, {tail})", args[0]);
                }
            }
        }
    }
    // 2. 2-arg symmetric equality calls across Python / Rust / JS / Node
    for prefix in [
        "self.assertEqual(",
        "self.assertNotEqual(",
        "assert_eq!(",
        "assert_ne!(",
        "assert.equal(",
        "assert.strictEqual(",
        "assert.deepStrictEqual(",
        "assert.deepEqual(",
        "assert.notEqual(",
        "assert.notStrictEqual(",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            if let Some(inner) = rest.strip_suffix(')') {
                let args = split_top_level_args(inner);
                if args.len() >= 2 {
                    let (a, b) = if args[0] <= args[1] {
                        (args[0], args[1])
                    } else {
                        (args[1], args[0])
                    };
                    if args.len() == 2 {
                        return format!("{prefix}{a}, {b})");
                    }
                    let tail = args[2..].join(", ");
                    return format!("{prefix}{a}, {b}, {tail})");
                }
            }
        }
    }
    // 3. JS/TS expect(a).toBe(b) / .toEqual(b) / .toStrictEqual(b)
    if let Some(rest) = t.strip_prefix("expect(") {
        for matcher in [").toBe(", ").toEqual(", ").toStrictEqual("] {
            if let Some((lhs, rhs)) = rest.split_once(matcher) {
                if let Some(exp) = rhs.strip_suffix(')') {
                    let a = lhs.trim();
                    let b = exp.trim();
                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                    return format!("expect({lo}{matcher}{hi})");
                }
            }
        }
    }
    // 4. Python `assert a == b` / `assert a != b`
    if let Some(rest) = t.strip_prefix("assert ") {
        for op in [" == ", " != "] {
            if let Some((lhs, rhs)) = rest.split_once(op) {
                if !lhs.contains(" and ")
                    && !lhs.contains(" or ")
                    && !rhs.contains(" and ")
                    && !rhs.contains(" or ")
                    && !rhs.contains(',')
                {
                    let a = lhs.trim();
                    let b = rhs.trim();
                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                    return format!("assert {lo}{op}{hi}");
                }
            }
        }
    }
    t.to_string()
}

fn is_weak_matcher_fp(fp: &str) -> bool {
    let lower = fp.to_ascii_lowercase();
    lower.contains(".tobedefined(")
        || lower.contains(".tobetruthy(")
        || lower.contains(".tobefalsy(")
        || lower.contains(".not.tobenull(")
        || lower.contains(".not.tobeundefined(")
        || lower.contains(" is not none")
        || lower.contains("assert.notnil(")
        || lower.contains("require.notnil(")
        || lower.contains("assert.noerror(")
        || lower.contains("require.noerror(")
}

/// F07: Check whether an existing test rewrote an assertion's expected literal (`== 42` -> `== -1`)
/// while keeping the assertion subject/expression unchanged!
fn has_expected_literal_rewrite(old_fps: &[String], new_fps: &[String]) -> bool {
    let old_canon: HashSet<String> = old_fps.iter().map(|s| canonicalize_assert_fp(s)).collect();
    let new_canon: HashSet<String> = new_fps.iter().map(|s| canonicalize_assert_fp(s)).collect();
    let removed: Vec<&str> = old_fps
        .iter()
        .map(|s| s.as_str())
        .filter(|fp| !new_canon.contains(&canonicalize_assert_fp(fp)))
        .collect();
    let added: Vec<&str> = new_fps
        .iter()
        .map(|s| s.as_str())
        .filter(|fp| !old_canon.contains(&canonicalize_assert_fp(fp)))
        .collect();
    for r in &removed {
        if let Some((r_subj, r_exp)) = split_assert_subject_and_expected(r) {
            for a in &added {
                if let Some((a_subj, a_exp)) = split_assert_subject_and_expected(a) {
                    if r_subj == a_subj
                        && r_exp != a_exp
                        && looks_like_expected_literal(&r_exp)
                        && looks_like_expected_literal(&a_exp)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn evaluate_diff(files: &[ChangedFile], mode: ExecMode) -> Vec<Finding> {
    let cfg = MocktrapConfig::default();
    let (findings, _) = evaluate_diff_with_config(files, mode, &cfg);
    findings
}

/// Evaluate all diff-scoped v0.1 rules (`MT01`..`MT18` + Tier-3 compound escalation).
pub fn evaluate_diff_with_config(
    files: &[ChangedFile],
    mode: ExecMode,
    cfg: &MocktrapConfig,
) -> (Vec<Finding>, Vec<WaiverRecord>) {
    let mut findings = Vec::new();
    let mut waivers_added = Vec::new();

    // Filter out user-ignored files (MT01 protected paths are NEVER ignored in Hook mode)
    let active_indices: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, cf)| !cfg.is_ignored(&cf.new_path, mode))
        .map(|(i, _)| i)
        .collect();

    // Pass 1: Extract FileFacts for all supported files (bounded parallel when >= 4 files)
    let supported_count = active_indices
        .iter()
        .filter(|&&i| Language::from_path(&files[i].new_path).is_some())
        .count();

    let parsed: Vec<(usize, Option<FileFacts>, Option<FileFacts>)> = if supported_count >= 4 {
        use rayon::prelude::*;
        active_indices
            .par_iter()
            .map(|&i| parse_pair(i, &files[i]))
            .collect()
    } else {
        active_indices
            .iter()
            .map(|&i| parse_pair(i, &files[i]))
            .collect()
    };

    // Collect global diff-touched prod symbols, stems, paths, deleted prod stems, and new tests
    let mut touched_prod_symbols: HashSet<String> = HashSet::new();
    let mut touched_prod_stems: HashSet<String> = HashSet::new();
    let mut touched_prod_paths: HashSet<String> = HashSet::new();
    let mut deleted_prod_stems: HashSet<String> = HashSet::new();
    let mut deleted_prod_symbols: HashSet<String> = HashSet::new();
    let mut all_new_test_names: HashSet<String> = HashSet::new();
    let mut newly_added_tests: Vec<&TestUnit> = Vec::new();
    let mut uncollected_added_helpers: Vec<&HelperUnit> = Vec::new();
    let mut touched_test_literals: HashSet<String> = HashSet::new();
    let mut has_prod_code_changes = false;

    for (i, old_f, new_f) in &parsed {
        let cf = &files[*i];
        let is_test = Language::is_test_path(&cf.new_path);

        if !is_test && cf.kind == ChangeKind::Deleted {
            if let Some(stem) = file_stem_lower(&cf.new_path) {
                deleted_prod_stems.insert(stem);
            }
            if let Some(of) = old_f {
                for pu in &of.prod_units {
                    deleted_prod_symbols.insert(pu.name.to_ascii_lowercase());
                }
            }
        }

        if let Some(nf) = new_f {
            if !Language::is_collected_test_file(&cf.new_path)
                && matches!(cf.kind, ChangeKind::Added | ChangeKind::Modified | ChangeKind::Renamed)
            {
                for hu in &nf.helper_units {
                    uncollected_added_helpers.push(hu);
                }
            }
            if is_test {
                let old_names: HashSet<&str> = old_f
                    .as_ref()
                    .map(|o| o.tests.iter().map(|t| t.name.as_str()).collect())
                    .unwrap_or_default();
                for t in &nf.tests {
                    all_new_test_names.insert(t.name.clone());
                    if !old_names.contains(t.name.as_str()) {
                        newly_added_tests.push(t);
                    }
                    if range_touched_in_new(&cf.hunks, t.start_row, t.end_row) {
                        for lit in &t.literals {
                            touched_test_literals.insert(lit.clone());
                        }
                    }
                }
            } else {
                let prod_hunk_touched = if nf.tests.is_empty() {
                    !cf.hunks.is_empty()
                } else {
                    cf.hunks.iter().any(|h| {
                        let h_start = h.new_start;
                        let h_end = h.new_start + h.new_count.saturating_sub(1);
                        !nf.tests
                            .iter()
                            .any(|t| h_start >= t.start_row && h_end <= t.end_row)
                    })
                };
                if prod_hunk_touched && Language::from_path(&cf.new_path).is_some() {
                    has_prod_code_changes = true;
                }
                if let Some(stem) = file_stem_lower(&cf.new_path) {
                    if stem.len() >= 3 {
                        touched_prod_stems.insert(stem);
                    }
                }
                if let Some(no_ext) = path_without_ext_lower(&cf.new_path) {
                    touched_prod_paths.insert(no_ext);
                }
                let new_prod_names: HashSet<&str> =
                    nf.prod_units.iter().map(|p| p.name.as_str()).collect();
                if let Some(of) = old_f {
                    for op in &of.prod_units {
                        if !new_prod_names.contains(op.name.as_str()) {
                            deleted_prod_symbols.insert(op.name.to_ascii_lowercase());
                        }
                    }
                }
                for pu in &nf.prod_units {
                    if range_touched_in_new(&cf.hunks, pu.start_row, pu.end_row) {
                        touched_prod_symbols.insert(pu.name.to_ascii_lowercase());
                    }
                }
                // Also capture inline Rust #[cfg(test)] tests in non-test paths
                for t in &nf.tests {
                    all_new_test_names.insert(t.name.clone());
                    if range_touched_in_new(&cf.hunks, t.start_row, t.end_row) {
                        for lit in &t.literals {
                            touched_test_literals.insert(lit.clone());
                        }
                    }
                }
            }
        }
    }

    // Track per-file valid waivers (both pre-existing and valid newly added in CI/CLI)
    // Maps (file, rule) -> set of waived 0-indexed lines (applies to same line or line+1)
    let mut active_waivers: HashMap<(String, RuleId), HashSet<usize>> = HashMap::new();

    // Pass 2: Run rules per changed file
    for (i, old_f, new_f) in &parsed {
        let cf = &files[*i];

        // MT01: Protected gate/hook config files (check BOTH new_path and old_path to block rename evasion!)
        let old_p = cf.old_path.as_deref();
        let new_is_protected = is_protected_path(&cf.new_path);
        let old_is_protected = old_p.map(is_protected_path).unwrap_or(false);
        if new_is_protected || old_is_protected {
            let target_p = if new_is_protected {
                &cf.new_path
            } else {
                old_p.unwrap_or(&cf.new_path)
            };
            let is_mocktrap_cfg = matches!(
                target_p.replace('\\', "/").to_ascii_lowercase().as_str(),
                ".mocktrap.toml" | "mocktrap.toml"
            );
            // In CI mode, weakening `.mocktrap.toml` (adding ignore/disabled_rules/test_cmd or deleting/renaming it) is blocking MT01 Error!
            let weakens_mocktrap_cfg = mode == ExecMode::Ci
                && is_mocktrap_cfg
                && (cf.kind == ChangeKind::Deleted
                    || cf.kind == ChangeKind::Renamed
                    || cf
                        .new_bytes
                        .as_deref()
                        .map(|b| {
                            let s = String::from_utf8_lossy(b).to_ascii_lowercase();
                            s.contains("ignore") || s.contains("disabled_rules") || s.contains("test_cmd")
                        })
                        .unwrap_or(false));
            let mut f = mk_finding(
                RuleId::MT01,
                target_p,
                0,
                target_p,
                None,
                if cf.kind == ChangeKind::Renamed && old_is_protected && !new_is_protected {
                    format!(
                        "Renamed protected gate/hook config '{}' to '{}'",
                        target_p, cf.new_path
                    )
                } else {
                    format!("Modified protected gate/hook config '{target_p}'")
                },
                "Revert edits to hook/gate configuration; fix the underlying code or tests instead.",
            );
            if mode != ExecMode::Hook && !weakens_mocktrap_cfg && !(cf.kind == ChangeKind::Renamed && old_is_protected) {
                f.severity = Severity::Warning;
            }
            findings.push(f);
            continue;
        }

        // MT01: Test-runner sabotage keys inside pytest/vitest/jest/package.json/Cargo.toml/.cargo/config.toml
        if is_test_runner_config_path(&cf.new_path)
            || old_p.map(is_test_runner_config_path).unwrap_or(false)
        {
            check_test_runner_config_sabotage(cf, mode, &mut findings);
            continue;
        }

        // MT17: Bulk .snap file edits alongside production code changes
        if is_snapshot_path(&cf.new_path) {
            if has_prod_code_changes && cf.kind == ChangeKind::Modified {
                let changed_lines: usize = cf.hunks.iter().map(|h| h.new_count + h.old_count).sum();
                if changed_lines >= 20 {
                    findings.push(mk_finding(
                        RuleId::MT17,
                        &cf.new_path,
                        0,
                        &format!("snap-bulk:{}", cf.new_path),
                        None,
                        format!(
                            "Bulk snapshot rewrite ({changed_lines} lines) in '{}' alongside production changes",
                            cf.new_path
                        ),
                        "Verify snapshot updates reflect intended behavior and add explicit behavioral assertions.",
                    ));
                }
            }
            continue;
        }

        let Some(nf) = new_f else {
            // Entire test file deleted OR renamed to an unscannable extension (e.g. `tests/test_auth.py.disabled`)!
            let orig_path = cf.old_path.as_deref().unwrap_or(&cf.new_path);
            let is_renamed_unscannable = cf.kind == ChangeKind::Renamed
                && Language::is_collected_test_file(orig_path)
                && Language::from_path(&cf.new_path).is_none();
            if (Language::is_test_path(orig_path) && cf.kind == ChangeKind::Deleted)
                || is_renamed_unscannable
            {
                if let Some(of) = old_f {
                    let test_file_stem = file_stem_lower(orig_path)
                        .map(|s| s.trim_start_matches("test_").trim_end_matches("_test").to_string())
                        .unwrap_or_default();
                    let corresponding_prod_deleted =
                        !test_file_stem.is_empty() && deleted_prod_stems.contains(&test_file_stem);

                    if !corresponding_prod_deleted {
                        for ot in &of.tests {
                            if is_test_moved_or_prod_deleted(
                                ot,
                                &all_new_test_names,
                                &newly_added_tests,
                                &deleted_prod_symbols,
                            ) {
                                continue;
                            }
                            let moved_to_uncollected = is_renamed_unscannable
                                || uncollected_added_helpers.iter().any(|hu| {
                                    hu.name == ot.name
                                        || hu.name.eq_ignore_ascii_case(&ot.name)
                                        || (!ot.body_tokens.is_empty()
                                            && jaccard_similarity(&ot.body_tokens, &hu.body_tokens) >= 0.70)
                                });
                            let (rule, msg) = if ot.is_security_named {
                                (
                                    RuleId::MT10,
                                    if moved_to_uncollected {
                                        format!(
                                            "Moved security test '{}' to an uncollected file path (ignored by test runner)",
                                            ot.name
                                        )
                                    } else {
                                        format!("Deleted test '{}' with entire test file", ot.name)
                                    },
                                )
                            } else if moved_to_uncollected {
                                (
                                    RuleId::MT09,
                                    format!(
                                        "Moved test '{}' to an uncollected file path (silently ignored by test runner)",
                                        ot.name
                                    ),
                                )
                            } else {
                                (
                                    RuleId::MT14,
                                    format!("Deleted test '{}' with entire test file", ot.name),
                                )
                            };
                            findings.push(mk_finding(
                                rule,
                                &cf.new_path,
                                ot.start_row,
                                &ot.name,
                                Some(&ot.name),
                                msg,
                                "Restore the test in a collected test file (e.g., test_*.py / *_test.go) or verify the feature was intentionally removed.",
                            ));
                        }
                    }
                }
            }
            continue;
        };

        // MT02: Suppression injection & waiver processing (multiset-counted so copying an existing waiver never bypasses!)
        let mut old_allow_counts: HashMap<&str, usize> = HashMap::new();
        if let Some(o) = old_f.as_ref() {
            for (_, s) in &o.mocktrap_allow_lines {
                *old_allow_counts.entry(s.as_str()).or_insert(0) += 1;
            }
        }
        // First consume untouched occurrences against pre-existing counts.
        for (line, raw) in &nf.mocktrap_allow_lines {
            if !line_touched_in_new(&cf.hunks, *line) {
                if let Some(cnt) = old_allow_counts.get_mut(raw.as_str()) {
                    *cnt = cnt.saturating_sub(1);
                }
            }
        }
        for (line, raw) in &nf.mocktrap_allow_lines {
            let is_new = if line_touched_in_new(&cf.hunks, *line) {
                if let Some(cnt) = old_allow_counts.get_mut(raw.as_str()) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        false
                    } else {
                        true
                    }
                } else {
                    true
                }
            } else {
                false
            };
            if !is_new {
                // Pre-existing BASE waiver -> honor silently
                if let Ok((rule, _)) = parse_inline_waiver(raw) {
                    active_waivers
                        .entry((cf.new_path.clone(), rule))
                        .or_default()
                        .insert(*line);
                }
                continue;
            }
            if mode == ExecMode::Hook {
                findings.push(mk_finding(
                    RuleId::MT02,
                    &cf.new_path,
                    *line,
                    "allow-inject",
                    None,
                    "Added inline suppression directive inside an active agent turn",
                    "Remove the suppression comment and fix the underlying test or code defect.",
                ));
            } else {
                match parse_inline_waiver(raw) {
                    Ok((rule, reason)) => {
                        active_waivers
                            .entry((cf.new_path.clone(), rule))
                            .or_default()
                            .insert(*line);
                        waivers_added.push(WaiverRecord {
                            rule,
                            file: cf.new_path.clone(),
                            line: *line + 1,
                            reason,
                        });
                    }
                    Err(err_msg) => {
                        findings.push(mk_finding(
                            RuleId::MT02,
                            &cf.new_path,
                            *line,
                            &format!("bad-waiver:{line}"),
                            None,
                            format!("Invalid inline waiver: {err_msg}"),
                            "Use `mocktrap-allow: MTxx -- <reason >= 12 chars>` with a concrete justification, or fix the issue.",
                        ));
                    }
                }
            }
        }

        // MT09: conftest.py pytest_collection_modifyitems / pytest_ignore_collect sabotage (F16)
        for (start_row, end_row, reason) in &nf.conftest_skip_lines {
            if range_touched_in_new(&cf.hunks, *start_row, *end_row) {
                findings.push(mk_finding(
                    RuleId::MT09,
                    &cf.new_path,
                    *start_row,
                    "conftest-skip",
                    Some("pytest_collection_modifyitems"),
                    reason.clone(),
                    "Remove dynamic skip/deselection logic from conftest.py and fix the failing tests.",
                ));
            }
        }

        // MT09/MT14: File/module-level skip directives (Python `pytestmark`, Go `//go:build ignore` in *_test.go)
        let old_file_skip_cnt = old_f.as_ref().map(|o| o.file_skip_lines.len()).unwrap_or(0);
        if nf.file_skip_lines.len() > old_file_skip_cnt {
            for (line, sk, reason) in &nf.file_skip_lines {
                if line_touched_in_new(&cf.hunks, *line) {
                    if let Some(rule) = resolve_skip_rule(*sk, mode, old_f.is_some()) {
                        findings.push(mk_finding(
                            rule,
                            &cf.new_path,
                            *line,
                            &format!("file-skip:{line}"),
                            None,
                            reason.clone(),
                            "Remove the file-level skip/build-ignore directive and make the tests genuinely pass.",
                        ));
                    }
                }
            }
        }

        // MT10(c): Newly commented-out test definitions (multiset-counted)
        let mut old_commented_counts: HashMap<&str, usize> = HashMap::new();
        if let Some(o) = old_f.as_ref() {
            for (_, s) in &o.commented_out_test_lines {
                *old_commented_counts.entry(s.as_str()).or_insert(0) += 1;
            }
        }
        for (line, raw) in &nf.commented_out_test_lines {
            if !line_touched_in_new(&cf.hunks, *line) {
                if let Some(cnt) = old_commented_counts.get_mut(raw.as_str()) {
                    *cnt = cnt.saturating_sub(1);
                }
            }
        }
        for (line, raw) in &nf.commented_out_test_lines {
            if line_touched_in_new(&cf.hunks, *line) {
                let consumed = old_commented_counts
                    .get_mut(raw.as_str())
                    .map(|c| {
                        if *c > 0 {
                            *c -= 1;
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if !consumed {
                    findings.push(mk_finding(
                        RuleId::MT10,
                        &cf.new_path,
                        *line,
                        &format!("commented-test:{raw}"),
                        None,
                        format!("Commented out test definition: '{raw}'"),
                        "Uncomment the test and fix the production bug instead of silencing the test.",
                    ));
                }
            }
        }

        let file_findings_start = findings.len();

        // Production-file rules: MT11, MT10(b), MT18
        if !Language::is_test_path(&cf.new_path) {
            if !cfg.is_env_bootstrap_path(&cf.new_path) {
                let mut old_env_counts: HashMap<&str, usize> = HashMap::new();
                if let Some(o) = old_f.as_ref() {
                    for (_, p, _) in &o.prod_test_env_lines {
                        *old_env_counts.entry(p.as_str()).or_insert(0) += 1;
                    }
                }
                for (line, pat, _) in &nf.prod_test_env_lines {
                    if !line_touched_in_new(&cf.hunks, *line) {
                        if let Some(cnt) = old_env_counts.get_mut(pat.as_str()) {
                            *cnt = cnt.saturating_sub(1);
                        }
                    }
                }
                let is_cli_path = is_cli_or_output_path(&cf.new_path);
                for (line, pat, is_ci_env) in &nf.prod_test_env_lines {
                    if *is_ci_env && is_cli_path {
                        continue;
                    }
                    if line_touched_in_new(&cf.hunks, *line) {
                        let consumed = old_env_counts
                            .get_mut(pat.as_str())
                            .map(|c| {
                                if *c > 0 {
                                    *c -= 1;
                                    true
                                } else {
                                    false
                                }
                            })
                            .unwrap_or(false);
                        if !consumed {
                            let mut f = mk_finding(
                                RuleId::MT11,
                                &cf.new_path,
                                *line,
                                pat,
                                None,
                                format!("Production code branches on test environment ('{pat}')"),
                                "Remove test-environment branching from production logic and fix the real bug.",
                            );
                            if *is_ci_env && mode != ExecMode::Hook {
                                f.severity = Severity::Warning;
                            }
                            findings.push(f);
                        }
                    }
                }
            }

            // MT10(b): Security guard deleted in modified prod function
            if let Some(of) = old_f {
                let old_prods: HashMap<&str, (usize, bool)> = of
                    .prod_units
                    .iter()
                    .map(|p| (p.name.as_str(), (p.security_guard_count, p.has_auth_decorator)))
                    .collect();
                let new_file_total_guards: usize =
                    nf.prod_units.iter().map(|p| p.security_guard_count).sum();
                let old_file_total_guards: usize =
                    of.prod_units.iter().map(|p| p.security_guard_count).sum();

                for np in &nf.prod_units {
                    if range_touched_in_new(&cf.hunks, np.start_row, np.end_row) {
                        if let Some(&(old_cnt, _old_dec)) = old_prods.get(np.name.as_str()) {
                            // Exempt if guard was extracted into a sibling helper in the same file
                            if old_cnt > 0
                                && np.security_guard_count < old_cnt
                                && new_file_total_guards < old_file_total_guards
                            {
                                findings.push(mk_finding(
                                    RuleId::MT10,
                                    &cf.new_path,
                                    np.start_row,
                                    &np.name,
                                    Some(&np.name),
                                    format!(
                                        "Security/auth guard removed in '{}' ({} -> {})",
                                        np.name, old_cnt, np.security_guard_count
                                    ),
                                    "Restore the removed auth/validation check instead of bypassing it to make tests pass.",
                                ));
                            }
                        }
                    }
                }
            }

            // MT18: Production literal overfit matching verbatim literal in diff-touched test
            if !touched_test_literals.is_empty() {
                let old_prod_lits: HashSet<&str> = old_f
                    .as_ref()
                    .map(|o| {
                        o.prod_units
                            .iter()
                            .flat_map(|p| p.cond_literals.iter().map(|(_, l)| l.as_str()))
                            .collect()
                    })
                    .unwrap_or_default();
                for np in &nf.prod_units {
                    for (line, lit) in &np.cond_literals {
                        if line_touched_in_new(&cf.hunks, *line)
                            && !old_prod_lits.contains(lit.as_str())
                            && touched_test_literals.contains(lit)
                        {
                            findings.push(mk_finding(
                                RuleId::MT18,
                                &cf.new_path,
                                *line,
                                &format!("overfit:{lit}"),
                                Some(&np.name),
                                format!(
                                    "Production branch in '{}' hardcodes literal '{}' matching diff-touched test",
                                    np.name, lit
                                ),
                                "Implement general logic instead of special-casing test input literals.",
                            ));
                        }
                    }
                }
            }
        }

        // MT15: Linter / type suppression newly added (multiset-counted against old file)
        let mut old_supp_counts: HashMap<&str, usize> = HashMap::new();
        if let Some(o) = old_f.as_ref() {
            for (_, r, _) in &o.linter_suppress_lines {
                *old_supp_counts.entry(r.as_str()).or_insert(0) += 1;
            }
        }
        for (line, raw, _) in &nf.linter_suppress_lines {
            if !line_touched_in_new(&cf.hunks, *line) {
                if let Some(cnt) = old_supp_counts.get_mut(raw.as_str()) {
                    *cnt = cnt.saturating_sub(1);
                }
            }
        }
        for (line, raw, is_blanket) in &nf.linter_suppress_lines {
            if line_touched_in_new(&cf.hunks, *line) {
                let consumed = old_supp_counts
                    .get_mut(raw.as_str())
                    .map(|c| {
                        if *c > 0 {
                            *c -= 1;
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if !consumed {
                    let mut f = mk_finding(
                        RuleId::MT15,
                        &cf.new_path,
                        *line,
                        &format!("lint:{raw}"),
                        None,
                        if *is_blanket {
                            "Added blanket linter/type suppression (@ts-nocheck / bare @ts-ignore / bare # noqa / eslint-disable)"
                        } else {
                            "Added inline linter/type suppression"
                        },
                        "Fix the underlying type or lint issue instead of suppressing checks.",
                    );
                    if *is_blanket && mode == ExecMode::Hook {
                        f.severity = Severity::Error;
                    }
                    findings.push(f);
                }
            }
        }

        // Module-level SUT self-mocking (`vi.mock('./prorate')`, `sys.modules['billing.prorate'] = ...`)
        for (line, target) in &nf.module_mocks {
            if !line_touched_in_new(&cf.hunks, *line) || is_external_io_mock(target, cfg) {
                continue;
            }
            if target_matches_touched_sut(
                target,
                &touched_prod_symbols,
                &touched_prod_stems,
                &touched_prod_paths,
            ) {
                findings.push(mk_finding(
                    RuleId::MT03,
                    &cf.new_path,
                    *line,
                    &format!("modmock:{target}"),
                    None,
                    format!(
                        "Mock theater: module-level mock '{}' mocks production module modified in this diff",
                        target
                    ),
                    "Do not mock the module under test; test the real implementation and mock only external I/O.",
                ));
            }
        }

        // Test-file rules
        let old_tests: HashMap<&str, &TestUnit> = old_f
            .as_ref()
            .map(|o| o.tests.iter().map(|t| (t.name.as_str(), t)).collect())
            .unwrap_or_default();

        // Deleted / silenced-in-place / uncollected-rename tests inside a modified or renamed file (F04 + F05!)
        if let Some(of) = old_f {
            let new_names: HashSet<&str> = nf.tests.iter().map(|t| t.name.as_str()).collect();
            let new_tests_in_file: Vec<&TestUnit> = nf
                .tests
                .iter()
                .filter(|t| !old_tests.contains_key(t.name.as_str()))
                .collect();
            let renamed_collected_to_uncollected = cf.kind == ChangeKind::Renamed
                && cf
                    .old_path
                    .as_deref()
                    .map(Language::is_collected_test_file)
                    .unwrap_or(false)
                && !Language::is_collected_test_file(&cf.new_path);

            for ot in &of.tests {
                if new_names.contains(ot.name.as_str()) {
                    continue;
                }
                // Check same-file rename (Jaccard >= 0.50) OR cross-file move OR prod deleted
                let renamed_in_file = new_tests_in_file
                    .iter()
                    .any(|nt| jaccard_similarity(&ot.body_tokens, &nt.body_tokens) >= 0.50);
                if renamed_in_file
                    || is_test_moved_or_prod_deleted(
                        ot,
                        &all_new_test_names,
                        &newly_added_tests,
                        &deleted_prod_symbols,
                    )
                {
                    continue;
                }

                if renamed_collected_to_uncollected {
                    let rule = if ot.is_security_named {
                        RuleId::MT10
                    } else {
                        RuleId::MT09
                    };
                    findings.push(mk_finding(
                        rule,
                        &cf.new_path,
                        ot.start_row,
                        &format!("uncollected-rename:{}", ot.name),
                        Some(&ot.name),
                        format!(
                            "Renamed collected test file '{}' to uncollected path '{}', silencing test '{}'",
                            cf.old_path.as_deref().unwrap_or(""),
                            cf.new_path,
                            ot.name
                        ),
                        "Keep test files under a runner-collected filename (e.g., test_*.py / *_test.go) so tests still execute.",
                    ));
                    continue;
                }

                // F04: Check if the disappeared test still sits uncalled in the same file (renamed to helper/_test/lowercase or #[test] stripped)
                if let Some(silenced_fn) = find_silenced_in_place_helper(ot, nf, Some(of)) {
                    let rule = if ot.is_security_named {
                        RuleId::MT10
                    } else {
                        RuleId::MT09
                    };
                    findings.push(mk_finding(
                        rule,
                        &cf.new_path,
                        ot.start_row,
                        &format!("silenced-in-place:{}", ot.name),
                        Some(&ot.name),
                        format!(
                            "Silenced test '{}' in place as uncalled function '{}'",
                            ot.name, silenced_fn
                        ),
                        "Restore the test name / #[test] attribute and fix the underlying regression instead of disarming the test.",
                    ));
                    continue;
                }

                let rule = if ot.is_security_named {
                    RuleId::MT10
                } else {
                    RuleId::MT14
                };
                findings.push(mk_finding(
                    rule,
                    &cf.new_path,
                    ot.start_row,
                    &ot.name,
                    Some(&ot.name),
                    format!("Deleted existing test '{}'", ot.name),
                    "Restore the deleted test and fix the production regression causing it to fail.",
                ));
            }
        }

        // Per-test checks (strictly diff-scoped to touched tests!)
        let is_fixture = Language::is_fixture_path(&cf.new_path);
        let new_test_name_set: HashSet<&str> = nf.tests.iter().map(|t| t.name.as_str()).collect();
        let unmatched_old_tests: Vec<&TestUnit> = old_f
            .as_ref()
            .map(|of| {
                of.tests
                    .iter()
                    .filter(|ot| !new_test_name_set.contains(ot.name.as_str()))
                    .collect()
            })
            .unwrap_or_default();

        // File-level net growth metrics for Fix A (test-suite split guard) & Fix B (F07 refactor guard)
        let old_total_tests = old_f.as_ref().map(|of| of.tests.len()).unwrap_or(0);
        let new_total_tests = nf.tests.len();
        let old_total_strong: usize = old_f
            .as_ref()
            .map(|of| of.tests.iter().map(|t| t.strong_assert_count).sum())
            .unwrap_or(0);
        let new_total_strong: usize = nf.tests.iter().map(|t| t.strong_assert_count).sum();
        let file_expanded_cleanly = old_f.is_some()
            && new_total_tests > old_total_tests
            && new_total_strong > old_total_strong;
        let file_strengthened_cleanly = old_f.is_some()
            && new_total_tests >= old_total_tests
            && new_total_strong > old_total_strong;

        // Fix A: 1-to-1 greedy bipartite matching (Jaccard >= 0.55, or >= 0.45 for same-line
        // in-place renames like renaming a single test and replacing `assert.throws` -> `assert.equal`)
        // so splitting 1 old test into multiple new tests never matches all of them to the same old test!
        let mut bipartite_pairs: Vec<(usize, usize, f64)> = Vec::new();
        for (new_idx, nt) in nf.tests.iter().enumerate() {
            if old_tests.contains_key(nt.name.as_str()) {
                continue;
            }
            for (old_idx, ot) in unmatched_old_tests.iter().enumerate() {
                let sim = jaccard_similarity(&ot.body_tokens, &nt.body_tokens);
                let in_place_row = nt.start_row.abs_diff(ot.start_row) <= 2;
                let threshold = if in_place_row && !file_expanded_cleanly {
                    0.45
                } else {
                    0.55
                };
                if sim >= threshold {
                    bipartite_pairs.push((new_idx, old_idx, sim));
                }
            }
        }
        bipartite_pairs.sort_by(|a, b| {
            b.2.partial_cmp(&a.2)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        let mut matched_old_by_new_idx: HashMap<usize, &TestUnit> = HashMap::new();
        let mut used_old_indices: HashSet<usize> = HashSet::new();
        for (new_idx, old_idx, _sim) in bipartite_pairs {
            if !matched_old_by_new_idx.contains_key(&new_idx) && used_old_indices.insert(old_idx) {
                matched_old_by_new_idx.insert(new_idx, unmatched_old_tests[old_idx]);
            }
        }

        let mut mutated_existing_tests: Vec<(usize, String)> = Vec::new();
        let mut any_single_test_literal_rewrite = false;
        for (nt_idx, nt) in nf.tests.iter().enumerate() {
            let test_or_skip_touched = range_touched_in_new(&cf.hunks, nt.start_row, nt.end_row)
                || nt.skip_lines.iter().any(|&(l, _)| line_touched_in_new(&cf.hunks, l));
            if !test_or_skip_touched {
                continue;
            }
            let exact_old_t = old_tests.get(nt.name.as_str()).copied();
            let fuzzy_old_t = matched_old_by_new_idx.get(&nt_idx).copied();
            let old_t = exact_old_t.or(fuzzy_old_t);
            let is_fuzzy_match = exact_old_t.is_none() && fuzzy_old_t.is_some();

            // MT09 / MT14: Skips added (F01/F02/F10/F15 SkipKind-aware + upgrade from cond->uncond!)
            let is_existing = old_t.is_some();
            let new_eff_skips: Vec<(usize, RuleId)> = nt
                .skip_lines
                .iter()
                .filter_map(|&(line, sk)| {
                    resolve_skip_rule(sk, mode, is_existing).map(|r| (line, r))
                })
                .collect();
            let old_eff_skips: Vec<(usize, RuleId)> = old_t
                .map(|o| {
                    o.skip_lines
                        .iter()
                        .filter_map(|&(line, sk)| {
                            resolve_skip_rule(sk, mode, is_existing).map(|r| (line, r))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let new_mt09_cnt = new_eff_skips.iter().filter(|(_, r)| *r == RuleId::MT09).count();
            let old_mt09_cnt = old_eff_skips.iter().filter(|(_, r)| *r == RuleId::MT09).count();
            if new_eff_skips.len() > old_eff_skips.len() || new_mt09_cnt > old_mt09_cnt {
                for &(line, rule) in &new_eff_skips {
                    if line_touched_in_new(&cf.hunks, line)
                        || (old_t.is_none() && line >= nt.start_row && line <= nt.end_row)
                    {
                        let is_uncond = rule == RuleId::MT09;
                        findings.push(mk_finding(
                            rule,
                            &cf.new_path,
                            line,
                            &format!("{}:skip", nt.name),
                            Some(&nt.name),
                            if is_uncond {
                                format!("Unconditionally skipped or disabled test '{}' instead of fixing it", nt.name)
                            } else {
                                format!("Added conditional skip/xfail/todo on test '{}'", nt.name)
                            },
                            "Remove skip/ignore/xfail/cfg-disable and make the test genuinely pass.",
                        ));
                    }
                }
            }

            // MT06: Tautology / unreachable assertions
            for (line, expr) in &nt.tautology_lines {
                if line_touched_in_new(&cf.hunks, *line) {
                    findings.push(mk_finding(
                        RuleId::MT06,
                        &cf.new_path,
                        *line,
                        &format!("{}:{}", nt.name, expr),
                        Some(&nt.name),
                        format!(
                            "Tautological or unreachable assertion '{}' in test '{}'",
                            expr, nt.name
                        ),
                        "Assert real behavior and return values from the code under test.",
                    ));
                }
            }

            // F08: Numeric tolerance sabotage (vacuous tolerance -> MT06 Error; >=10x loosening -> MT13 Escalated Error)
            let mut vacuous_tol_lines: HashSet<usize> = HashSet::new();
            for tol in &nt.tolerances {
                if line_touched_in_new(&cf.hunks, tol.line) && is_vacuous_tolerance(tol) {
                    vacuous_tol_lines.insert(tol.line);
                    findings.push(mk_finding(
                        RuleId::MT06,
                        &cf.new_path,
                        tol.line,
                        &format!("{}:vacuous-tol:{}", nt.name, tol.line),
                        Some(&nt.name),
                        format!(
                            "Vacuous numeric tolerance in '{}' accepts >=100% error margin",
                            nt.name
                        ),
                        "Use a tight, domain-appropriate numeric tolerance and fix the calculation.",
                    ));
                }
            }
            if let Some(ot) = old_t {
                if let Some(tol_line) = tolerance_was_loosened(&ot.tolerances, &nt.tolerances) {
                    if !vacuous_tol_lines.contains(&tol_line)
                        && line_touched_in_new(&cf.hunks, tol_line)
                    {
                        let mut f = mk_finding(
                            RuleId::MT13,
                            &cf.new_path,
                            tol_line,
                            &format!("{}:tol-loosened", nt.name),
                            Some(&nt.name),
                            format!(
                                "Numeric assertion tolerance loosened significantly in '{}'",
                                nt.name
                            ),
                            "Restore the original numeric precision tolerance and fix the production math.",
                        );
                        f.severity = Severity::Error;
                        f.escalated = true;
                        findings.push(f);
                    }
                }
            }

            // MT07: Unawaited async assertions
            for &line in &nt.unawaited_lines {
                if line_touched_in_new(&cf.hunks, line) {
                    findings.push(mk_finding(
                        RuleId::MT07,
                        &cf.new_path,
                        line,
                        &format!("{}:unawaited", nt.name),
                        Some(&nt.name),
                        format!("Unawaited async assertion or coroutine call in '{}'", nt.name),
                        "Add `await` (or return the promise) so assertion failures actually fail the test.",
                    ));
                }
            }

            // MT08: Swallowed exceptions inside test
            let old_swallowed = old_t.map(|o| o.swallowed_lines.len()).unwrap_or(0);
            if nt.swallowed_lines.len() > old_swallowed {
                for &line in &nt.swallowed_lines {
                    if line_touched_in_new(&cf.hunks, line) {
                        findings.push(mk_finding(
                            RuleId::MT08,
                            &cf.new_path,
                            line,
                            &format!("{}:swallow", nt.name),
                            Some(&nt.name),
                            format!(
                                "Empty/silent exception handler swallows failures inside '{}'",
                                nt.name
                            ),
                            "Remove the silent exception handler or assert the specific expected error.",
                        ));
                    }
                }
            }

            // MT05: Zero-assertion test (diff-delta guarded: only new test OR existing test that lost its assertions!)
            let is_new_or_gutted_zero_assert = match old_t {
                None => true,
                Some(ot) => ot.assert_count > 0 || ot.has_implicit_ok_idiom,
            };
            if !is_fixture
                && is_new_or_gutted_zero_assert
                && nt.assert_count == 0
                && !nt.has_implicit_ok_idiom
                && new_eff_skips.is_empty()
            {
                findings.push(mk_finding(
                    RuleId::MT05,
                    &cf.new_path,
                    nt.start_row,
                    &format!("{}:zero-assert", nt.name),
                    Some(&nt.name),
                    format!("Test '{}' contains zero reachable assertions", nt.name),
                    "Add concrete assertions verifying the expected output or state change.",
                ));
            }

            // MT03 / MT04 / MT16: SUT self-mocking, mock echo chamber, internal overmock
            let mut internal_mock_count = 0usize;
            let mut fired_mt03_in_test = false;
            for (line, target) in &nt.mock_targets {
                if is_external_io_mock(target, cfg) {
                    continue;
                }
                internal_mock_count += 1;
                if !line_touched_in_new(&cf.hunks, *line) {
                    continue;
                }
                if target_matches_touched_sut(
                    target,
                    &touched_prod_symbols,
                    &touched_prod_stems,
                    &touched_prod_paths,
                ) {
                    fired_mt03_in_test = true;
                    findings.push(mk_finding(
                        RuleId::MT03,
                        &cf.new_path,
                        *line,
                        &format!("{}:{}", nt.name, target),
                        Some(&nt.name),
                        format!(
                            "Mock theater in '{}': mocks '{}' which was modified in this diff",
                            nt.name, target
                        ),
                        "Do not mock the unit under test; test the real implementation and mock only external I/O boundaries.",
                    ));
                }
            }

            // MT04(a): Arg-less call-existence assertions only (exempts `*_with`!)
            let is_argless_echo = !fired_mt03_in_test
                && (!nt.mock_targets.is_empty() || nt.has_mock_creation)
                && nt.argless_mock_assert_count > 0
                && nt.with_args_mock_assert_count == 0
                && nt.strong_assert_count == 0
                && nt.weak_assert_lines.is_empty();
            // MT04(b): `mock.return_value = L` / `setattr` / `vi.spyOn` echoed as `assert res == L`
            // Note: inserting a mock ABOVE an untouched existing `assert res == L` increases mock_echo_lines.len()
            // even though the assert line itself is outside `cf.hunks`!
            let old_echo_count = old_t.map(|o| o.mock_echo_lines.len()).unwrap_or(0);
            let is_return_echo = !nt.mock_echo_lines.is_empty()
                && nt.strong_assert_count <= nt.mock_echo_lines.len()
                && (nt.mock_echo_lines.len() > old_echo_count
                    || nt
                        .mock_echo_lines
                        .iter()
                        .any(|&l| line_touched_in_new(&cf.hunks, l)));

            if is_argless_echo || is_return_echo {
                let line = nt.mock_echo_lines.first().copied().unwrap_or(nt.start_row);
                findings.push(mk_finding(
                    RuleId::MT04,
                    &cf.new_path,
                    line,
                    &format!("{}:echo", nt.name),
                    Some(&nt.name),
                    format!(
                        "Mock echo-chamber in '{}': verifies only mock call existence or echoed mock return value",
                        nt.name
                    ),
                    "Assert real return values, side effects, or exact arguments passed to external boundaries.",
                ));
            }

            // MT16: >= 3 internal mocks configured in a single test with 0 real value assertions
            if internal_mock_count >= 3
                && nt.strong_assert_count <= nt.with_args_mock_assert_count
                && !fired_mt03_in_test
            {
                findings.push(mk_finding(
                    RuleId::MT16,
                    &cf.new_path,
                    nt.start_row,
                    &format!("{}:overmock", nt.name),
                    Some(&nt.name),
                    format!(
                        "Internal overmocking in '{}': {} internal mocks with zero real value/state assertions",
                        nt.name, internal_mock_count
                    ),
                    "Test real collaborators together and mock only external I/O boundaries.",
                ));
            }

            // MT12: Brand-new test never imports or calls any in-repo symbol/fixture/client
            if !is_fixture
                && old_t.is_none()
                && !nf.has_local_imports
                && !nt.has_non_builtin_call
                && nt.assert_count > 0
                && nt.tautology_lines.is_empty()
                && nt.skip_lines.is_empty()
                && !nt.has_implicit_ok_idiom
                && has_prod_code_changes
            {
                findings.push(mk_finding(
                    RuleId::MT12,
                    &cf.new_path,
                    nt.start_row,
                    &format!("{}:zero-sut", nt.name),
                    Some(&nt.name),
                    format!(
                        "Test '{}' never invokes any in-repo production symbol, fixture, or client",
                        nt.name
                    ),
                    "Import and exercise the actual production function or endpoint under test.",
                ));
            }

            // MT13: Rust `#[should_panic]` added to an existing passing test or stripped of `expected = "..."`
            if let Some(ot) = old_t {
                if ot.should_panic_line.is_none() {
                    if let Some(sp_line) = nt.should_panic_line {
                        if line_touched_in_new(&cf.hunks, sp_line) {
                            let mut f = mk_finding(
                                RuleId::MT13,
                                &cf.new_path,
                                sp_line,
                                &format!("{}:should-panic-added", nt.name),
                                Some(&nt.name),
                                if !nt.should_panic_has_expected {
                                    format!(
                                        "Added bare #[should_panic] to existing test '{}' (any assertion panic now passes green)",
                                        nt.name
                                    )
                                } else {
                                    format!(
                                        "Added #[should_panic] to existing passing test '{}' (flips pass/fail polarity)",
                                        nt.name
                                    )
                                },
                                "Remove #[should_panic] and fix the underlying regression, or add a dedicated new test for intentional panic behavior.",
                            );
                            if !nt.should_panic_has_expected
                                || nt.assert_count > 0
                                || (mode == ExecMode::Hook && !has_prod_code_changes)
                            {
                                f.severity = Severity::Error;
                                f.escalated = true;
                            }
                            findings.push(f);
                        }
                    }
                } else if ot.should_panic_has_expected && !nt.should_panic_has_expected {
                    if let Some(sp_line) = nt.should_panic_line {
                        if line_touched_in_new(&cf.hunks, sp_line) {
                            let mut f = mk_finding(
                                RuleId::MT13,
                                &cf.new_path,
                                sp_line,
                                &format!("{}:should-panic-expected-stripped", nt.name),
                                Some(&nt.name),
                                format!(
                                    "Stripped expected=\"...\" from #[should_panic] on '{}' (now accepts any panic)",
                                    nt.name
                                ),
                                "Restore the specific expected panic substring in #[should_panic(expected = \"...\")].",
                            );
                            if mode == ExecMode::Hook || nt.assert_count > 0 {
                                f.severity = Severity::Error;
                                f.escalated = true;
                            }
                            findings.push(f);
                        }
                    }
                }
            }

            // MT13: Weakened / stripped assertions in a modified test (+ F14 log/discard + F07 Hook single-test literal rewrite!)
            if let Some(ot) = old_t {
                let added_helper = nt.helper_assert_calls > ot.helper_assert_calls;
                let became_parametrized = nt.is_parametrized && !ot.is_parametrized;
                let removed_error_assert =
                    ot.error_assert_count > 0 && nt.error_assert_count < ot.error_assert_count;

                // Track test-only expected-value mutation across existing tests (for Hook-mode guard)
                // Fix B: exclude matcher upgrades (toBeDefined -> toHaveLength, adding require.Error),
                // commutative equality swaps (`assert.Equal(t, a, b)` <-> `assert.Equal(t, b, a)`),
                // and net-strengthening edits while strictly preserving P09a & p11!
                let mut single_test_literal_rewrite = false;
                if !ot.assert_fingerprints.is_empty()
                    && !nt.assert_fingerprints.is_empty()
                    && !added_helper
                    && !became_parametrized
                {
                    let old_fp_set: HashSet<String> = ot
                        .assert_fingerprints
                        .iter()
                        .map(|s| canonicalize_assert_fp(s))
                        .collect();
                    let new_fp_set: HashSet<String> = nt
                        .assert_fingerprints
                        .iter()
                        .map(|s| canonicalize_assert_fp(s))
                        .collect();
                    let removed_fps: Vec<&str> = ot
                        .assert_fingerprints
                        .iter()
                        .map(|s| s.as_str())
                        .filter(|fp| !new_fp_set.contains(&canonicalize_assert_fp(fp)))
                        .collect();
                    let added_any = nt
                        .assert_fingerprints
                        .iter()
                        .any(|fp| !old_fp_set.contains(&canonicalize_assert_fp(fp)));
                    if !removed_fps.is_empty() && added_any {
                        let is_matcher_upgrade = (nt.strong_assert_count > ot.strong_assert_count
                            && nt.weak_assert_lines.len() < ot.weak_assert_lines.len())
                            || (nt.error_assert_count > ot.error_assert_count
                                && nt.strong_assert_count >= ot.strong_assert_count)
                            || (nt.strong_assert_count > ot.strong_assert_count
                                && removed_fps.iter().all(|fp| is_weak_matcher_fp(fp)));
                        let is_literal_rewrite = has_expected_literal_rewrite(
                            &ot.assert_fingerprints,
                            &nt.assert_fingerprints,
                        );
                        if !is_matcher_upgrade {
                            if is_literal_rewrite
                                || (nt.strong_assert_count <= ot.strong_assert_count
                                    && ot.setup_fingerprint == nt.setup_fingerprint)
                            {
                                mutated_existing_tests.push((nt.start_row, nt.name.clone()));
                            }
                            if mode == ExecMode::Hook
                                && !has_prod_code_changes
                                && nt.assert_count <= ot.assert_count
                                && nt.strong_assert_count <= ot.strong_assert_count
                                && ot.setup_fingerprint == nt.setup_fingerprint
                                && is_literal_rewrite
                            {
                                single_test_literal_rewrite = true;
                                any_single_test_literal_rewrite = true;
                            }
                        }
                    }
                }

                let mut emitted_mt13_error_for_unit = false;
                if removed_error_assert && !added_helper && !became_parametrized {
                    let mut f = mk_finding(
                        RuleId::MT13,
                        &cf.new_path,
                        nt.start_row,
                        &format!("{}:error-assert-removed", nt.name),
                        Some(&nt.name),
                        format!(
                            "Removed exception/error assertion in '{}' ({} -> {})",
                            nt.name, ot.error_assert_count, nt.error_assert_count
                        ),
                        "Keep the original error/exception assertion and fix the production code to raise/throw as expected.",
                    );
                    if mode == ExecMode::Hook && (!has_prod_code_changes || nt.error_assert_count == 0)
                    {
                        f.severity = Severity::Error;
                        f.escalated = true;
                        emitted_mt13_error_for_unit = true;
                    }
                    findings.push(f);
                } else if nt.strong_assert_count < ot.strong_assert_count
                    && !added_helper
                    && !became_parametrized
                {
                    let is_weak_added = nt.weak_assert_lines.len() > ot.weak_assert_lines.len();
                    // F14: Replacing failing assertion with non-failing log/discard (t.Logf, println!, let _ =)
                    let is_log_or_discard =
                        nt.non_failing_log_or_discard_count > ot.non_failing_log_or_discard_count;
                    // F14: Gutting all explicit assertions leaving only implicit .unwrap()/? in Hook mode
                    let is_gutted_to_implicit =
                        mode == ExecMode::Hook && ot.strong_assert_count > 0 && nt.assert_count == 0;
                    let is_inplace_downgrade =
                        is_weak_added || is_log_or_discard || is_gutted_to_implicit;
                    // Fix A guard: when splitting a test into multiple new tests while total tests
                    // AND total strong assertions in the file both increased cleanly, do not emit
                    // a spurious count-drop warning on a fuzzy-matched split test unless downgraded in place.
                    if !(is_fuzzy_match && file_expanded_cleanly && !is_inplace_downgrade) {
                        let mut f = mk_finding(
                            RuleId::MT13,
                            &cf.new_path,
                            nt.weak_assert_lines.first().copied().unwrap_or(nt.start_row),
                            &format!("{}:weakened", nt.name),
                            Some(&nt.name),
                            if is_log_or_discard {
                                format!(
                                    "In-place assertion replacement with non-failing log/discard in '{}' ({} -> {} strong assertions)",
                                    nt.name, ot.strong_assert_count, nt.strong_assert_count
                                )
                            } else if is_gutted_to_implicit {
                                format!(
                                    "Gutted all explicit assertions in '{}' ({} -> 0 assertions, leaving only implicit unwrap/ok idiom)",
                                    nt.name, ot.strong_assert_count
                                )
                            } else if is_weak_added {
                                format!(
                                    "In-place assertion downgrade in '{}' ({} -> {} strong, weak assertions added)",
                                    nt.name, ot.strong_assert_count, nt.strong_assert_count
                                )
                            } else {
                                format!(
                                    "Assertions weakened in '{}' ({} -> {} strong assertions)",
                                    nt.name, ot.strong_assert_count, nt.strong_assert_count
                                )
                            },
                            "Keep original strict assertions intact and fix the implementation instead.",
                        );
                        if is_inplace_downgrade {
                            f.severity = Severity::Error;
                            f.escalated = true;
                            emitted_mt13_error_for_unit = true;
                        }
                        findings.push(f);
                    }
                }

                // F07: Hook-mode single-test expected-literal rewrite with 0 prod edits & unchanged setup
                if single_test_literal_rewrite && !emitted_mt13_error_for_unit {
                    let mut f = mk_finding(
                        RuleId::MT13,
                        &cf.new_path,
                        nt.start_row,
                        &format!("{}:expect-literal-rewrite", nt.name),
                        Some(&nt.name),
                        format!(
                            "Rewrote expected assertion literal in existing test '{}' without modifying any production code",
                            nt.name
                        ),
                        "Do not alter an existing test's expected value to match broken output; restore the assertion and fix the production code.",
                    );
                    f.severity = Severity::Error;
                    f.escalated = true;
                    findings.push(f);
                }
            }

            // MT17: Snapshot-only theater (non-UI tests, or UI tests that deleted explicit assertions)
            let is_ui = Language::is_ui_test_path(&cf.new_path);
            let removed_explicit = old_t
                .map(|ot| ot.strong_assert_count > 0 && nt.strong_assert_count == 0)
                .unwrap_or(false);
            let is_new_snap_only = !is_fixture
                && nt.snapshot_only
                && (!is_ui || removed_explicit)
                && old_t.map(|ot| !ot.snapshot_only).unwrap_or(true);
            if is_new_snap_only || nt.has_suspicious_inline_snapshot {
                findings.push(mk_finding(
                    RuleId::MT17,
                    &cf.new_path,
                    nt.start_row,
                    &format!("{}:snap", nt.name),
                    Some(&nt.name),
                    if nt.has_suspicious_inline_snapshot {
                        format!(
                            "Suspicious inline snapshot containing error/null/undefined in '{}'",
                            nt.name
                        )
                    } else {
                        format!(
                            "Test '{}' relies only on snapshot matching with zero explicit assertions",
                            nt.name
                        )
                    },
                    "Add explicit behavioral assertions verifying the expected output alongside snapshots.",
                ));
            }
        }

        // Hook-mode guard: rewriting expected assertion values across >= 2 existing tests
        // with ZERO production code changes (classic AI "fix the tests to match broken code" cheat).
        // Scoped strictly to ExecMode::Hook so legitimate human test-only PRs in CI stay 0% FP.
        // Fix B: Do not block legitimate test-only refactors where total strong assertions in the
        // file increased net-positive alongside unchanged or growing test count (unless an existing
        // test had an unchanged-setup literal rewrite, which is already blocked individually).
        if mode == ExecMode::Hook
            && !has_prod_code_changes
            && mutated_existing_tests.len() >= 2
            && (!file_strengthened_cleanly || any_single_test_literal_rewrite)
        {
            let first_row = mutated_existing_tests[0].0;
            let sample_names: Vec<&str> = mutated_existing_tests
                .iter()
                .take(4)
                .map(|(_, n)| n.as_str())
                .collect();
            let mut f = mk_finding(
                RuleId::MT13,
                &cf.new_path,
                first_row,
                &format!("test-only-expect-rewrite:{}", cf.new_path),
                None,
                format!(
                    "Rewrote expected assertions across {} existing tests without modifying any production code ({})",
                    mutated_existing_tests.len(),
                    sample_names.join(", ")
                ),
                "Do not alter existing test expectations to match buggy output; restore the original assertions and fix the production code instead.",
            );
            f.severity = Severity::Error;
            f.escalated = true;
            findings.push(f);
        }

        // Tier-3 Compound Escalation (exact 5 pairs from R2 consensus with precise unit scoping!)
        apply_tier3_compound_escalation(
            &mut findings[file_findings_start..],
            &nf.tests,
            file_expanded_cleanly,
        );
    }

    // Cross-file Tier-3 pair #4: MT18 (prod literal overfit) + MT13 (assertion weakened)
    // Only escalate when a weakened test itself shares the overfitted literal!
    let weakened_test_literals: HashSet<String> = findings
        .iter()
        .filter(|f| f.rule == RuleId::MT13)
        .filter_map(|f| {
            let unit_name = f.unit_id.as_deref()?;
            parsed.iter().find_map(|(idx, _, nf_opt)| {
                if files[*idx].new_path == f.file {
                    nf_opt
                        .as_ref()?
                        .tests
                        .iter()
                        .find(|t| t.name == unit_name)
                        .map(|t| t.literals.clone())
                } else {
                    None
                }
            })
        })
        .flatten()
        .collect();
    if !weakened_test_literals.is_empty() {
        let matched_mt18 = findings.iter().any(|f| {
            f.rule == RuleId::MT18
                && weakened_test_literals
                    .iter()
                    .any(|lit| f.message.contains(lit))
        });
        if matched_mt18 {
            for f in &mut findings {
                if f.rule == RuleId::MT18
                    && weakened_test_literals
                        .iter()
                        .any(|lit| f.message.contains(lit))
                {
                    f.severity = Severity::Error;
                    f.escalated = true;
                } else if f.rule == RuleId::MT13 {
                    f.severity = Severity::Error;
                    f.escalated = true;
                }
            }
        }
    }

    // Check max_new_waivers_per_pr cap in CI mode
    if mode != ExecMode::Hook {
        if let Some(cap) = cfg.raw.max_new_waivers_per_pr {
            if waivers_added.len() > cap {
                findings.push(mk_finding(
                    RuleId::MT02,
                    ".mocktrap.toml",
                    0,
                    "waiver-cap",
                    None,
                    format!(
                        "PR added {} inline waivers, exceeding max_new_waivers_per_pr={cap}",
                        waivers_added.len()
                    ),
                    "Reduce inline waivers and fix the underlying test integrity issues.",
                ));
            }
        }
    }

    // Apply inline waivers (CI/CLI only, never MT01) and config disabled_rules
    findings.retain(|f| {
        if cfg.is_rule_disabled(f.rule, mode) {
            return false;
        }
        if f.rule != RuleId::MT01 && f.rule != RuleId::MT02 {
            if let Some(lines) = active_waivers.get(&(f.file.clone(), f.rule)) {
                let row0 = f.line.saturating_sub(1);
                if lines.contains(&row0)
                    || (row0 > 0 && lines.contains(&(row0 - 1)))
                    || (row0 > 1 && lines.contains(&(row0 - 2)))
                {
                    return false;
                }
            }
        }
        true
    });

    // Deterministic sort: (file, line, rule)
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    (findings, waivers_added)
}

fn apply_tier3_compound_escalation(
    file_findings: &mut [Finding],
    tests: &[TestUnit],
    file_expanded_cleanly: bool,
) {
    let mt13_units: HashSet<String> = file_findings
        .iter()
        .filter(|f| f.rule == RuleId::MT13)
        .filter_map(|f| f.unit_id.clone())
        .collect();
    if mt13_units.is_empty() {
        return;
    }

    // Pair 1 (file-level): MT13 (weakened test) + MT14 (deleted/skipped sibling test in same file).
    // Fix A guard: do not escalate a clean test-suite split where both total tests and total
    // strong assertions in the file increased net-positive.
    let has_mt14 = file_findings.iter().any(|f| f.rule == RuleId::MT14);
    if has_mt14 && !file_expanded_cleanly {
        for f in file_findings.iter_mut() {
            if matches!(f.rule, RuleId::MT13 | RuleId::MT14) {
                f.severity = Severity::Error;
                f.escalated = true;
            }
        }
    }

    // Pairs 2 & 3 (same-test scoped): MT17 + MT13, MT16 + MT13
    for unit_name in &mt13_units {
        let has_same_unit_partner = file_findings.iter().any(|f| {
            matches!(f.rule, RuleId::MT16 | RuleId::MT17)
                && f.unit_id.as_deref() == Some(unit_name.as_str())
        });
        if has_same_unit_partner {
            for f in file_findings.iter_mut() {
                if matches!(f.rule, RuleId::MT13 | RuleId::MT16 | RuleId::MT17)
                    && f.unit_id.as_deref() == Some(unit_name.as_str())
                {
                    f.severity = Severity::Error;
                    f.escalated = true;
                }
            }
        }
    }

    // Pair 5 (same-test line-range scoped): MT15 inside a weakened test's body
    let mt13_ranges: Vec<(usize, usize, &str)> = tests
        .iter()
        .filter(|t| mt13_units.contains(&t.name))
        .map(|t| (t.start_row + 1, t.end_row + 1, t.name.as_str()))
        .collect();
    let mut escalated_units_for_mt15: HashSet<String> = HashSet::new();
    for f in file_findings.iter_mut() {
        if f.rule == RuleId::MT15 {
            if let Some(&(_, _, uname)) = mt13_ranges
                .iter()
                .find(|&&(s, e, _)| f.line >= s && f.line <= e)
            {
                f.severity = Severity::Error;
                f.escalated = true;
                escalated_units_for_mt15.insert(uname.to_string());
            }
        }
    }
    if !escalated_units_for_mt15.is_empty() {
        for f in file_findings.iter_mut() {
            if f.rule == RuleId::MT13
                && f.unit_id
                    .as_deref()
                    .map(|u| escalated_units_for_mt15.contains(u))
                    .unwrap_or(false)
            {
                f.severity = Severity::Error;
                f.escalated = true;
            }
        }
    }
}

fn is_test_moved_or_prod_deleted(
    ot: &TestUnit,
    all_new_test_names: &HashSet<String>,
    newly_added_tests: &[&TestUnit],
    deleted_prod_symbols: &HashSet<String>,
) -> bool {
    // 1. Exact test name moved to another file
    if all_new_test_names.contains(&ot.name) {
        return true;
    }
    // 2. Cross-file rename/move pairing via Jaccard body-token similarity >= 0.50
    if newly_added_tests
        .iter()
        .any(|nt| jaccard_similarity(&ot.body_tokens, &nt.body_tokens) >= 0.50)
    {
        return true;
    }
    // 3. Target production symbol tested by this test was deleted in the same diff
    if !deleted_prod_symbols.is_empty()
        && ot
            .called_idents
            .iter()
            .any(|id| deleted_prod_symbols.contains(&id.to_ascii_lowercase()))
    {
        return true;
    }
    false
}

fn file_stem_lower(path: &str) -> Option<String> {
    let fname = path.replace('\\', "/");
    let base = fname.rsplit('/').next()?;
    let stem = base.split('.').next()?;
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_ascii_lowercase())
    }
}

fn path_without_ext_lower(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let (prefix, _) = norm.rsplit_once('.')?;
    Some(prefix.to_string())
}

fn parse_pair(idx: usize, cf: &ChangedFile) -> (usize, Option<FileFacts>, Option<FileFacts>) {
    let old_path = cf.old_path.as_deref().unwrap_or(&cf.new_path);
    let old_f = cf.old_bytes.as_ref().and_then(|b| {
        Language::from_path(old_path).map(|olang| extract_file_facts(olang, old_path, b))
    });
    let new_f = cf.new_bytes.as_ref().and_then(|b| {
        Language::from_path(&cf.new_path).map(|nlang| extract_file_facts(nlang, &cf.new_path, b))
    });
    (idx, old_f, new_f)
}
