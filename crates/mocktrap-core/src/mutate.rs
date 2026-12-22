use crate::ast::{parse_with_deadline, MAX_AST_DEPTH};
use crate::config::MocktrapConfig;
use crate::git::{is_protected_path, is_snapshot_path, is_test_runner_config_path};
use crate::types::{
    ChangeKind, ChangedFile, ExecMode, Finding, Language, MutationOptions, MutationSummary, RuleId,
    Severity,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tree_sitter::Node;

#[cfg(unix)]
use std::os::unix::fs::symlink as unix_symlink;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

const MAX_SANDBOX_FILES: usize = 10_000;
const MAX_SANDBOX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CAPTURE_BYTES: usize = 128 * 1024;

static SANDBOX_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MutantKind {
    ComparisonFlip,
    GuardNeutralize,
    BooleanFlip,
    ArithmeticFlip,
    ReturnSabotage,
}

impl MutantKind {
    pub fn priority(self) -> u8 {
        match self {
            Self::ComparisonFlip => 1,
            Self::GuardNeutralize => 2,
            Self::BooleanFlip => 3,
            Self::ArithmeticFlip => 4,
            Self::ReturnSabotage => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ComparisonFlip => "comparison-flip",
            Self::GuardNeutralize => "guard-neutralize",
            Self::BooleanFlip => "boolean-flip",
            Self::ArithmeticFlip => "arithmetic-flip",
            Self::ReturnSabotage => "return-sabotage",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MutantCandidate {
    pub file: String,
    pub lang: Language,
    pub line_0idx: usize,
    pub col: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
    pub kind: MutantKind,
    pub orig_line: String,
    pub mutated_line: String,
    pub mutated_source: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MutationOutcome {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub summary: MutationSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmdResultKind {
    Passed,
    Failed,
    CompileError,
    TimedOut,
    SpawnFailed,
}

#[derive(Debug)]
struct CmdOutcome {
    kind: CmdResultKind,
    detail: String,
}

struct SandboxGuard {
    wrapper_dir: PathBuf,
    work_dir: PathBuf,
    cargo_target_dir: PathBuf,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.wrapper_dir);
    }
}

impl SandboxGuard {
    fn create(canonical_root: &Path, files: &[ChangedFile]) -> Result<Self, String> {
        let pid = std::process::id();
        let seq = SANDBOX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let wrapper_dir =
            std::env::temp_dir().join(format!("mocktrap-mut-{pid}-{seq}-{nanos}"));
        let work_dir = wrapper_dir.join("repo");
        let cargo_target_dir = wrapper_dir.join("cargo-target");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(&wrapper_dir)
                .map_err(|e| format!("failed to create mutation sandbox: {e}"))?;
        }
        fs::create_dir_all(&work_dir)
            .map_err(|e| format!("failed to create mutation sandbox: {e}"))?;

        let guard = Self {
            wrapper_dir,
            work_dir: work_dir.clone(),
            cargo_target_dir,
        };

        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        copy_repo_tree(
            canonical_root,
            canonical_root,
            &work_dir,
            &mut file_count,
            &mut total_bytes,
        )?;

        // Ensure changed files in the sandbox match the exact diff bytes we computed offsets from.
        let canonical_work = fs::canonicalize(&work_dir).unwrap_or_else(|_| work_dir.clone());
        for cf in files {
            if cf.kind == ChangeKind::Deleted {
                continue;
            }
            if let Some(ref bytes) = cf.new_bytes {
                if is_safe_rel_path(&cf.new_path) {
                    let dst = work_dir.join(&cf.new_path);
                    let _ = write_sandbox_file_safe(&canonical_work, &dst, bytes, None);
                }
            }
        }

        Ok(guard)
    }
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !p.is_absolute()
        && p.components()
            .all(|c| !matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".nox"
            | ".cache"
    )
}

fn should_symlink_dir(name: &str) -> bool {
    matches!(name, "node_modules" | ".venv" | "venv")
}

fn copy_repo_tree(
    canonical_root: &Path,
    src_dir: &Path,
    dst_dir: &Path,
    file_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let entries = fs::read_dir(src_dir)
        .map_err(|e| format!("failed to read {}: {e}", src_dir.display()))?;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name_os);

        let meta = match fs::symlink_metadata(&src_path) {
            Ok(m) => m,
            Err(_) => continue,
        };

        if meta.file_type().is_symlink() {
            // Skip symlinks pointing outside repo root or broken symlinks to remain safe.
            if let Ok(resolved) = fs::canonicalize(&src_path) {
                if resolved.starts_with(canonical_root) && resolved.is_file() {
                    if *file_count < MAX_SANDBOX_FILES
                        && *total_bytes + resolved.metadata().map(|m| m.len()).unwrap_or(0)
                            <= MAX_SANDBOX_BYTES
                    {
                        if let Ok(n) = fs::copy(&resolved, &dst_path) {
                            *file_count += 1;
                            *total_bytes += n;
                        }
                    }
                }
            }
            continue;
        }

        if meta.is_dir() {
            if should_skip_dir(&name) {
                continue;
            }
            if should_symlink_dir(&name) {
                #[cfg(unix)]
                {
                    let _ = unix_symlink(&src_path, &dst_path);
                    continue;
                }
            }
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("failed to create {}: {e}", dst_path.display()))?;
            copy_repo_tree(canonical_root, &src_path, &dst_path, file_count, total_bytes)?;
        } else if meta.is_file() {
            *file_count += 1;
            if *file_count > MAX_SANDBOX_FILES {
                return Err(format!(
                    "sandbox file limit exceeded (>{MAX_SANDBOX_FILES} files)"
                ));
            }
            let len = meta.len();
            if *total_bytes + len > MAX_SANDBOX_BYTES {
                return Err(format!(
                    "sandbox size limit exceeded (>{} MiB)",
                    MAX_SANDBOX_BYTES / (1024 * 1024)
                ));
            }
            fs::copy(&src_path, &dst_path)
                .map_err(|e| format!("failed to copy {}: {e}", src_path.display()))?;
            let _ = fs::set_permissions(&dst_path, meta.permissions());
            *total_bytes += len;
        }
    }
    Ok(())
}

/// Write bytes strictly inside `canonical_work_dir`, refusing symlinks or escaped parent paths,
/// and optionally bumping mtime so incremental compilers (Cargo, Make) never skip same-length edits.
fn write_sandbox_file_safe(
    canonical_work_dir: &Path,
    path: &Path,
    bytes: &[u8],
    bump_step: Option<u64>,
) -> Result<(), String> {
    // Reject if any existing component or target is a symlink pointing outside the sandbox.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        // Walk up existing ancestors to ensure none is a symlink escaping the sandbox (e.g. node_modules/.venv).
        let mut anc = parent;
        while !anc.exists() {
            let Some(p) = anc.parent() else { break };
            anc = p;
        }
        let canon_anc = fs::canonicalize(anc)
            .map_err(|e| format!("failed to canonicalize {}: {e}", anc.display()))?;
        if !canon_anc.starts_with(canonical_work_dir) {
            return Err(format!(
                "refusing to write outside mutation sandbox: {}",
                path.display()
            ));
        }
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("failed to canonicalize {}: {e}", parent.display()))?;
        if !canon_parent.starts_with(canonical_work_dir) {
            return Err(format!(
                "refusing to write outside mutation sandbox: {}",
                path.display()
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", path.display()));
        }
    }
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    if let Some(step) = bump_step {
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let ts = SystemTime::now() + Duration::from_secs(2 + step);
            let _ = file.set_modified(ts);
        }
    }
    Ok(())
}

// ============================================================================
// Candidate Eligibility & AST-Grounded Surgical Mutator Generation
// ============================================================================

fn is_non_prod_file(path: &str, cfg: &MocktrapConfig, mode: ExecMode) -> bool {
    if Language::is_test_path(path)
        || Language::is_fixture_path(path)
        || is_protected_path(path)
        || is_test_runner_config_path(path)
        || is_snapshot_path(path)
        || cfg.is_ignored(path, mode)
    {
        return true;
    }
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let file = norm.rsplit('/').next().unwrap_or(&norm);
    file.ends_with(".d.ts")
        || file.ends_with(".pyi")
        || file == "setup.py"
        || file == "build.rs"
        || file.contains(".config.")
        || norm.contains("/migrations/")
        || norm.starts_with("migrations/")
}

fn changed_line_set(cf: &ChangedFile) -> HashSet<usize> {
    let mut set = HashSet::new();
    for h in &cf.hunks {
        if h.new_count == 0 {
            continue;
        }
        for row in h.new_start..h.new_start.saturating_add(h.new_count) {
            set.insert(row);
        }
    }
    set
}

fn extract_line(src: &[u8], line_0idx: usize) -> String {
    let text = String::from_utf8_lossy(src);
    text.lines()
        .nth(line_0idx)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn apply_byte_replacement(
    src: &[u8],
    start: usize,
    end: usize,
    replacement: &str,
) -> Option<Vec<u8>> {
    if start > end || end > src.len() {
        return None;
    }
    let mut out = Vec::with_capacity(src.len() + replacement.len());
    out.extend_from_slice(&src[..start]);
    out.extend_from_slice(replacement.as_bytes());
    out.extend_from_slice(&src[end..]);
    Some(out)
}

fn find_rust_cfg_test_ranges(root: Node<'_>, src: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let mut child_cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut child_cursor).collect();
        for i in 0..children.len() {
            let c = children[i];
            if c.kind() == "attribute_item" {
                let txt = c.utf8_text(src).unwrap_or("");
                if txt.contains("cfg") && txt.contains("test") {
                    for next in children.iter().skip(i + 1) {
                        let nk = next.kind();
                        if nk == "attribute_item" || nk == "line_comment" || nk == "block_comment" {
                            continue;
                        }
                        if nk == "mod_item" || nk == "function_item" {
                            ranges.push((next.start_position().row, next.end_position().row));
                        }
                        break;
                    }
                }
            }
            stack.push((c, depth + 1));
        }
    }
    ranges
}

fn is_excluded_ancestor_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "import_spec"
            | "use_declaration"
            | "package_clause"
            | "decorator"
            | "attribute_item"
            | "inner_attribute_item"
            | "type"
            | "type_annotation"
            | "type_arguments"
            | "type_parameters"
            | "generic_type"
            | "interface_declaration"
            | "type_alias_declaration"
            | "struct_item"
            | "enum_item"
            | "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "template_string"
            | "regex"
            | "char_literal"
    )
}

fn is_logging_or_print_call(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    if !matches!(
        k,
        "call" | "call_expression" | "macro_invocation"
    ) {
        return false;
    }
    let text = node.utf8_text(src).unwrap_or("").trim();
    let head = text
        .split(|c: char| c == '(' || c == '!' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        head.as_str(),
        "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "dbg"
            | "console.log"
            | "console.info"
            | "console.debug"
            | "console.warn"
            | "console.error"
            | "console.trace"
            | "fmt.print"
            | "fmt.printf"
            | "fmt.println"
            | "log.print"
            | "log.printf"
            | "log.println"
            | "log.debug"
            | "log.info"
            | "log.warn"
            | "log.error"
            | "logging.debug"
            | "logging.info"
            | "logging.warning"
            | "logging.error"
            | "logger.debug"
            | "logger.info"
            | "logger.warn"
            | "logger.warning"
            | "logger.error"
            | "tracing::debug"
            | "tracing::info"
            | "tracing::warn"
            | "tracing::error"
            | "tracing::trace"
    ) || head.starts_with("self.logger.")
        || head.starts_with("this.logger.")
        || head.starts_with("log::")
}

fn is_python_main_guard(node: Node<'_>, src: &[u8]) -> bool {
    if node.kind() != "if_statement" {
        return false;
    }
    if let Some(cond) = node.child_by_field_name("condition") {
        let t = cond.utf8_text(src).unwrap_or("");
        return t.contains("__name__") && t.contains("__main__");
    }
    false
}

fn looks_like_string_expr(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    if matches!(
        k,
        "string"
            | "string_literal"
            | "concatenated_string"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "template_string"
            | "char_literal"
    ) {
        return true;
    }
    let txt = node.utf8_text(src).unwrap_or("");
    txt.contains('"')
        || txt.contains('\'')
        || txt.contains('`')
        || txt.contains("format!")
        || txt.contains(".to_string()")
        || txt.contains(".as_str()")
        || txt.contains("str(")
}

fn is_zero_literal(node: Node<'_>, src: &[u8]) -> bool {
    let txt = node.utf8_text(src).unwrap_or("").trim();
    matches!(txt, "0" | "0.0" | "0u8" | "0u16" | "0u32" | "0u64" | "0usize" | "0i32" | "0i64" | "0isize" | "0f32" | "0f64")
}

fn is_inside_exception_handler(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        let pk = p.kind();
        if matches!(pk, "except_clause" | "except_group_clause" | "catch_clause") {
            return true;
        }
        if matches!(
            pk,
            "function_definition"
                | "function_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_item"
                | "lambda"
        ) {
            break;
        }
        cur = p.parent();
    }
    false
}

fn is_call_kwarg_or_options_bool(lang: Language, node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    match lang {
        Language::Python => {
            if pk == "keyword_argument" {
                return true;
            }
            if pk == "pair" {
                if let Some(dict) = parent.parent() {
                    if dict.kind() == "dictionary" {
                        if let Some(gp) = dict.parent() {
                            if gp.kind() == "argument_list" || gp.kind() == "keyword_argument" {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
        Language::JavaScript | Language::TypeScript | Language::Tsx => {
            if pk == "pair" {
                let mut cur = parent.parent();
                let mut depth = 0usize;
                while let Some(anc) = cur {
                    let ak = anc.kind();
                    if ak == "arguments" {
                        return true;
                    }
                    if !matches!(ak, "object" | "pair") || depth >= 4 {
                        break;
                    }
                    depth += 1;
                    cur = anc.parent();
                }
            }
            false
        }
        Language::Go | Language::Rust => false,
    }
}

fn is_in_for_update_clause(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        let pk = p.kind();
        if matches!(pk, "for_statement" | "for_clause") {
            if let Some(update) = p.child_by_field_name("increment").or_else(|| p.child_by_field_name("update")) {
                if node.start_byte() >= update.start_byte() && node.end_byte() <= update.end_byte() {
                    return true;
                }
            }
            return false;
        }
        if matches!(
            pk,
            "function_definition" | "function_declaration" | "function_item" | "method_definition"
        ) {
            break;
        }
        cur = p.parent();
    }
    false
}

fn flip_comparison_op(op: &str) -> Option<&'static str> {
    match op {
        "===" => Some("!=="),
        "!==" => Some("==="),
        "==" => Some("!="),
        "!=" => Some("=="),
        ">=" => Some("<"),
        "<" => Some(">="),
        "<=" => Some(">"),
        ">" => Some("<="),
        _ => None,
    }
}

fn flip_arithmetic_op(op: &str) -> Option<&'static str> {
    match op {
        "+" => Some("-"),
        "-" => Some("+"),
        "*" => Some("/"),
        "/" => Some("*"),
        _ => None,
    }
}

/// Extract AST-grounded, syntax-verified mutant candidates strictly on changed production lines.
pub fn extract_candidates(
    files: &[ChangedFile],
    cfg: &MocktrapConfig,
    mode: ExecMode,
) -> Vec<MutantCandidate> {
    let mut all_candidates = Vec::new();

    for cf in files {
        if cf.kind == ChangeKind::Deleted {
            continue;
        }
        let Some(lang) = Language::from_path(&cf.new_path) else {
            continue;
        };
        if is_non_prod_file(&cf.new_path, cfg, mode) {
            continue;
        }
        let Some(ref src) = cf.new_bytes else {
            continue;
        };
        let changed_lines = changed_line_set(cf);
        if changed_lines.is_empty() {
            continue;
        }
        let Some(tree) = parse_with_deadline(lang, src) else {
            continue;
        };
        let root = tree.root_node();
        let cfg_test_ranges = if lang == Language::Rust {
            find_rust_cfg_test_ranges(root, src)
        } else {
            Vec::new()
        };

        let mut raw_specs: Vec<(usize, usize, usize, usize, String, MutantKind)> = Vec::new();
        collect_node_mutants(
            lang,
            root,
            src,
            &changed_lines,
            &cfg_test_ranges,
            0,
            &mut raw_specs,
        );

        let mut seen_spans: HashSet<(usize, usize, String)> = HashSet::new();
        for (line_0idx, col, start_byte, end_byte, replacement, kind) in raw_specs {
            if !seen_spans.insert((start_byte, end_byte, replacement.clone())) {
                continue;
            }
            let Some(mutated_source) = apply_byte_replacement(src, start_byte, end_byte, &replacement) else {
                continue;
            };
            if mutated_source == *src {
                continue;
            }
            // Fast tree-sitter syntax pre-verification (<0.2ms)
            let Some(mut_tree) = parse_with_deadline(lang, &mutated_source) else {
                continue;
            };
            if mut_tree.root_node().has_error() {
                continue;
            }
            let orig_line = extract_line(src, line_0idx);
            let mutated_line = extract_line(&mutated_source, line_0idx);
            if orig_line.is_empty() || orig_line == mutated_line {
                continue;
            }
            all_candidates.push(MutantCandidate {
                file: cf.new_path.clone(),
                lang,
                line_0idx,
                col,
                start_byte,
                end_byte,
                replacement,
                kind,
                orig_line,
                mutated_line,
                mutated_source,
            });
        }
    }

    all_candidates
}

fn collect_node_mutants(
    lang: Language,
    node: Node<'_>,
    src: &[u8],
    changed_lines: &HashSet<usize>,
    cfg_test_ranges: &[(usize, usize)],
    depth: usize,
    out: &mut Vec<(usize, usize, usize, usize, String, MutantKind)>,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let kind = node.kind();
    if is_excluded_ancestor_kind(kind) {
        return;
    }
    if lang == Language::Python && is_python_main_guard(node, src) {
        return;
    }
    if is_logging_or_print_call(node, src) {
        return;
    }
    let start_row = node.start_position().row;
    let end_row = node.end_position().row;

    // Skip Rust #[cfg(test)] blocks completely
    if !cfg_test_ranges.is_empty()
        && cfg_test_ranges
            .iter()
            .any(|&(s, e)| start_row >= s && end_row <= e)
    {
        return;
    }

    // Fast prune: if this entire subtree does not intersect any changed line, skip descending.
    if !changed_lines.iter().any(|&r| r >= start_row && r <= end_row) {
        return;
    }

    // Also skip default parameter values in Python/JS/TS signatures so we only mutate runtime logic.
    if matches!(
        kind,
        "default_parameter"
            | "typed_default_parameter"
            | "typed_parameter"
            | "formal_parameters"
            | "parameters"
            | "parameter_list"
    ) {
        return;
    }

    // ---- Mutator 1: Comparison / boundary flip ----
    if changed_lines.contains(&start_row) {
        match (lang, kind) {
            (Language::Python, "comparison_operator") => {
                let mut cur = node.walk();
                for child in node.children(&mut cur) {
                    if !child.is_named() {
                        let op = child.utf8_text(src).unwrap_or("");
                        if let Some(flipped) = flip_comparison_op(op) {
                            let row = child.start_position().row;
                            if changed_lines.contains(&row) {
                                out.push((
                                    row,
                                    child.start_position().column,
                                    child.start_byte(),
                                    child.end_byte(),
                                    flipped.to_string(),
                                    MutantKind::ComparisonFlip,
                                ));
                            }
                        }
                    }
                }
            }
            (
                Language::JavaScript
                | Language::TypeScript
                | Language::Tsx
                | Language::Rust
                | Language::Go,
                "binary_expression",
            ) => {
                if let Some(op_node) = node.child_by_field_name("operator") {
                    let op = op_node.utf8_text(src).unwrap_or("");
                    let row = op_node.start_position().row;
                    if changed_lines.contains(&row) {
                        if let Some(flipped) = flip_comparison_op(op) {
                            out.push((
                                row,
                                op_node.start_position().column,
                                op_node.start_byte(),
                                op_node.end_byte(),
                                flipped.to_string(),
                                MutantKind::ComparisonFlip,
                            ));
                        } else if op == "&&" || op == "||" {
                            let flipped = if op == "&&" { "||" } else { "&&" };
                            out.push((
                                row,
                                op_node.start_position().column,
                                op_node.start_byte(),
                                op_node.end_byte(),
                                flipped.to_string(),
                                MutantKind::BooleanFlip,
                            ));
                        } else if let Some(flipped) = flip_arithmetic_op(op) {
                            if !is_in_for_update_clause(node) {
                                let left = node.child_by_field_name("left");
                                let right = node.child_by_field_name("right");
                                let stringy = (op == "+")
                                    && (left.is_some_and(|n| looks_like_string_expr(n, src))
                                        || right.is_some_and(|n| looks_like_string_expr(n, src)));
                                let div_zero =
                                    (op == "*") && right.is_some_and(|n| is_zero_literal(n, src));
                                if !stringy && !div_zero {
                                    out.push((
                                        row,
                                        op_node.start_position().column,
                                        op_node.start_byte(),
                                        op_node.end_byte(),
                                        flipped.to_string(),
                                        MutantKind::ArithmeticFlip,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            (Language::Python, "boolean_operator") => {
                if let Some(op_node) = node.child_by_field_name("operator") {
                    let op = op_node.utf8_text(src).unwrap_or("");
                    let row = op_node.start_position().row;
                    if changed_lines.contains(&row) && (op == "and" || op == "or") {
                        let flipped = if op == "and" { "or" } else { "and" };
                        out.push((
                            row,
                            op_node.start_position().column,
                            op_node.start_byte(),
                            op_node.end_byte(),
                            flipped.to_string(),
                            MutantKind::BooleanFlip,
                        ));
                    }
                }
            }
            (Language::Python, "binary_operator") => {
                if let Some(op_node) = node.child_by_field_name("operator") {
                    let op = op_node.utf8_text(src).unwrap_or("");
                    let row = op_node.start_position().row;
                    if changed_lines.contains(&row) {
                        if let Some(flipped) = flip_arithmetic_op(op) {
                            let left = node.child_by_field_name("left");
                            let right = node.child_by_field_name("right");
                            let stringy = (op == "+")
                                && (left.is_some_and(|n| looks_like_string_expr(n, src))
                                    || right.is_some_and(|n| looks_like_string_expr(n, src)));
                            let div_zero =
                                (op == "*") && right.is_some_and(|n| is_zero_literal(n, src));
                            if !stringy && !div_zero {
                                out.push((
                                    row,
                                    op_node.start_position().column,
                                    op_node.start_byte(),
                                    op_node.end_byte(),
                                    flipped.to_string(),
                                    MutantKind::ArithmeticFlip,
                                ));
                            }
                        }
                    }
                }
            }
            // ---- Mutator 2: Guard / error-throw neutralization ----
            // Fix D (FP-1): Never neutralize `raise`/`throw` inside `except`/`catch` error-translation handlers.
            (Language::Python, "raise_statement") => {
                if !is_inside_exception_handler(node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "pass".to_string(),
                        MutantKind::GuardNeutralize,
                    ));
                }
            }
            (Language::JavaScript | Language::TypeScript | Language::Tsx, "throw_statement") => {
                if !is_inside_exception_handler(node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "{}".to_string(),
                        MutantKind::GuardNeutralize,
                    ));
                }
            }
            (Language::Python, "if_statement" | "elif_clause") => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let row = cond.start_position().row;
                    if changed_lines.contains(&row) && cond.kind() != "comparison_operator" {
                        let cond_txt = cond.utf8_text(src).unwrap_or("").trim();
                        if !cond_txt.is_empty() && !cond_txt.contains('\n') {
                            out.push((
                                row,
                                cond.start_position().column,
                                cond.start_byte(),
                                cond.end_byte(),
                                format!("not ({cond_txt})"),
                                MutantKind::GuardNeutralize,
                            ));
                        }
                    }
                }
            }
            (Language::JavaScript | Language::TypeScript | Language::Tsx, "if_statement") => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let row = cond.start_position().row;
                    let inner_is_cmp = cond
                        .named_child(0)
                        .is_some_and(|c| {
                            c.kind() == "binary_expression"
                                && c.child_by_field_name("operator")
                                    .and_then(|o| o.utf8_text(src).ok())
                                    .and_then(flip_comparison_op)
                                    .is_some()
                        });
                    if changed_lines.contains(&row) && !inner_is_cmp {
                        let cond_txt = cond.utf8_text(src).unwrap_or("").trim();
                        if !cond_txt.is_empty() && !cond_txt.contains('\n') {
                            // JS/TS condition node is `parenthesized_expression` like `(a > b)`
                            out.push((
                                row,
                                cond.start_position().column,
                                cond.start_byte(),
                                cond.end_byte(),
                                format!("(!{cond_txt})"),
                                MutantKind::GuardNeutralize,
                            ));
                        }
                    }
                }
            }
            (Language::Rust, "if_expression") => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let ck = cond.kind();
                    let row = cond.start_position().row;
                    let is_cmp = ck == "binary_expression"
                        && cond
                            .child_by_field_name("operator")
                            .and_then(|o| o.utf8_text(src).ok())
                            .and_then(flip_comparison_op)
                            .is_some();
                    if changed_lines.contains(&row)
                        && ck != "let_condition"
                        && ck != "let_chain"
                        && !is_cmp
                    {
                        let cond_txt = cond.utf8_text(src).unwrap_or("").trim();
                        if !cond_txt.is_empty() && !cond_txt.contains('\n') {
                            out.push((
                                row,
                                cond.start_position().column,
                                cond.start_byte(),
                                cond.end_byte(),
                                format!("!({cond_txt})"),
                                MutantKind::GuardNeutralize,
                            ));
                        }
                    }
                }
            }
            (Language::Go, "if_statement") => {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let row = cond.start_position().row;
                    let is_cmp = cond.kind() == "binary_expression"
                        && cond
                            .child_by_field_name("operator")
                            .and_then(|o| o.utf8_text(src).ok())
                            .and_then(flip_comparison_op)
                            .is_some();
                    if changed_lines.contains(&row) && !is_cmp {
                        let cond_txt = cond.utf8_text(src).unwrap_or("").trim();
                        if !cond_txt.is_empty() && !cond_txt.contains('\n') {
                            out.push((
                                row,
                                cond.start_position().column,
                                cond.start_byte(),
                                cond.end_byte(),
                                format!("!({cond_txt})"),
                                MutantKind::GuardNeutralize,
                            ));
                        }
                    }
                }
            }
            // ---- Mutator 3: Boolean literals ----
            // Fix E (FP-2): Skip keyword arguments (Python `strict=True`) & call options flags (JS `{ strict: true }`).
            (Language::Python, "true") => {
                if !is_call_kwarg_or_options_bool(lang, node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "False".to_string(),
                        MutantKind::BooleanFlip,
                    ));
                }
            }
            (Language::Python, "false") => {
                if !is_call_kwarg_or_options_bool(lang, node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "True".to_string(),
                        MutantKind::BooleanFlip,
                    ));
                }
            }
            (
                Language::JavaScript | Language::TypeScript | Language::Tsx | Language::Go,
                "true",
            ) => {
                if !is_call_kwarg_or_options_bool(lang, node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "false".to_string(),
                        MutantKind::BooleanFlip,
                    ));
                }
            }
            (
                Language::JavaScript | Language::TypeScript | Language::Tsx | Language::Go,
                "false",
            ) => {
                if !is_call_kwarg_or_options_bool(lang, node) {
                    out.push((
                        start_row,
                        node.start_position().column,
                        node.start_byte(),
                        node.end_byte(),
                        "true".to_string(),
                        MutantKind::BooleanFlip,
                    ));
                }
            }
            (Language::Rust, "boolean_literal") => {
                if !is_call_kwarg_or_options_bool(lang, node) {
                    let txt = node.utf8_text(src).unwrap_or("");
                    if txt == "true" || txt == "false" {
                        let flipped = if txt == "true" { "false" } else { "true" };
                        out.push((
                            start_row,
                            node.start_position().column,
                            node.start_byte(),
                            node.end_byte(),
                            flipped.to_string(),
                            MutantKind::BooleanFlip,
                        ));
                    }
                }
            }
            // ---- Mutator 5: Return value sabotage ----
            (Language::Python, "return_statement") => {
                collect_return_sabotage(lang, node, src, start_row, out);
            }
            (
                Language::JavaScript | Language::TypeScript | Language::Tsx | Language::Go,
                "return_statement",
            ) => {
                collect_return_sabotage(lang, node, src, start_row, out);
            }
            (Language::Rust, "return_expression") => {
                collect_return_sabotage(lang, node, src, start_row, out);
            }
            _ => {}
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_node_mutants(
            lang,
            child,
            src,
            changed_lines,
            cfg_test_ranges,
            depth + 1,
            out,
        );
    }
}

fn collect_return_sabotage(
    lang: Language,
    node: Node<'_>,
    src: &[u8],
    start_row: usize,
    out: &mut Vec<(usize, usize, usize, usize, String, MutantKind)>,
) {
    // Find the first named child expression of the return node (unwrap Go `expression_list`)
    let mut cur = node.walk();
    let mut expr = match node.named_children(&mut cur).next() {
        Some(e) => e,
        None => return,
    };
    if lang == Language::Go && expr.kind() == "expression_list" {
        let mut ecur = expr.walk();
        let elems: Vec<Node<'_>> = expr.named_children(&mut ecur).collect();
        if elems.len() == 1 {
            expr = elems[0];
        } else {
            return;
        }
    }
    let expr_txt = expr.utf8_text(src).unwrap_or("").trim();
    if expr_txt.is_empty() || expr_txt.contains('\n') {
        return;
    }
    let ek = expr.kind();
    // Boolean literals are already handled by BooleanFlip
    if matches!(ek, "true" | "false" | "boolean_literal") {
        return;
    }
    // Numeric literal flip (type-safe across all 5 languages)
    if matches!(
        ek,
        "integer" | "float" | "number" | "integer_literal" | "float_literal" | "int_literal"
    ) {
        let replacement = if expr_txt == "0" || expr_txt == "0.0" {
            if expr_txt.contains('.') { "1.0" } else { "1" }
        } else if expr_txt.contains('.') {
            "0.0"
        } else {
            "0"
        };
        out.push((
            start_row,
            expr.start_position().column,
            expr.start_byte(),
            expr.end_byte(),
            replacement.to_string(),
            MutantKind::ReturnSabotage,
        ));
        return;
    }

    // Dynamic languages: sabotage return expression to None/null (only if not already None/null)
    match lang {
        Language::Python => {
            if ek != "none" && expr_txt != "None" {
                out.push((
                    start_row,
                    expr.start_position().column,
                    expr.start_byte(),
                    expr.end_byte(),
                    "None".to_string(),
                    MutantKind::ReturnSabotage,
                ));
            }
        }
        Language::JavaScript => {
            if ek != "null" && expr_txt != "null" && expr_txt != "undefined" {
                out.push((
                    start_row,
                    expr.start_position().column,
                    expr.start_byte(),
                    expr.end_byte(),
                    "null".to_string(),
                    MutantKind::ReturnSabotage,
                ));
            }
        }
        // For Rust, Go, TypeScript: only invert unary `!expr` -> `expr` to stay 100% type-safe
        Language::Rust | Language::Go | Language::TypeScript | Language::Tsx => {
            if matches!(ek, "unary_expression") && expr_txt.starts_with('!') {
                let inner = expr_txt.trim_start_matches('!').trim();
                if !inner.is_empty() {
                    out.push((
                        start_row,
                        expr.start_position().column,
                        expr.start_byte(),
                        expr.end_byte(),
                        inner.to_string(),
                        MutantKind::ReturnSabotage,
                    ));
                }
            }
        }
    }
}

/// Fix C (GAP-1): When a diff edits ONLY test files (0 changed prod lines), resolve local
/// production files imported by the changed test files and generate targeted mutants on the
/// functions/methods referenced by name in those tests.
fn extract_identifiers(src: &[u8]) -> HashSet<String> {
    let mut idents = HashSet::new();
    let s = String::from_utf8_lossy(src);
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            if cur.len() >= 2
                && cur
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            {
                idents.insert(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2
        && cur
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        idents.insert(cur);
    }
    idents
}

fn try_register_local_prod(
    canonical_root: &Path,
    candidate_abs: &Path,
    cfg: &MocktrapConfig,
    mode: ExecMode,
    out_paths: &mut BTreeSet<String>,
) {
    if !candidate_abs.is_file() {
        return;
    }
    let Ok(canon) = fs::canonicalize(candidate_abs) else {
        return;
    };
    if !canon.starts_with(canonical_root) {
        return;
    }
    let Ok(rel) = canon.strip_prefix(canonical_root) else {
        return;
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if Language::from_path(&rel_str).is_some() && !is_non_prod_file(&rel_str, cfg, mode) {
        out_paths.insert(rel_str);
    }
}

fn resolve_python_module(
    canonical_root: &Path,
    test_dir: &Path,
    mod_spec: &str,
    cfg: &MocktrapConfig,
    mode: ExecMode,
    out_paths: &mut BTreeSet<String>,
) {
    let spec = mod_spec.trim();
    if spec.is_empty() {
        return;
    }
    let dots = spec.bytes().take_while(|&b| b == b'.').count();
    let rest = &spec[dots..];
    let rel_mod_path = rest.replace('.', "/");

    let mut base_dirs: Vec<PathBuf> = Vec::new();
    if dots > 0 {
        let mut dir = test_dir.to_path_buf();
        for _ in 1..dots {
            if let Some(p) = dir.parent() {
                dir = p.to_path_buf();
            }
        }
        base_dirs.push(dir);
    } else {
        base_dirs.push(test_dir.to_path_buf());
        base_dirs.push(canonical_root.to_path_buf());
        base_dirs.push(canonical_root.join("src"));
        base_dirs.push(canonical_root.join("app"));
        base_dirs.push(canonical_root.join("lib"));
    }

    for base in base_dirs {
        if rel_mod_path.is_empty() {
            try_register_local_prod(canonical_root, &base.join("__init__.py"), cfg, mode, out_paths);
            continue;
        }
        let direct = base.join(format!("{rel_mod_path}.py"));
        try_register_local_prod(canonical_root, &direct, cfg, mode, out_paths);
        let init_py = base.join(&rel_mod_path).join("__init__.py");
        try_register_local_prod(canonical_root, &init_py, cfg, mode, out_paths);
    }
}

fn resolve_js_import(
    canonical_root: &Path,
    test_dir: &Path,
    spec: &str,
    cfg: &MocktrapConfig,
    mode: ExecMode,
    out_paths: &mut BTreeSet<String>,
) {
    let spec = spec.trim();
    if spec.is_empty() || (!spec.starts_with('.') && !spec.starts_with("src/")) {
        return;
    }
    let base = if spec.starts_with('.') {
        test_dir.join(spec)
    } else {
        canonical_root.join(spec)
    };
    try_register_local_prod(canonical_root, &base, cfg, mode, out_paths);
    let base_str = base.to_string_lossy();
    for ext in [
        ".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", "/index.ts", "/index.tsx", "/index.js",
        "/index.mjs",
    ] {
        try_register_local_prod(
            canonical_root,
            Path::new(&format!("{base_str}{ext}")),
            cfg,
            mode,
            out_paths,
        );
    }
}

fn collect_imported_prod_files(
    canonical_root: &Path,
    test_files: &[(&ChangedFile, Language, &[u8])],
    cfg: &MocktrapConfig,
    mode: ExecMode,
) -> Vec<String> {
    let mut out_paths: BTreeSet<String> = BTreeSet::new();

    for &(cf, lang, src) in test_files {
        let test_abs = canonical_root.join(&cf.new_path);
        let test_dir = test_abs.parent().unwrap_or(canonical_root);
        let text = String::from_utf8_lossy(src);

        match lang {
            Language::Python => {
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("from ") {
                        if let Some((mod_part, _)) = rest.split_once(" import ") {
                            resolve_python_module(
                                canonical_root,
                                test_dir,
                                mod_part.trim(),
                                cfg,
                                mode,
                                &mut out_paths,
                            );
                        }
                    } else if let Some(rest) = trimmed.strip_prefix("import ") {
                        for item in rest.split(',') {
                            let mod_name = item
                                .trim()
                                .split_whitespace()
                                .next()
                                .unwrap_or("");
                            resolve_python_module(
                                canonical_root,
                                test_dir,
                                mod_name,
                                cfg,
                                mode,
                                &mut out_paths,
                            );
                        }
                    }
                }
            }
            Language::JavaScript | Language::TypeScript | Language::Tsx => {
                for line in text.lines() {
                    let trimmed = line.trim();
                    // import ... from './foo' / export ... from './foo'
                    for marker in [" from '", " from \"", "require('", "require(\""] {
                        let mut search = trimmed;
                        while let Some(idx) = search.find(marker) {
                            let after = &search[idx + marker.len()..];
                            let quote = if marker.ends_with('\'') { '\'' } else { '"' };
                            if let Some(end) = after.find(quote) {
                                resolve_js_import(
                                    canonical_root,
                                    test_dir,
                                    &after[..end],
                                    cfg,
                                    mode,
                                    &mut out_paths,
                                );
                                search = &after[end + 1..];
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            Language::Rust => {
                let mut found_specific = false;
                for line in text.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("use ") {
                        let clean = rest.trim_end_matches(';').trim();
                        let parts: Vec<&str> = clean.split("::").collect();
                        if parts.len() >= 2 {
                            let seg = if parts[0] == "crate" || parts[0] == "super" {
                                parts[1]
                            } else {
                                parts[1]
                            };
                            let seg_clean = seg.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                            if !seg_clean.is_empty() {
                                let before = out_paths.len();
                                try_register_local_prod(
                                    canonical_root,
                                    &canonical_root.join("src").join(format!("{seg_clean}.rs")),
                                    cfg,
                                    mode,
                                    &mut out_paths,
                                );
                                try_register_local_prod(
                                    canonical_root,
                                    &canonical_root.join("src").join(seg_clean).join("mod.rs"),
                                    cfg,
                                    mode,
                                    &mut out_paths,
                                );
                                if out_paths.len() > before {
                                    found_specific = true;
                                }
                            }
                        }
                    }
                }
                if !found_specific {
                    try_register_local_prod(
                        canonical_root,
                        &canonical_root.join("src").join("lib.rs"),
                        cfg,
                        mode,
                        &mut out_paths,
                    );
                    try_register_local_prod(
                        canonical_root,
                        &canonical_root.join("src").join("main.rs"),
                        cfg,
                        mode,
                        &mut out_paths,
                    );
                }
            }
            Language::Go => {
                if let Ok(entries) = fs::read_dir(test_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|e| e.to_str()) == Some("go") {
                            try_register_local_prod(canonical_root, &p, cfg, mode, &mut out_paths);
                        }
                    }
                }
            }
        }
    }

    out_paths.into_iter().collect()
}

fn collect_referenced_fn_lines(
    lang: Language,
    root: Node<'_>,
    src: &[u8],
    referenced_idents: &HashSet<String>,
) -> (HashSet<usize>, HashSet<usize>) {
    let mut direct_lines = HashSet::new();
    let mut secondary_lines = HashSet::new();
    let mut stack: Vec<(Node<'_>, Option<String>, usize)> = vec![(root, None, 0)];

    while let Some((node, enclosing_class, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = node.kind();
        let mut next_class = enclosing_class.clone();

        if matches!(kind, "class_definition" | "class_declaration") {
            if let Some(name_node) = node.child_by_field_name("name") {
                if let Ok(name) = name_node.utf8_text(src) {
                    next_class = Some(name.to_string());
                }
            }
        }

        let fn_name: Option<&str> = match (lang, kind) {
            (Language::Python, "function_definition")
            | (
                Language::JavaScript | Language::TypeScript | Language::Tsx,
                "function_declaration" | "method_definition",
            )
            | (Language::Rust, "function_item")
            | (Language::Go, "function_declaration" | "method_declaration") => node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok()),
            (
                Language::JavaScript | Language::TypeScript | Language::Tsx,
                "variable_declarator",
            ) => {
                let is_fn_val = node.child_by_field_name("value").is_some_and(|v| {
                    matches!(v.kind(), "arrow_function" | "function_expression")
                });
                if is_fn_val {
                    node.child_by_field_name("name")
                        .and_then(|n| n.utf8_text(src).ok())
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(name) = fn_name {
            let s = node.start_position().row;
            let e = node.end_position().row;
            let is_direct = referenced_idents.contains(name);
            let is_class_member = enclosing_class
                .as_deref()
                .is_some_and(|c| referenced_idents.contains(c));
            if is_direct {
                for r in s..=e {
                    direct_lines.insert(r);
                }
            } else if is_class_member {
                for r in s..=e {
                    secondary_lines.insert(r);
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push((child, next_class.clone(), depth + 1));
        }
    }

    (direct_lines, secondary_lines)
}

pub fn extract_imported_sut_candidates(
    canonical_root: &Path,
    files: &[ChangedFile],
    cfg: &MocktrapConfig,
    mode: ExecMode,
) -> Vec<MutantCandidate> {
    let mut test_files: Vec<(&ChangedFile, Language, &[u8])> = Vec::new();
    let mut referenced_idents: HashSet<String> = HashSet::new();

    for cf in files {
        if cf.kind == ChangeKind::Deleted {
            continue;
        }
        let Some(lang) = Language::from_path(&cf.new_path) else {
            continue;
        };
        if !Language::is_test_path(&cf.new_path) {
            continue;
        }
        let Some(ref src) = cf.new_bytes else {
            continue;
        };
        referenced_idents.extend(extract_identifiers(src));
        test_files.push((cf, lang, src.as_slice()));
    }

    if test_files.is_empty() {
        return Vec::new();
    }

    let prod_rel_paths = collect_imported_prod_files(canonical_root, &test_files, cfg, mode);
    if prod_rel_paths.is_empty() {
        return Vec::new();
    }

    let mut all_candidates = Vec::new();
    for rel_path in prod_rel_paths {
        let Some(lang) = Language::from_path(&rel_path) else {
            continue;
        };
        let abs = canonical_root.join(&rel_path);
        let Ok(meta) = fs::metadata(&abs) else {
            continue;
        };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(src) = fs::read(&abs) else {
            continue;
        };
        let Some(tree) = parse_with_deadline(lang, &src) else {
            continue;
        };
        let root = tree.root_node();
        let cfg_test_ranges = if lang == Language::Rust {
            find_rust_cfg_test_ranges(root, &src)
        } else {
            Vec::new()
        };

        let (direct_lines, secondary_lines) =
            collect_referenced_fn_lines(lang, root, &src, &referenced_idents);
        let target_lines: HashSet<usize> = if !direct_lines.is_empty() {
            direct_lines
        } else if !secondary_lines.is_empty() {
            secondary_lines
        } else {
            let line_count = String::from_utf8_lossy(&src).lines().count();
            (0..line_count).collect()
        };

        let mut raw_specs: Vec<(usize, usize, usize, usize, String, MutantKind)> = Vec::new();
        collect_node_mutants(
            lang,
            root,
            &src,
            &target_lines,
            &cfg_test_ranges,
            0,
            &mut raw_specs,
        );

        let mut seen_spans: HashSet<(usize, usize, String)> = HashSet::new();
        for (line_0idx, col, start_byte, end_byte, replacement, kind) in raw_specs {
            if !seen_spans.insert((start_byte, end_byte, replacement.clone())) {
                continue;
            }
            let Some(mutated_source) = apply_byte_replacement(&src, start_byte, end_byte, &replacement) else {
                continue;
            };
            if mutated_source == src {
                continue;
            }
            let Some(mut_tree) = parse_with_deadline(lang, &mutated_source) else {
                continue;
            };
            if mut_tree.root_node().has_error() {
                continue;
            }
            let orig_line = extract_line(&src, line_0idx);
            let mutated_line = extract_line(&mutated_source, line_0idx);
            if orig_line.is_empty() || orig_line == mutated_line {
                continue;
            }
            all_candidates.push(MutantCandidate {
                file: rel_path.clone(),
                lang,
                line_0idx,
                col,
                start_byte,
                end_byte,
                replacement,
                kind,
                orig_line,
                mutated_line,
                mutated_source,
            });
        }
    }

    all_candidates
}

/// Round-robin selection across imported SUT files so mock-theater fallback probes every
/// imported module (e.g., `inventory.py`, `payments.py`, `order_processor.py`) within `max_mutants`.
fn select_top_mutants_balanced(
    candidates: Vec<MutantCandidate>,
    max_mutants: usize,
) -> Vec<MutantCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut by_file: std::collections::BTreeMap<String, Vec<MutantCandidate>> =
        std::collections::BTreeMap::new();
    for c in candidates {
        by_file.entry(c.file.clone()).or_default().push(c);
    }
    let mut queues: Vec<std::collections::VecDeque<MutantCandidate>> = by_file
        .into_values()
        .map(|mut list| {
            list.sort_by(|a, b| {
                a.kind
                    .priority()
                    .cmp(&b.kind.priority())
                    .then_with(|| a.line_0idx.cmp(&b.line_0idx))
                    .then_with(|| a.col.cmp(&b.col))
            });
            let mut used_lines = HashSet::new();
            let mut primary = Vec::new();
            let mut secondary = Vec::new();
            for item in list {
                if used_lines.insert(item.line_0idx) {
                    primary.push(item);
                } else {
                    secondary.push(item);
                }
            }
            primary.extend(secondary);
            std::collections::VecDeque::from(primary)
        })
        .collect();

    let mut selected = Vec::with_capacity(max_mutants);
    while selected.len() < max_mutants {
        let mut progressed = false;
        for q in &mut queues {
            if selected.len() >= max_mutants {
                break;
            }
            if let Some(c) = q.pop_front() {
                selected.push(c);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    selected
}

/// Rank candidates by priority and spread across distinct changed lines before taking secondary mutants.
pub fn select_top_mutants(
    mut candidates: Vec<MutantCandidate>,
    max_mutants: usize,
) -> Vec<MutantCandidate> {
    if max_mutants == 0 || candidates.is_empty() {
        return Vec::new();
    }
    candidates.sort_by(|a, b| {
        a.kind
            .priority()
            .cmp(&b.kind.priority())
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line_0idx.cmp(&b.line_0idx))
            .then_with(|| a.col.cmp(&b.col))
    });

    let mut selected = Vec::with_capacity(max_mutants.min(candidates.len()));
    let mut used_lines: HashSet<(String, usize)> = HashSet::new();
    let mut deferred = Vec::new();

    for cand in candidates {
        if selected.len() >= max_mutants {
            break;
        }
        if used_lines.insert((cand.file.clone(), cand.line_0idx)) {
            selected.push(cand);
        } else {
            deferred.push(cand);
        }
    }

    for cand in deferred {
        if selected.len() >= max_mutants {
            break;
        }
        selected.push(cand);
    }

    selected
}

// ============================================================================
// Smart Test Command Auto-Detection
// ============================================================================

fn binary_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(bin);
        if full.is_file() {
            return true;
        }
    }
    false
}

fn detect_js_test_cmd(repo_root: &Path) -> Option<String> {
    let pkg_path = repo_root.join("package.json");
    if let Ok(raw) = fs::read_to_string(&pkg_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(script) = val
                .get("scripts")
                .and_then(|s| s.get("test"))
                .and_then(|t| t.as_str())
            {
                let trimmed = script.trim();
                if !trimmed.is_empty() && !trimmed.contains("no test specified") {
                    if trimmed == "node --test" {
                        return Some("node --test".to_string());
                    }
                    if binary_on_path("npm") {
                        return Some("npm test".to_string());
                    }
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    if binary_on_path("node") {
        return Some("node --test".to_string());
    }
    None
}

fn detect_python_test_cmd(repo_root: &Path) -> Option<String> {
    let has_pytest_marker = repo_root.join("pytest.ini").is_file()
        || repo_root.join("pytest.toml").is_file()
        || repo_root.join(".pytest.toml").is_file()
        || repo_root.join("conftest.py").is_file()
        || repo_root.join("tests/conftest.py").is_file()
        || fs::read_to_string(repo_root.join("pyproject.toml"))
            .map(|s| s.contains("[tool.pytest"))
            .unwrap_or(false)
        || fs::read_to_string(repo_root.join("setup.cfg"))
            .map(|s| s.contains("[tool:pytest]"))
            .unwrap_or(false)
        || fs::read_to_string(repo_root.join("tox.ini"))
            .map(|s| s.contains("[pytest]"))
            .unwrap_or(false);

    if has_pytest_marker {
        for venv in [".venv/bin/pytest", "venv/bin/pytest"] {
            if repo_root.join(venv).is_file() {
                return Some(format!("{venv} -q"));
            }
        }
        if binary_on_path("pytest") {
            return Some("pytest -q".to_string());
        }
    }

    // Even without explicit pytest.ini, prefer installed pytest if tests/ exists (unittest discover misses bare `def test_*` functions)
    if repo_root.join("tests").is_dir() {
        for venv in [".venv/bin/pytest", "venv/bin/pytest"] {
            if repo_root.join(venv).is_file() {
                return Some(format!("{venv} -q"));
            }
        }
        if binary_on_path("pytest") {
            return Some("pytest -q".to_string());
        }
    }

    for venv_py in [".venv/bin/python", "venv/bin/python"] {
        if repo_root.join(venv_py).is_file() {
            return Some(format!("{venv_py} -m unittest discover"));
        }
    }
    if binary_on_path("python3") {
        Some("python3 -m unittest discover".to_string())
    } else if binary_on_path("python") {
        Some("python -m unittest discover".to_string())
    } else {
        None
    }
}

pub fn auto_detect_test_cmd(repo_root: &Path, candidates: &[MutantCandidate]) -> Option<String> {
    let mut langs: HashSet<Language> = HashSet::new();
    for c in candidates {
        langs.insert(c.lang);
    }

    // Prefer runner matching the language of the mutated production files.
    if langs.contains(&Language::Rust) && repo_root.join("Cargo.toml").is_file() {
        return Some("cargo test".to_string());
    }
    if langs.contains(&Language::Go) && repo_root.join("go.mod").is_file() {
        return Some("go test -count=1 ./...".to_string());
    }
    if langs.contains(&Language::JavaScript)
        || langs.contains(&Language::TypeScript)
        || langs.contains(&Language::Tsx)
    {
        if let Some(cmd) = detect_js_test_cmd(repo_root) {
            return Some(cmd);
        }
    }
    if langs.contains(&Language::Python) {
        if let Some(cmd) = detect_python_test_cmd(repo_root) {
            return Some(cmd);
        }
    }

    // Fallback by project root markers (never fall back to `unittest discover` on non-Python repos!).
    if repo_root.join("Cargo.toml").is_file() {
        return Some("cargo test".to_string());
    }
    if repo_root.join("go.mod").is_file() {
        return Some("go test -count=1 ./...".to_string());
    }
    if repo_root.join("package.json").is_file() {
        if let Some(cmd) = detect_js_test_cmd(repo_root) {
            return Some(cmd);
        }
    }
    if repo_root.join("pyproject.toml").is_file()
        || repo_root.join("pytest.ini").is_file()
        || repo_root.join("setup.cfg").is_file()
        || repo_root.join("tox.ini").is_file()
    {
        return detect_python_test_cmd(repo_root);
    }
    None
}

// ============================================================================
// Safe Subprocess Runner with Process-Group Timeout & Compile-Error Detection
// ============================================================================

fn read_bounded(mut reader: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < MAX_CAPTURE_BYTES {
                    let take = n.min(MAX_CAPTURE_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
                // Keep draining until EOF so verbose test suites never hit SIGPIPE!
            }
            Err(_) => break,
        }
    }
    buf
}

fn looks_like_zero_tests(combined_output: &str) -> bool {
    let low = combined_output.to_ascii_lowercase();
    low.contains("ran 0 tests")
        || low.contains("collected 0 items")
        || low.contains("no tests ran")
        || low.contains("[no test files]")
}

fn is_sensitive_env_key(k: &str) -> bool {
    let up = k.to_ascii_uppercase();
    up.ends_with("_TOKEN")
        || up.ends_with("_SECRET")
        || up.ends_with("_API_KEY")
        || up.ends_with("_PRIVATE_KEY")
        || up.ends_with("_PASSWORD")
        || up.starts_with("AWS_")
        || up.starts_with("OPENAI_")
        || up.starts_with("ANTHROPIC_")
        || up.starts_with("OPENROUTER_")
        || up == "GITHUB_TOKEN"
        || up == "GH_TOKEN"
        || up == "NPM_TOKEN"
        || up == "CARGO_REGISTRY_TOKEN"
}

fn looks_like_compile_error(combined_output: &str) -> bool {
    combined_output.contains("error[E")
        || combined_output.contains("could not compile `")
        || combined_output.contains("SyntaxError:")
        || combined_output.contains("IndentationError:")
        || combined_output.contains("[build failed]")
        || combined_output.contains("error TS")
}

fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGTERM: i32 = 15;
        const SIGKILL: i32 = 9;
        if let Ok(raw_pid) = i32::try_from(pid) {
            if raw_pid > 0 {
                // SAFETY: sending signals to a child process group created via process_group(0).
                unsafe {
                    kill(-raw_pid, SIGTERM);
                }
                thread::sleep(Duration::from_millis(60));
                unsafe {
                    kill(-raw_pid, SIGKILL);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn run_test_command(
    sandbox: &SandboxGuard,
    test_cmd: &str,
    timeout: Duration,
    is_rust_repo: bool,
) -> CmdOutcome {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", test_cmd])
        .current_dir(&sandbox.work_dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONUNBUFFERED", "1")
        .env("CI", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Scrub sensitive credentials/tokens from inherited CI/dev environment before invoking test command.
    for (k, _) in std::env::vars() {
        if is_sensitive_env_key(&k) {
            cmd.env_remove(&k);
        }
    }

    // Ensure Python resolves mutated files inside sandbox ahead of any symlinked .venv editable installs.
    let mut py_paths = vec![sandbox.work_dir.display().to_string()];
    let src_dir = sandbox.work_dir.join("src");
    if src_dir.is_dir() {
        py_paths.push(src_dir.display().to_string());
    }
    if let Ok(existing) = std::env::var("PYTHONPATH") {
        if !existing.is_empty() {
            py_paths.push(existing);
        }
    }
    cmd.env("PYTHONPATH", py_paths.join(":"));

    // Add sandbox `node_modules/.bin` to PATH when present.
    let nm_bin = sandbox.work_dir.join("node_modules/.bin");
    if nm_bin.is_dir() {
        let cur_path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{cur_path}", nm_bin.display()));
    }

    if is_rust_repo {
        cmd.env("CARGO_TARGET_DIR", &sandbox.cargo_target_dir);
    }

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return CmdOutcome {
                kind: CmdResultKind::SpawnFailed,
                detail: format!("failed to spawn test command: {e}"),
            };
        }
    };

    let pid = child.id();
    let stdout_handle = child
        .stdout
        .take()
        .map(|out| thread::spawn(move || read_bounded(out)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| thread::spawn(move || read_bounded(err)));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    kill_process_group(pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if timed_out {
        return CmdOutcome {
            kind: CmdResultKind::TimedOut,
            detail: format!("timed out after {}s", timeout.as_secs().max(1)),
        };
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stdout_bytes),
        String::from_utf8_lossy(&stderr_bytes)
    );

    match exit_status {
        Some(st) if st.success() => CmdOutcome {
            kind: CmdResultKind::Passed,
            detail: combined,
        },
        Some(_) => {
            if looks_like_compile_error(&combined) {
                CmdOutcome {
                    kind: CmdResultKind::CompileError,
                    detail: "mutant caused syntax/compile error".to_string(),
                }
            } else {
                CmdOutcome {
                    kind: CmdResultKind::Failed,
                    detail: String::new(),
                }
            }
        }
        None => CmdOutcome {
            kind: CmdResultKind::SpawnFailed,
            detail: "test process terminated abnormally".to_string(),
        },
    }
}

fn mutant_fingerprint(m: &MutantCandidate) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"MT19:");
    h.update(m.file.as_bytes());
    h.update(b":");
    h.update(m.line_0idx.to_string().as_bytes());
    h.update(b":");
    h.update(m.orig_line.as_bytes());
    h.update(b"->");
    h.update(m.mutated_line.as_bytes());
    h.finalize().to_hex()[..16].to_string()
}

// ============================================================================
// Public Entry Point
// ============================================================================

pub fn run_mutation_verification(
    canonical_root: &Path,
    files: &[ChangedFile],
    cfg: &MocktrapConfig,
    mode: ExecMode,
    opts: &MutationOptions,
) -> MutationOutcome {
    let t0 = Instant::now();
    let mut warnings = Vec::new();
    let mut findings = Vec::new();

    let mut all_candidates = extract_candidates(files, cfg, mode);
    let mut test_only_sut_fallback = false;
    if all_candidates.is_empty() {
        let imported = extract_imported_sut_candidates(canonical_root, files, cfg, mode);
        if !imported.is_empty() {
            all_candidates = imported;
            test_only_sut_fallback = true;
        }
    }
    let candidates_found = all_candidates.len();
    let selected = if test_only_sut_fallback {
        select_top_mutants_balanced(all_candidates, opts.max_mutants)
    } else {
        select_top_mutants(all_candidates, opts.max_mutants)
    };

    if selected.is_empty() {
        return MutationOutcome {
            findings,
            warnings,
            summary: MutationSummary {
                test_cmd: opts.test_cmd.clone(),
                candidates_found: 0,
                mutants_tested: 0,
                killed: 0,
                survived: 0,
                timed_out: 0,
                inconclusive: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                budget_exhausted: false,
                test_only_sut_fallback: false,
                skipped_reason: Some("no_mutable_prod_lines".to_string()),
            },
        };
    }

    let test_cmd = match opts
        .test_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => explicit.to_string(),
        None => match auto_detect_test_cmd(canonical_root, &selected) {
            Some(detected) => detected,
            None => {
                warnings.push(
                    "MUTATE_SKIPPED: could not auto-detect a test command (pass --test-cmd \"...\")."
                        .to_string(),
                );
                return MutationOutcome {
                    findings,
                    warnings,
                    summary: MutationSummary {
                        test_cmd: None,
                        candidates_found,
                        mutants_tested: 0,
                        killed: 0,
                        survived: 0,
                        timed_out: 0,
                        inconclusive: 0,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        budget_exhausted: false,
                        test_only_sut_fallback,
                        skipped_reason: Some("no_test_cmd_detected".to_string()),
                    },
                };
            }
        },
    };

    let sandbox = match SandboxGuard::create(canonical_root, files) {
        Ok(sb) => sb,
        Err(err) => {
            warnings.push(format!("MUTATE_SKIPPED: {err}"));
            return MutationOutcome {
                findings,
                warnings,
                summary: MutationSummary {
                    test_cmd: Some(test_cmd),
                    candidates_found,
                    mutants_tested: 0,
                    killed: 0,
                    survived: 0,
                    timed_out: 0,
                    inconclusive: 0,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    budget_exhausted: false,
                    test_only_sut_fallback,
                    skipped_reason: Some("sandbox_error".to_string()),
                },
            };
        }
    };

    let is_rust_repo = canonical_root.join("Cargo.toml").is_file();
    let total_budget = Duration::from_secs(opts.budget_secs.max(1));
    let per_mutant_cap = Duration::from_secs(opts.per_mutant_timeout_secs.max(1));

    // Step 1: Baseline run on unmodified code in sandbox.
    // Give baseline up to max(per_mutant_cap, total_budget) so cold compilation (e.g. Cargo) succeeds.
    let baseline_timeout = total_budget.max(per_mutant_cap);
    let baseline = run_test_command(&sandbox, &test_cmd, baseline_timeout, is_rust_repo);
    if baseline.kind != CmdResultKind::Passed || looks_like_zero_tests(&baseline.detail) {
        let reason = if baseline.kind == CmdResultKind::Passed {
            "zero_tests_executed"
        } else if baseline.kind == CmdResultKind::TimedOut {
            "baseline_timeout"
        } else {
            "baseline_failed"
        };
        warnings.push(format!(
            "MUTATE_SKIPPED: {reason} (test command `{test_cmd}` did not execute passing tests on unmodified code; no MT19 emitted)."
        ));
        return MutationOutcome {
            findings,
            warnings,
            summary: MutationSummary {
                test_cmd: Some(test_cmd),
                candidates_found,
                mutants_tested: 0,
                killed: 0,
                survived: 0,
                timed_out: 0,
                inconclusive: 0,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                budget_exhausted: false,
                test_only_sut_fallback,
                skipped_reason: Some(reason.to_string()),
            },
        };
    }

    let canonical_work = fs::canonicalize(&sandbox.work_dir).unwrap_or_else(|_| sandbox.work_dir.clone());
    // Cache original bytes per mutated file for instant, lossless restoration between mutants.
    let mut orig_file_bytes: HashMap<String, Vec<u8>> = HashMap::new();
    for m in &selected {
        if !orig_file_bytes.contains_key(&m.file) {
            if let Ok(bytes) = fs::read(sandbox.work_dir.join(&m.file)) {
                orig_file_bytes.insert(m.file.clone(), bytes);
            }
        }
    }

    let mut mutants_tested = 0usize;
    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut timed_out = 0usize;
    let mut inconclusive = 0usize;
    let mut budget_exhausted = false;
    let mut mtime_step = 1u64;

    // Step 2: Run each selected mutant in isolation inside the sandbox.
    let mut survived_lines: HashSet<(String, usize)> = HashSet::new();
    let mutant_phase_start = Instant::now();
    for m in &selected {
        if survived_lines.contains(&(m.file.clone(), m.line_0idx)) {
            continue;
        }
        let elapsed = mutant_phase_start.elapsed();
        if elapsed >= total_budget {
            budget_exhausted = true;
            break;
        }
        let remaining = total_budget.saturating_sub(elapsed);
        let timeout = per_mutant_cap.min(remaining).max(Duration::from_secs(1));

        let target_path = sandbox.work_dir.join(&m.file);
        if write_sandbox_file_safe(&canonical_work, &target_path, &m.mutated_source, Some(mtime_step)).is_err() {
            inconclusive += 1;
            continue;
        }
        mtime_step += 1;

        let outcome = run_test_command(&sandbox, &test_cmd, timeout, is_rust_repo);

        // Always restore original file bytes immediately after running this mutant.
        if let Some(orig) = orig_file_bytes.get(&m.file) {
            let _ = write_sandbox_file_safe(&canonical_work, &target_path, orig, Some(mtime_step));
            mtime_step += 1;
        }

        mutants_tested += 1;
        match outcome.kind {
            CmdResultKind::Passed => {
                survived += 1;
                survived_lines.insert((m.file.clone(), m.line_0idx));
                findings.push(Finding {
                    rule: RuleId::MT19,
                    slug: RuleId::MT19.slug().to_string(),
                    severity: Severity::Error,
                    file: m.file.clone(),
                    line: m.line_0idx + 1,
                    message: format!(
                        "Survived mutant ({}): even when we broke `{}` to `{}`, your tests still passed!",
                        m.kind.label(),
                        m.orig_line,
                        m.mutated_line
                    ),
                    fix: format!(
                        "Add a real behavioral test exercising `{}:{}` (without mocking away the logic under test) so breaking `{}` -> `{}` fails `{}`.",
                        m.file,
                        m.line_0idx + 1,
                        m.orig_line,
                        m.mutated_line,
                        test_cmd
                    ),
                    hunk_fingerprint: mutant_fingerprint(m),
                    escalated: false,
                    unit_id: None,
                });
            }
            CmdResultKind::Failed => {
                killed += 1;
            }
            CmdResultKind::TimedOut => {
                timed_out += 1;
                findings.push(Finding {
                    rule: RuleId::MT19,
                    slug: RuleId::MT19.slug().to_string(),
                    severity: Severity::Warning,
                    file: m.file.clone(),
                    line: m.line_0idx + 1,
                    message: format!(
                        "Inconclusive mutant ({}): `{}` when mutating `{}` to `{}`",
                        m.kind.label(),
                        outcome.detail,
                        m.orig_line,
                        m.mutated_line
                    ),
                    fix: format!(
                        "Verify `{}:{}` has fast, deterministic test coverage (or pass a targeted `--test-cmd`).",
                        m.file,
                        m.line_0idx + 1
                    ),
                    hunk_fingerprint: mutant_fingerprint(m),
                    escalated: false,
                    unit_id: None,
                });
            }
            CmdResultKind::CompileError | CmdResultKind::SpawnFailed => {
                inconclusive += 1;
            }
        }
    }

    // Fix F (FP-3): Calibrate MT19 severity against equivalent mutants, excluding inconclusive compile errors.
    let valid_tested = killed + survived + timed_out;
    if valid_tested > 0 && survived > 0 {
        let survived_is_blocking = killed == 0
            || killed * 2 < valid_tested
            || (test_only_sut_fallback && survived >= 2)
            || (survived >= 2 && killed * 5 <= valid_tested * 3);
        if !survived_is_blocking {
            for f in &mut findings {
                if f.rule == RuleId::MT19 && f.severity == Severity::Error {
                    f.severity = Severity::Warning;
                }
            }
        }
    }

    MutationOutcome {
        findings,
        warnings,
        summary: MutationSummary {
            test_cmd: Some(test_cmd),
            candidates_found,
            mutants_tested,
            killed,
            survived,
            timed_out,
            inconclusive,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            budget_exhausted,
            test_only_sut_fallback,
            skipped_reason: None,
        },
    }
}
