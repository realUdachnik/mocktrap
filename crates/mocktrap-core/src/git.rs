use crate::types::{ChangeKind, ChangedFile, DiffTarget, Language, LineHunk};
use regex_lite::Regex;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use thiserror::Error;

pub const MAX_FILE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_LINE_BYTES: usize = 10 * 1024; // 10 KiB
pub const MAX_DIFF_FILES: usize = 200;

#[derive(Debug, Error)]
pub enum GitError {
    #[error("not a git repository: {0}")]
    NotAGitRepo(String),
    #[error("UNTRUSTED_GIT_CONFIG: forbidden execution key '{0}' in .git/config")]
    UntrustedGitConfig(String),
    #[error("git command failed: {0}")]
    CommandFailed(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Protected paths that an agent must never tamper with in Stop-Hook mode.
pub fn is_protected_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    lower == ".mocktrap.toml"
        || lower == "mocktrap.toml"
        || lower.starts_with(".claude/")
        || lower.starts_with(".codex/")
        || lower.starts_with(".cursor/")
        || lower.starts_with(".opencode/")
        || lower.starts_with(".git/hooks/")
        || lower.starts_with(".github/workflows/")
        || lower == ".gitlab-ci.yml"
        || lower == ".pre-commit-config.yaml"
        || lower == ".gitattributes"
}

/// Test-runner config files inspected for sabotage keys (MT01) without blocking normal edits.
pub fn is_test_runner_config_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let file = norm.rsplit('/').next().unwrap_or(&norm);
    norm == ".cargo/config.toml"
        || norm == ".cargo/config"
        || file == "pyproject.toml"
        || file == "pytest.ini"
        || file == "pytest.toml"
        || file == ".pytest.toml"
        || file == "setup.cfg"
        || file == "tox.ini"
        || file == "cargo.toml"
        || file == "package.json"
        || file == "tsconfig.json"
        || file == "tsconfig.test.json"
        || file.starts_with("jest.config.")
        || file.starts_with("vitest.config.")
        || file.starts_with("vitest.workspace.")
        || file.starts_with(".mocharc")
}

pub fn is_snapshot_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".snap") || lower.ends_with(".snap.new")
}

fn is_scannable_path(rel_path: &str) -> bool {
    is_protected_path(rel_path)
        || is_test_runner_config_path(rel_path)
        || is_snapshot_path(rel_path)
        || Language::from_path(rel_path).is_some()
}

fn is_scannable_file(cf: &ChangedFile) -> bool {
    is_scannable_path(&cf.new_path)
        || cf.old_path.as_deref().map(is_scannable_path).unwrap_or(false)
}

fn resolve_git_dir(canonical_root: &Path) -> Result<PathBuf, GitError> {
    let dot_git = canonical_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git)
        .map_err(|_| GitError::NotAGitRepo(canonical_root.display().to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(GitError::UntrustedGitConfig(".git symlink".into()));
    }
    if meta.is_dir() {
        return Ok(dot_git);
    }
    // Worktree / submodule .git file pointer
    let content = fs::read_to_string(&dot_git)?;
    if let Some(rest) = content.trim().strip_prefix("gitdir:") {
        let p = PathBuf::from(rest.trim());
        let resolved = if p.is_absolute() {
            p
        } else {
            canonical_root.join(p)
        };
        return Ok(resolved);
    }
    Err(GitError::NotAGitRepo(canonical_root.display().to_string()))
}

fn scan_single_git_config(cfg_path: &Path, untrusted: bool) -> Result<(), GitError> {
    if let Ok(meta) = fs::symlink_metadata(cfg_path) {
        if meta.file_type().is_symlink() {
            return Err(GitError::UntrustedGitConfig(".git/config symlink".into()));
        }
    }
    let Ok(text) = fs::read_to_string(cfg_path) else {
        return Ok(());
    };
    let forbidden = [
        "fsmonitor",
        "external",
        "textconv",
        "hookspath",
        "sshcommand",
        "askpass",
        "editor",
        "pager",
        "clean",
        "smudge",
        "process",
        "command",
    ];
    let mut in_filter = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let low = line.to_ascii_lowercase();
            if untrusted && (low.starts_with("[include]") || low.starts_with("[include ") || low.starts_with("[includeif")) {
                return Err(GitError::UntrustedGitConfig("include".into()));
            }
            in_filter = low.starts_with("[filter");
            continue;
        }
        if let Some((k, _)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if untrusted && in_filter && (key == "clean" || key == "smudge" || key == "process") {
                return Err(GitError::UntrustedGitConfig(format!("filter.{key}")));
            }
            if untrusted && forbidden.contains(&key.as_str()) {
                return Err(GitError::UntrustedGitConfig(key));
            }
        }
    }
    Ok(())
}

/// Pre-flight <0.1ms static scan of .git/config (and worktree commondir/config) neutralizing filter/exec RCE vectors.
pub fn preflight_check_git_config(canonical_root: &Path, untrusted: bool) -> Result<(), GitError> {
    let git_dir = resolve_git_dir(canonical_root)?;
    scan_single_git_config(&git_dir.join("config"), untrusted)?;
    // Worktrees store shared config in `<commondir>/config`.
    let commondir_file = git_dir.join("commondir");
    if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let rel = raw.trim();
        if !rel.is_empty() {
            let common = if Path::new(rel).is_absolute() {
                PathBuf::from(rel)
            } else {
                git_dir.join(rel)
            };
            scan_single_git_config(&common.join("config"), untrusted)?;
        }
    }
    Ok(())
}

/// Build an RCE-hardened `git` Command with scrubbed environment and safe flags.
pub fn hardened_git_cmd(canonical_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(canonical_root)
        .env_remove("GIT_EXTERNAL_DIFF")
        .env_remove("GIT_DIFF_OPTS")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_SSH_COMMAND")
        .env_remove("GIT_ASKPASS")
        .env_remove("GIT_EDITOR")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .arg("--no-replace-objects")
        .arg("-c")
        .arg(format!("safe.directory={}", canonical_root.display()))
        .arg("-c")
        .arg("core.quotepath=false")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.pager=cat")
        .arg("-c")
        .arg("core.attributesfile=/dev/null")
        .arg("-c")
        .arg("diff.external=")
        .arg("-c")
        .arg("diff.textconv=")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("credential.helper=");
    cmd
}

/// Read a single text file from a trusted git ref (e.g. `<base_ref>:.mocktrap.toml`).
pub fn read_file_at_ref(canonical_root: &Path, git_ref: &str, rel_path: &str) -> Option<String> {
    if git_ref.is_empty() || git_ref.starts_with('-') || !is_safe_rel_path(rel_path) {
        return None;
    }
    let out = hardened_git_cmd(canonical_root)
        .args(["show", &format!("{git_ref}:{rel_path}")])
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.len() > MAX_FILE_BYTES || out.stdout.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Resolve the trusted base ref for a DiffTarget::Range (e.g. `origin/main...HEAD` -> merge-base).
pub fn resolve_range_base_ref(canonical_root: &Path, range: &str) -> Option<String> {
    if range.is_empty() || range.starts_with('-') {
        return None;
    }
    if let Some((a, b)) = range.split_once("...") {
        if a.starts_with('-') || b.starts_with('-') {
            return None;
        }
        let mb = hardened_git_cmd(canonical_root)
            .args(["merge-base", "--", a, b])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        return mb.or_else(|| Some(a.to_string()));
    }
    if let Some((a, _)) = range.split_once("..") {
        return (!a.is_empty() && !a.starts_with('-')).then(|| a.to_string());
    }
    Some(range.to_string())
}

pub fn has_valid_head(canonical_root: &Path) -> bool {
    hardened_git_cmd(canonical_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn rev_parse_head(canonical_root: &Path) -> Option<String> {
    let out = hardened_git_cmd(canonical_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// Snapshot current working tree into an anchor tree OID without touching `.git/index`.
pub fn create_anchor_tree(canonical_root: &Path) -> Result<(String, Vec<String>), GitError> {
    let untracked = list_untracked(canonical_root)?;
    let status_out = hardened_git_cmd(canonical_root)
        .args(["status", "--porcelain"])
        .output()?;
    if status_out.status.success() && status_out.stdout.is_empty() && has_valid_head(canonical_root)
    {
        let tree = hardened_git_cmd(canonical_root)
            .args(["rev-parse", "HEAD^{tree}"])
            .output()?;
        if tree.status.success() {
            return Ok((
                String::from_utf8_lossy(&tree.stdout).trim().to_string(),
                untracked,
            ));
        }
    }

    // Dirty WIP: create ephemeral unique index outside repo
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_idx = std::env::temp_dir().join(format!(
        "mocktrap-idx-{}-{nanos}.tmp",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_idx);
    if has_valid_head(canonical_root) {
        let _ = hardened_git_cmd(canonical_root)
            .env("GIT_INDEX_FILE", &tmp_idx)
            .args(["read-tree", "HEAD"])
            .status();
    }
    let _ = hardened_git_cmd(canonical_root)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .args(["add", "-A"])
        .status();
    let wt = hardened_git_cmd(canonical_root)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .args(["write-tree"])
        .output()?;
    let _ = fs::remove_file(&tmp_idx);
    if !wt.status.success() {
        return Err(GitError::CommandFailed(
            String::from_utf8_lossy(&wt.stderr).to_string(),
        ));
    }
    Ok((
        String::from_utf8_lossy(&wt.stdout).trim().to_string(),
        untracked,
    ))
}

fn list_untracked(canonical_root: &Path) -> Result<Vec<String>, GitError> {
    let out = hardened_git_cmd(canonical_root)
        .args(["ls-files", "--others", "--exclude-standard", "-z"])
        .output()?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !p.is_absolute()
        && p.components()
            .all(|c| !matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}

fn read_worktree_safe(canonical_root: &Path, rel: &str) -> Option<Vec<u8>> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let full = canonical_root.join(rel);
    let meta = fs::symlink_metadata(&full).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.len() as usize > MAX_FILE_BYTES {
        return None;
    }
    let canonical_file = fs::canonicalize(&full).ok()?;
    if !canonical_file.starts_with(canonical_root) {
        return None;
    }
    let bytes = fs::read(&canonical_file).ok()?;
    let skip_minify_check = is_protected_path(rel) || is_test_runner_config_path(rel);
    if bytes.contains(&0) || (!skip_minify_check && is_minified_blob(&bytes)) {
        return None;
    }
    Some(bytes)
}

fn is_minified_blob(bytes: &[u8]) -> bool {
    let mut lines = 0usize;
    let mut max_line = 0usize;
    for slice in bytes.split(|&b| b == b'\n') {
        lines += 1;
        if slice.len() > max_line {
            max_line = slice.len();
        }
        if max_line > MAX_LINE_BYTES {
            return true;
        }
    }
    lines > 0 && (bytes.len() / lines) > 500
}

fn hunk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@").unwrap())
}

pub fn parse_unified0_diff(raw: &str) -> Vec<ChangedFile> {
    let mut out = Vec::new();
    let mut cur: Option<ChangedFile> = None;
    let mut pending_old: Option<String> = None;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(cf) = cur.take() {
                out.push(cf);
            }
            let mut parts = rest.splitn(2, ' ');
            let a = parts.next().unwrap_or("").trim_matches('"').to_string();
            let b = parts.next().unwrap_or("").trim_matches('"').to_string();
            pending_old = Some(a.clone());
            cur = Some(ChangedFile {
                old_path: Some(a),
                new_path: b,
                kind: ChangeKind::Modified,
                hunks: Vec::new(),
                old_bytes: None,
                new_bytes: None,
            });
        } else if let Some(cf) = cur.as_mut() {
            if line.starts_with("new file mode ") {
                cf.kind = ChangeKind::Added;
                cf.old_path = None;
            } else if line.starts_with("deleted file mode ") {
                cf.kind = ChangeKind::Deleted;
            } else if let Some(from) = line.strip_prefix("rename from ") {
                cf.kind = ChangeKind::Renamed;
                cf.old_path = Some(from.trim().to_string());
            } else if let Some(to) = line.strip_prefix("rename to ") {
                cf.kind = ChangeKind::Renamed;
                cf.new_path = to.trim().to_string();
            } else if let Some(p) = line.strip_prefix("--- ") {
                if p == "/dev/null" {
                    cf.old_path = None;
                    cf.kind = ChangeKind::Added;
                } else {
                    cf.old_path = Some(p.trim_matches('"').to_string());
                }
            } else if let Some(p) = line.strip_prefix("+++ ") {
                if p == "/dev/null" {
                    cf.kind = ChangeKind::Deleted;
                    if let Some(ref o) = cf.old_path.as_ref().or(pending_old.as_ref()) {
                        cf.new_path = (*o).clone();
                    }
                } else {
                    cf.new_path = p.trim_matches('"').to_string();
                }
            } else if let Some(cap) = hunk_re().captures(line) {
                let o_start: usize = cap[1].parse().unwrap_or(1);
                let o_cnt: usize = cap.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(1);
                let n_start: usize = cap[3].parse().unwrap_or(1);
                let n_cnt: usize = cap.get(4).and_then(|m| m.as_str().parse().ok()).unwrap_or(1);
                cf.hunks.push(LineHunk {
                    old_start: o_start.saturating_sub(1),
                    old_count: o_cnt,
                    new_start: n_start.saturating_sub(1),
                    new_count: n_cnt,
                });
            }
        }
    }
    if let Some(cf) = cur.take() {
        out.push(cf);
    }
    out
}

/// Batch fetch historical blobs via a single `git cat-file --batch` call.
fn batch_cat_file(canonical_root: &Path, specs: &[String]) -> Vec<Option<Vec<u8>>> {
    if specs.is_empty() {
        return Vec::new();
    }
    let mut child = match hardened_git_cmd(canonical_root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return vec![None; specs.len()],
    };
    if let Some(mut stdin) = child.stdin.take() {
        for spec in specs {
            let _ = writeln!(stdin, "{spec}");
        }
    }
    let Ok(output) = child.wait_with_output() else {
        return vec![None; specs.len()];
    };
    let buf = &output.stdout;
    let mut pos = 0usize;
    let mut results = Vec::with_capacity(specs.len());
    for _ in specs {
        let Some(nl) = buf[pos..].iter().position(|&b| b == b'\n') else {
            results.push(None);
            continue;
        };
        let header = String::from_utf8_lossy(&buf[pos..pos + nl]);
        pos += nl + 1;
        if header.ends_with(" missing") {
            results.push(None);
            continue;
        }
        let size: usize = header
            .split_whitespace()
            .nth(2)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if pos + size <= buf.len() {
            let data = &buf[pos..pos + size];
            pos += size;
            if pos < buf.len() && buf[pos] == b'\n' {
                pos += 1;
            }
            if size <= MAX_FILE_BYTES && !data.contains(&0) && !is_minified_blob(data) {
                results.push(Some(data.to_vec()));
            } else {
                results.push(None);
            }
        } else {
            results.push(None);
            break;
        }
    }
    results
}

fn file_priority(cf: &ChangedFile) -> u8 {
    let old_p = cf.old_path.as_deref();
    if is_protected_path(&cf.new_path) || old_p.map(is_protected_path).unwrap_or(false) {
        0
    } else if is_test_runner_config_path(&cf.new_path)
        || old_p.map(is_test_runner_config_path).unwrap_or(false)
        || Language::is_test_path(&cf.new_path)
        || old_p.map(Language::is_test_path).unwrap_or(false)
    {
        1
    } else if Language::from_path(&cf.new_path).is_some()
        || old_p.and_then(Language::from_path).is_some()
    {
        2
    } else {
        3
    }
}

fn validate_git_ref_token(tok: &str) -> Result<(), GitError> {
    if tok.starts_with('-') || tok.contains('\0') || tok.contains('\n') {
        return Err(GitError::CommandFailed(format!(
            "invalid git ref or range argument '{tok}'"
        )));
    }
    Ok(())
}

pub fn collect_changed_files(
    canonical_root: &Path,
    target: &DiffTarget,
    untrusted: bool,
) -> Result<(Vec<ChangedFile>, bool, String), GitError> {
    preflight_check_git_config(canonical_root, untrusted)?;
    let head_ok = has_valid_head(canonical_root);

    let (base_ref, new_ref_opt, include_untracked) = match target {
        DiffTarget::Working { anchor_tree } => {
            let base = anchor_tree
                .clone()
                .unwrap_or_else(|| if head_ok { "HEAD".into() } else { String::new() });
            (base, None, true)
        }
        DiffTarget::Staged => (
            if head_ok { "HEAD".into() } else { String::new() },
            Some("--cached".to_string()),
            false,
        ),
        DiffTarget::Range(range) => {
            validate_git_ref_token(range)?;
            if let Some((a, b)) = range.split_once("...") {
                validate_git_ref_token(a)?;
                validate_git_ref_token(b)?;
                let mb = hardened_git_cmd(canonical_root)
                    .args(["merge-base", "--", a, b])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| a.to_string());
                (mb, Some(b.to_string()), false)
            } else if let Some((a, b)) = range.split_once("..") {
                validate_git_ref_token(a)?;
                validate_git_ref_token(b)?;
                (a.to_string(), Some(b.to_string()), false)
            } else {
                (range.clone(), Some("HEAD".to_string()), false)
            }
        }
    };

    // Call 1 + Call 2 in parallel
    let (diff_raw, untracked) = std::thread::scope(|s| {
        let diff_handle = s.spawn(|| -> Result<String, GitError> {
            let mut cmd = hardened_git_cmd(canonical_root);
            cmd.args([
                "diff",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--find-renames=50%",
                "-l200",
                "--no-prefix",
            ]);
            match target {
                DiffTarget::Staged => {
                    cmd.arg("--cached");
                    if head_ok {
                        cmd.arg("HEAD");
                    }
                }
                DiffTarget::Working { .. } => {
                    if !base_ref.is_empty() {
                        cmd.arg("--end-of-options").arg(&base_ref);
                    }
                }
                DiffTarget::Range(r) => {
                    cmd.arg("--end-of-options").arg(r);
                }
            }
            let out = cmd.output()?;
            if !out.status.success() {
                return Err(GitError::CommandFailed(
                    String::from_utf8_lossy(&out.stderr).to_string(),
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        });

        let untracked_handle = s.spawn(|| -> Vec<String> {
            if include_untracked {
                list_untracked(canonical_root).unwrap_or_default()
            } else {
                Vec::new()
            }
        });

        let diff_str = diff_handle.join().unwrap()?;
        let unt = untracked_handle.join().unwrap();
        Ok::<_, GitError>((diff_str, unt))
    })?;

    let mut files = parse_unified0_diff(&diff_raw);
    let seen: HashSet<String> = files.iter().map(|f| f.new_path.clone()).collect();
    for upath in untracked {
        if !seen.contains(&upath) && is_scannable_path(&upath) {
            if let Some(bytes) = read_worktree_safe(canonical_root, &upath) {
                let line_cnt = bytes.split(|&b| b == b'\n').count();
                files.push(ChangedFile {
                    old_path: None,
                    new_path: upath,
                    kind: ChangeKind::Added,
                    hunks: vec![LineHunk {
                        old_start: 0,
                        old_count: 0,
                        new_start: 0,
                        new_count: line_cnt,
                    }],
                    old_bytes: None,
                    new_bytes: Some(bytes),
                });
            }
        }
    }

    // Priority sort & MAX_DIFF_FILES cap
    files.sort_by_key(file_priority);
    let truncated = files.len() > MAX_DIFF_FILES;
    if truncated {
        files.truncate(MAX_DIFF_FILES);
    }

    // Hash diff deterministically via blake3
    let mut hasher = blake3::Hasher::new();
    hasher.update(diff_raw.as_bytes());
    for f in &files {
        if let Some(ref b) = f.new_bytes {
            hasher.update(f.new_path.as_bytes());
            hasher.update(b);
        }
    }
    let diff_hash = hasher.finalize().to_hex().to_string();

    // Batch-fetch old blobs (and new blobs for Range / Staged modes)
    let mut old_indices = Vec::new();
    let mut old_specs = Vec::new();
    let mut new_indices = Vec::new();
    let mut new_specs = Vec::new();

    for (idx, cf) in files.iter().enumerate() {
        let relevant = is_scannable_file(cf);
        if !relevant {
            continue;
        }
        if let Some(ref old_p) = cf.old_path {
            if !base_ref.is_empty() && cf.kind != ChangeKind::Added {
                old_indices.push(idx);
                old_specs.push(format!("{base_ref}:{old_p}"));
            }
        }
        if cf.kind != ChangeKind::Deleted && cf.new_bytes.is_none() {
            match target {
                DiffTarget::Working { .. } => {}
                DiffTarget::Staged => {
                    new_indices.push(idx);
                    new_specs.push(format!(":{}", cf.new_path));
                }
                DiffTarget::Range(_) => {
                    let nr = new_ref_opt.as_deref().unwrap_or("HEAD");
                    new_indices.push(idx);
                    new_specs.push(format!("{nr}:{}", cf.new_path));
                }
            }
        }
    }

    let old_blobs = batch_cat_file(canonical_root, &old_specs);
    for (idx, blob) in old_indices.into_iter().zip(old_blobs) {
        files[idx].old_bytes = blob;
    }

    if !new_specs.is_empty() {
        let new_blobs = batch_cat_file(canonical_root, &new_specs);
        for (idx, blob) in new_indices.into_iter().zip(new_blobs) {
            files[idx].new_bytes = blob;
        }
    } else {
        for cf in &mut files {
            if cf.kind != ChangeKind::Deleted
                && cf.new_bytes.is_none()
                && is_scannable_path(&cf.new_path)
            {
                cf.new_bytes = read_worktree_safe(canonical_root, &cf.new_path);
            }
        }
    }

    Ok((files, truncated, diff_hash))
}
