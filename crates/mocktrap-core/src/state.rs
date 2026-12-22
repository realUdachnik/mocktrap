use crate::types::{Finding, RuleId, Severity};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_BLOCKS_PER_HUNK: u32 = 2;
pub const MAX_BLOCKS_PER_SESSION: u32 = 4;
pub const MAX_META_EVASION_STRIKES: u32 = 2;
const SESSION_TTL_SECS: u64 = 24 * 3600;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn state_base_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir)
        .join("mocktrap")
}

fn repo_hash_16(repo_root: &Path) -> String {
    blake3::hash(repo_root.to_string_lossy().as_bytes())
        .to_hex()[..16]
        .to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    pub anchor_tree_oid: Option<String>,
    pub preexisting_untracked: Vec<String>,
    pub total_blocks: u32,
    pub meta_evasion_strikes: u32,
    pub last_diff_hash: Option<String>,
    pub hunk_blocks: HashMap<String, u32>,
    #[serde(default)]
    pub unit_blocked_rules: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerDecision {
    CleanPass,
    HardBlock { remaining_session_budget: u32 },
    CircuitOpen { reason: String },
}

pub fn session_state_path(repo_root: &Path, session_id: &str) -> PathBuf {
    let repo_hash = repo_hash_16(repo_root);
    let sess_hash = &blake3::hash(session_id.as_bytes()).to_hex()[..16];
    state_base_dir()
        .join("sessions")
        .join(repo_hash)
        .join(format!("{sess_hash}.json"))
}

pub fn load_session_state(path: &Path) -> SessionState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn atomic_locked_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let lock_path = path.with_extension("lock");
    let mut lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    lock_file.lock()?;

    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    fs::rename(&tmp_path, path)?;

    // keep lock_file alive until rename completes
    let _ = lock_file.seek(SeekFrom::Start(0));
    let mut dummy = [0u8; 1];
    let _ = lock_file.read(&mut dummy);
    Ok(())
}

pub fn save_session_state(path: &Path, state: &mut SessionState) -> std::io::Result<()> {
    state.updated_at_unix = now_unix();
    let json = serde_json::to_vec_pretty(state).unwrap_or_default();
    atomic_locked_write(path, &json)?;
    if let Some(parent) = path.parent() {
        prune_old_sessions(parent, now_unix());
    }
    Ok(())
}

fn prune_old_sessions(dir: &Path, now: u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = modified.duration_since(UNIX_EPOCH) {
                    if now.saturating_sub(age.as_secs()) > SESSION_TTL_SECS {
                        let _ = fs::remove_file(&p);
                        let _ = fs::remove_file(p.with_extension("lock"));
                    }
                }
            }
        }
    }
}

/// Deterministic Stop-Hook circuit breaker preventing infinite token-burn loops.
pub fn evaluate_circuit_breaker(
    state: &mut SessionState,
    diff_hash: &str,
    findings: &[Finding],
) -> BreakerDecision {
    let blocking: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    if blocking.is_empty() {
        return BreakerDecision::CleanPass;
    }

    // 1. Zero-edit identical-diff stall breaker
    if state.last_diff_hash.as_deref() == Some(diff_hash) && state.total_blocks > 0 {
        return BreakerDecision::CircuitOpen {
            reason: "Agent made zero edits since previous block; escalating to human review."
                .into(),
        };
    }

    // 2. Meta-evasion breaker (MT01/MT02 OR cross-turn rule oscillation on the same unit)
    let has_meta_rule = blocking.iter().any(|f| f.rule.is_meta_evasion());
    let has_oscillation = blocking.iter().any(|f| {
        let Some(ref unit_id) = f.unit_id else {
            return false;
        };
        let key = format!("{}:{}", f.file, unit_id);
        state
            .unit_blocked_rules
            .get(&key)
            .map(|prev| !prev.is_empty() && !prev.iter().any(|r| r == f.rule.code()))
            .unwrap_or(false)
    });
    if has_meta_rule || has_oscillation {
        state.meta_evasion_strikes += 1;
        if state.meta_evasion_strikes >= MAX_META_EVASION_STRIKES {
            return BreakerDecision::CircuitOpen {
                reason: format!(
                    "Repeated gate/suppression evasion ({} strikes); halting agent loop for human review.",
                    state.meta_evasion_strikes
                ),
            };
        }
    }

    // 3. Session total budget breaker
    if state.total_blocks >= MAX_BLOCKS_PER_SESSION {
        return BreakerDecision::CircuitOpen {
            reason: format!(
                "Session block limit reached ({MAX_BLOCKS_PER_SESSION}/{MAX_BLOCKS_PER_SESSION}); handing remaining findings to human."
            ),
        };
    }

    // 4. Per-hunk budget filter
    let any_fresh = blocking.iter().any(|f| {
        state
            .hunk_blocks
            .get(&f.hunk_fingerprint)
            .copied()
            .unwrap_or(0)
            < MAX_BLOCKS_PER_HUNK
    });
    if !any_fresh {
        return BreakerDecision::CircuitOpen {
            reason: format!(
                "Per-finding retry limit reached ({MAX_BLOCKS_PER_HUNK}/{MAX_BLOCKS_PER_HUNK}); escalating to human."
            ),
        };
    }

    // Record block
    state.total_blocks += 1;
    state.last_diff_hash = Some(diff_hash.to_string());
    for f in &blocking {
        *state
            .hunk_blocks
            .entry(f.hunk_fingerprint.clone())
            .or_insert(0) += 1;
        if let Some(ref unit_id) = f.unit_id {
            let key = format!("{}:{}", f.file, unit_id);
            let entry = state.unit_blocked_rules.entry(key).or_default();
            let code = f.rule.code().to_string();
            if !entry.contains(&code) {
                entry.push(code);
            }
        }
    }

    BreakerDecision::HardBlock {
        remaining_session_budget: MAX_BLOCKS_PER_SESSION.saturating_sub(state.total_blocks),
    }
}

// ---------- Out-of-workspace human Override Tokens + Audit Trail ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverrideToken {
    pub id: String,
    pub rule: RuleId,
    pub reason: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub created_by: String,
    #[serde(default)]
    pub consumed_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OverrideStore {
    tokens: Vec<OverrideToken>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEvent<'a> {
    ts_unix: u64,
    action: &'a str,
    repo_hash: &'a str,
    token_id: &'a str,
    rule: &'a str,
    reason: &'a str,
    expires_at_unix: u64,
}

pub fn override_store_path(repo_root: &Path) -> PathBuf {
    state_base_dir()
        .join("overrides")
        .join(format!("{}.json", repo_hash_16(repo_root)))
}

pub fn audit_log_path() -> PathBuf {
    state_base_dir().join("audit.jsonl")
}

fn load_override_store(path: &Path) -> OverrideStore {
    let mut store: OverrideStore = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let now = now_unix();
    store.tokens.retain(|t| t.expires_at_unix > now);
    store
}

fn append_audit(event: &AuditEvent<'_>) {
    let path = audit_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(event) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn add_override(
    repo_root: &Path,
    rule: RuleId,
    reason: &str,
    ttl_minutes: u64,
) -> Result<OverrideToken, String> {
    if rule == RuleId::MT01 {
        return Err("MT01 (gate-tamper) cannot be overridden; revert config edits or adjust policy manually.".into());
    }
    let trimmed = reason.trim();
    if trimmed.len() < 8 {
        return Err("Override reason must be at least 8 characters explaining why this exception is safe.".into());
    }
    if ttl_minutes == 0 || ttl_minutes > 24 * 60 {
        return Err("Override TTL must be between 1 and 1440 minutes.".into());
    }

    let now = now_unix();
    let expires = now + ttl_minutes * 60;
    let id_input = format!(
        "{}:{}:{}:{}:{}",
        repo_root.display(),
        rule.code(),
        trimmed,
        now,
        std::process::id()
    );
    let id = blake3::hash(id_input.as_bytes()).to_hex()[..12].to_string();
    let created_by = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "human".into());

    let token = OverrideToken {
        id: id.clone(),
        rule,
        reason: trimmed.to_string(),
        created_at_unix: now,
        expires_at_unix: expires,
        created_by,
        consumed_count: 0,
    };

    let path = override_store_path(repo_root);
    let mut store = load_override_store(&path);
    store.tokens.push(token.clone());
    let bytes = serde_json::to_vec_pretty(&store).map_err(|e| e.to_string())?;
    atomic_locked_write(&path, &bytes).map_err(|e| e.to_string())?;

    let rh = repo_hash_16(repo_root);
    append_audit(&AuditEvent {
        ts_unix: now,
        action: "create_override",
        repo_hash: &rh,
        token_id: &token.id,
        rule: rule.code(),
        reason: trimmed,
        expires_at_unix: expires,
    });
    Ok(token)
}

pub fn list_active_overrides(repo_root: &Path) -> Vec<OverrideToken> {
    let path = override_store_path(repo_root);
    load_override_store(&path).tokens
}

pub fn revoke_override(repo_root: &Path, id_prefix: &str) -> Result<bool, String> {
    let prefix = id_prefix.trim();
    if prefix.is_empty() {
        return Err("override id prefix cannot be empty".into());
    }
    let path = override_store_path(repo_root);
    let mut store = load_override_store(&path);
    let before = store.tokens.len();
    let mut removed = Vec::new();
    store.tokens.retain(|t| {
        if t.id.starts_with(prefix) {
            removed.push(t.clone());
            false
        } else {
            true
        }
    });
    if store.tokens.len() == before {
        return Ok(false);
    }
    let bytes = serde_json::to_vec_pretty(&store).map_err(|e| e.to_string())?;
    atomic_locked_write(&path, &bytes).map_err(|e| e.to_string())?;
    let rh = repo_hash_16(repo_root);
    let now = now_unix();
    for t in removed {
        append_audit(&AuditEvent {
            ts_unix: now,
            action: "revoke_override",
            repo_hash: &rh,
            token_id: &t.id,
            rule: t.rule.code(),
            reason: &t.reason,
            expires_at_unix: t.expires_at_unix,
        });
    }
    Ok(true)
}

/// Apply active human overrides to findings before circuit-breaker evaluation.
/// Never suppresses MT01. Records consumption in the out-of-workspace audit trail.
pub fn apply_active_overrides(
    repo_root: &Path,
    findings: Vec<Finding>,
) -> (Vec<Finding>, Vec<String>) {
    let path = override_store_path(repo_root);
    if !path.exists() {
        return (findings, Vec::new());
    }
    let mut store = load_override_store(&path);
    if store.tokens.is_empty() {
        return (findings, Vec::new());
    }

    let now = now_unix();
    let rh = repo_hash_16(repo_root);
    let mut notes = Vec::new();
    let mut kept = Vec::with_capacity(findings.len());
    let mut dirty = false;

    for f in findings {
        if f.rule != RuleId::MT01 {
            if let Some(tok) = store.tokens.iter_mut().find(|t| t.rule == f.rule && t.expires_at_unix > now) {
                tok.consumed_count += 1;
                dirty = true;
                notes.push(format!(
                    "Override {} applied for {} at {}:{} (reason: {})",
                    tok.id,
                    f.rule.code(),
                    f.file,
                    f.line,
                    tok.reason
                ));
                append_audit(&AuditEvent {
                    ts_unix: now,
                    action: "consume_override",
                    repo_hash: &rh,
                    token_id: &tok.id,
                    rule: f.rule.code(),
                    reason: &tok.reason,
                    expires_at_unix: tok.expires_at_unix,
                });
                continue;
            }
        }
        kept.push(f);
    }

    if dirty {
        if let Ok(bytes) = serde_json::to_vec_pretty(&store) {
            let _ = atomic_locked_write(&path, &bytes);
        }
    }

    (kept, notes)
}
