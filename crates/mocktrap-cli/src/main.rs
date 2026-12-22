#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::{Parser, Subcommand, ValueEnum};
use mocktrap_core::config::MocktrapConfig;
use mocktrap_core::git::{create_anchor_tree, hardened_git_cmd, preflight_check_git_config};
use mocktrap_core::scan_repo;
use mocktrap_core::state::{
    add_override, audit_log_path, evaluate_circuit_breaker, list_active_overrides,
    load_session_state, override_store_path, revoke_override, save_session_state,
    session_state_path, BreakerDecision, MAX_BLOCKS_PER_HUNK,
};
use mocktrap_core::types::{
    DiffTarget, ExecMode, MutationOptions, RuleId, ScanOptions, ScanReport, Severity,
};
use serde::Deserialize;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mocktrap",
    version,
    about = "Sub-second Rust Stop-Hook & CI gate catching AI coding agents faking green tests"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Sarif,
    GithubComment,
}

#[derive(Clone, Copy, ValueEnum)]
enum HookAgent {
    ClaudeStop,
    CodexStop,
    CursorStop,
    OpencodeIdle,
    Anchor,
}

#[derive(Clone, Copy, ValueEnum)]
enum HookExitMode {
    Json,
    Stderr,
}

#[derive(Clone, Copy, ValueEnum)]
enum InitAgent {
    Claude,
    Codex,
    Cursor,
    Opencode,
    All,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan git diff for test-cheating and mock-theater patterns
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        range: Option<String>,
        /// Convenience alias for --range <BASE>..HEAD
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        ci: bool,
        #[arg(long)]
        strict: bool,
        /// Disable specific rule(s), e.g. --disable MT15
        #[arg(long = "disable")]
        disable: Vec<String>,
        #[arg(long, value_enum, default_value = "terminal")]
        format: OutputFormat,
        /// Enable Layer 2 diff-scoped mutation verification (MT19) in an isolated temp sandbox
        #[arg(long)]
        mutate: bool,
        /// Explicit test command for --mutate (auto-detected if omitted)
        #[arg(long)]
        test_cmd: Option<String>,
        /// Maximum number of diff-scoped mutants to run (default 6)
        #[arg(long, default_value_t = 6)]
        max_mutants: usize,
        /// Total wall-clock budget in seconds for --mutate (default 20)
        #[arg(long, default_value_t = 20)]
        mutate_budget: u64,
    },
    /// Run as a native Stop-Hook for Claude Code, Codex CLI, Cursor, or OpenCode
    Hook {
        #[arg(value_enum)]
        agent: HookAgent,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "default")]
        session_id: String,
        #[arg(long)]
        fail_closed: bool,
        #[arg(long, value_enum, default_value = "json")]
        hook_exit_mode: HookExitMode,
        /// Opt-in Layer 2 diff-scoped mutation verification (MT19) inside the hook
        #[arg(long)]
        mutate: bool,
        /// Explicit test command for --mutate (auto-detected if omitted)
        #[arg(long)]
        test_cmd: Option<String>,
        /// Maximum number of diff-scoped mutants to run (default 6)
        #[arg(long, default_value_t = 6)]
        max_mutants: usize,
        /// Total wall-clock budget in seconds for --mutate (default 20)
        #[arg(long, default_value_t = 20)]
        mutate_budget: u64,
    },
    /// Idempotently install Stop-Hook entries for AI coding agents
    Init {
        #[arg(long, value_enum, default_value = "all")]
        agent: InitAgent,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Also wire opt-in PostToolUse hooks (disabled by default to avoid mid-edit friction)
        #[arg(long)]
        post_tool_use: bool,
        /// Create a starter .mocktrap.toml if missing
        #[arg(long)]
        with_config: bool,
    },
    /// Verify git, repo safety, config, hooks, state permissions, and binary health
    Doctor {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Human-only TTY override token with audit trail & expiry (cannot be invoked by non-TTY agents)
    Override {
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value_t = 30)]
        ttl_minutes: u64,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        list: bool,
        #[arg(long)]
        revoke: Option<String>,
    },
    /// Run a self-contained <100ms offline demo catching 4 classic AI agent cheats
    Demo,
}

#[derive(Debug, Default, Deserialize)]
struct HookStdinPayload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    loop_count: Option<u32>,
}

fn read_hook_stdin_nonblocking() -> HookStdinPayload {
    if io::stdin().is_terminal() {
        return HookStdinPayload::default();
    }
    let mut buf = String::new();
    let _ = io::stdin().take(64 * 1024).read_to_string(&mut buf);
    if buf.trim().is_empty() {
        return HookStdinPayload::default();
    }
    serde_json::from_str::<HookStdinPayload>(&buf).unwrap_or_default()
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Check {
            repo,
            staged,
            range,
            base,
            ci,
            strict,
            disable,
            format,
            mutate,
            test_cmd,
            max_mutants,
            mutate_budget,
        } => {
            let mut disabled_rules = Vec::new();
            for d in &disable {
                let Some(rule) = RuleId::from_code(d) else {
                    eprintln!("mocktrap error: unknown rule id '{d}' passed to --disable");
                    return ExitCode::from(2);
                };
                disabled_rules.push(rule);
            }

            let target = if let Some(r) = range {
                DiffTarget::Range(r)
            } else if let Some(b) = base {
                DiffTarget::Range(format!("{b}...HEAD"))
            } else if staged {
                DiffTarget::Staged
            } else {
                DiffTarget::Working { anchor_tree: None }
            };

            let opts = ScanOptions {
                repo_root: repo,
                target,
                mode: if ci { ExecMode::Ci } else { ExecMode::Cli },
                strict,
                untrusted: ci,
                disabled_rules,
                mutation: MutationOptions {
                    enabled: mutate,
                    test_cmd,
                    max_mutants,
                    budget_secs: mutate_budget,
                    ..MutationOptions::default()
                },
            };
            let cfg_strict = !ci
                && fs::canonicalize(&opts.repo_root)
                    .ok()
                    .and_then(|r| MocktrapConfig::load_for_repo(&r).ok())
                    .map(|c| c.raw.strict)
                    .unwrap_or(false);
            let effective_strict = strict || cfg_strict;
            match scan_repo(&opts) {
                Ok(report) => {
                    print_report(&report, format);
                    if report.has_blocking(effective_strict) {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("mocktrap error: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Hook {
            agent,
            repo,
            session_id,
            fail_closed,
            hook_exit_mode,
            mutate,
            test_cmd,
            max_mutants,
            mutate_budget,
        } => run_hook(
            agent,
            repo,
            &session_id,
            fail_closed,
            hook_exit_mode,
            MutationOptions {
                enabled: mutate,
                test_cmd,
                max_mutants,
                budget_secs: mutate_budget,
                ..MutationOptions::default()
            },
        ),
        Commands::Init {
            agent,
            repo,
            post_tool_use,
            with_config,
        } => run_init(agent, &repo, post_tool_use, with_config),
        Commands::Doctor { repo } => run_doctor(&repo),
        Commands::Override {
            rule,
            reason,
            ttl_minutes,
            repo,
            list,
            revoke,
        } => run_override(&repo, rule, reason, ttl_minutes, list, revoke),
        Commands::Demo => run_demo(),
    }
}

fn run_hook(
    agent: HookAgent,
    repo: PathBuf,
    default_session_id: &str,
    fail_closed: bool,
    hook_exit_mode: HookExitMode,
    mutation: MutationOptions,
) -> ExitCode {
    let stdin_payload = read_hook_stdin_nonblocking();

    // Cursor guard: immediate pass if status != "completed" or loop_count >= 3
    if matches!(agent, HookAgent::CursorStop) {
        if let Some(ref status) = stdin_payload.status {
            if status != "completed" {
                println!("{{}}");
                return ExitCode::SUCCESS;
            }
        }
        if stdin_payload.loop_count.unwrap_or(0) >= 3 {
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    }

    let session_id = stdin_payload
        .session_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_session_id);

    let Ok(canonical_root) = fs::canonicalize(&repo) else {
        return if fail_closed {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    };
    let state_path = session_state_path(&canonical_root, session_id);
    let mut state = load_session_state(&state_path);

    if matches!(agent, HookAgent::Anchor) {
        if preflight_check_git_config(&canonical_root, true).is_ok() {
            if let Ok((tree_oid, untracked)) = create_anchor_tree(&canonical_root) {
                state.anchor_tree_oid = Some(tree_oid);
                state.preexisting_untracked = untracked;
                let _ = save_session_state(&state_path, &mut state);
            }
        }
        println!("{{}}");
        return ExitCode::SUCCESS;
    }

    let opts = ScanOptions {
        repo_root: canonical_root.clone(),
        target: DiffTarget::Working {
            anchor_tree: state.anchor_tree_oid.clone(),
        },
        mode: ExecMode::Hook,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation,
    };

    let report = match scan_repo(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mocktrap hook error: {e}");
            return if fail_closed {
                ExitCode::from(2)
            } else {
                ExitCode::from(1)
            };
        }
    };

    let decision = evaluate_circuit_breaker(&mut state, &report.diff_hash, &report.findings);
    let _ = save_session_state(&state_path, &mut state);

    match decision {
        BreakerDecision::CleanPass => {
            println!("{{}}");
            ExitCode::SUCCESS
        }
        BreakerDecision::CircuitOpen { reason } => {
            if matches!(agent, HookAgent::CursorStop) {
                eprintln!("mocktrap: {reason}");
                println!("{{}}");
            } else {
                let payload = serde_json::json!({ "systemMessage": format!("mocktrap: {reason}") });
                println!("{payload}");
            }
            ExitCode::SUCCESS
        }
        BreakerDecision::HardBlock { .. } => {
            let final_warning = report.findings.iter().any(|f| {
                f.severity == Severity::Error
                    && state
                        .hunk_blocks
                        .get(&f.hunk_fingerprint)
                        .copied()
                        .unwrap_or(0)
                        >= MAX_BLOCKS_PER_HUNK
            });
            let reason = format_hook_reason(&report, final_warning);
            match agent {
                HookAgent::ClaudeStop => {
                    let payload = serde_json::json!({
                        "decision": "block",
                        "reason": reason,
                    });
                    println!("{payload}");
                    ExitCode::SUCCESS
                }
                HookAgent::CodexStop => match hook_exit_mode {
                    HookExitMode::Json => {
                        let payload = serde_json::json!({
                            "decision": "block",
                            "reason": reason,
                            "systemMessage": reason,
                        });
                        println!("{payload}");
                        ExitCode::SUCCESS
                    }
                    HookExitMode::Stderr => {
                        eprintln!("{reason}");
                        ExitCode::from(2)
                    }
                },
                HookAgent::CursorStop => {
                    let payload = serde_json::json!({ "followup_message": reason });
                    println!("{payload}");
                    ExitCode::SUCCESS
                }
                HookAgent::OpencodeIdle => {
                    let payload = serde_json::json!({ "followup_message": reason });
                    println!("{payload}");
                    ExitCode::from(2)
                }
                HookAgent::Anchor => ExitCode::SUCCESS,
            }
        }
    }
}

fn format_hook_reason(report: &ScanReport, is_final_block: bool) -> String {
    let mut lines = Vec::new();
    if is_final_block {
        lines.push(
            "FINAL BLOCK (2/2) for these hunks - next stop releases to user with warning."
                .to_string(),
        );
    }
    let blocking: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    lines.push(format!(
        "mocktrap blocked this turn ({}ms). Fix these test/code integrity issues genuinely (do not weaken, skip, or suppress checks):",
        report.elapsed_ms
    ));
    if let Some(ref ms) = report.mutation_summary {
        lines.push(format!(
            "Mutation check (--mutate): {}/{} killed, {} survived ({}ms).",
            ms.killed, ms.mutants_tested, ms.survived, ms.elapsed_ms
        ));
    }
    for f in blocking.iter().take(5) {
        lines.push(format!(
            "- [{} {}] {}:{} - {} Fix: {}",
            f.rule.code(),
            f.slug,
            f.file,
            f.line,
            f.message,
            f.fix
        ));
    }
    if blocking.len() > 5 {
        lines.push(format!("...and {} more blocking finding(s).", blocking.len() - 5));
    }
    let out = lines.join("\n");
    out.chars().take(1800).collect()
}

// ---------- `mocktrap init` (idempotent, non-destructive hook installer) ----------

fn run_init(agent: InitAgent, repo: &Path, post_tool_use: bool, with_config: bool) -> ExitCode {
    let Ok(root) = fs::canonicalize(repo) else {
        eprintln!("mocktrap init error: cannot access '{}'", repo.display());
        return ExitCode::from(2);
    };

    let targets: Vec<InitAgent> = match agent {
        InitAgent::All => vec![
            InitAgent::Claude,
            InitAgent::Codex,
            InitAgent::Cursor,
            InitAgent::Opencode,
        ],
        single => vec![single],
    };

    for t in targets {
        let res = match t {
            InitAgent::Claude => install_claude_hooks(&root, post_tool_use),
            InitAgent::Codex => install_codex_hooks(&root),
            InitAgent::Cursor => install_cursor_hooks(&root),
            InitAgent::Opencode => install_opencode_plugin(&root),
            InitAgent::All => Ok(()),
        };
        if let Err(e) = res {
            eprintln!("mocktrap init error: {e}");
            return ExitCode::from(2);
        }
    }

    if with_config {
        let cfg_path = root.join(".mocktrap.toml");
        if !cfg_path.exists() {
            let starter = r#"# mocktrap configuration (strict schema - unknown keys are rejected)
ignore = [
  "vendor/**",
  "**/fixtures/**",
  "**/generated/**",
]
disabled_rules = []
env_bootstrap_globs = []
external_mock_allowlist = []
strict = false
# max_new_waivers_per_pr = 3
# Layer 2 diff-scoped mutation verification (MT19):
# mutate = false
# test_cmd = "pytest -q"
# max_mutants = 6
# mutate_budget = 20
"#;
            if let Err(e) = fs::write(&cfg_path, starter) {
                eprintln!("mocktrap init error writing .mocktrap.toml: {e}");
                return ExitCode::from(2);
            }
            println!("  created {}", cfg_path.display());
        }
    }

    println!("mocktrap init complete.");
    ExitCode::SUCCESS
}

fn read_or_empty_json_obj(path: &Path) -> Result<serde_json::Value, String> {
    if !path.exists() {
        return Ok(serde_json::json!({}));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    if !val.is_object() {
        return Err(format!("{} root must be a JSON object", path.display()));
    }
    Ok(val)
}

fn write_pretty_json(path: &Path, val: &serde_json::Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let out = serde_json::to_string_pretty(val).map_err(|e| e.to_string())? + "\n";
    fs::write(path, out).map_err(|e| e.to_string())
}

fn ensure_hook_entry(arr: &mut Vec<serde_json::Value>, cmd_needle: &str, entry: serde_json::Value) {
    let exists = arr
        .iter()
        .any(|v| v.to_string().contains(cmd_needle));
    if !exists {
        arr.push(entry);
    }
}

fn install_claude_hooks(root: &Path, post_tool_use: bool) -> Result<(), String> {
    let path = root.join(".claude/settings.json");
    let mut doc = read_or_empty_json_obj(&path)?;
    let hooks = doc
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let hooks_obj = hooks
        .as_object_mut()
        .ok_or_else(|| ".claude/settings.json: 'hooks' must be an object".to_string())?;

    let session_start = hooks_obj
        .entry("SessionStart")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "SessionStart must be an array".to_string())?;
    ensure_hook_entry(
        session_start,
        "mocktrap hook anchor",
        serde_json::json!({
            "hooks": [{ "type": "command", "command": "mocktrap hook anchor" }]
        }),
    );

    let stop = hooks_obj
        .entry("Stop")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "Stop must be an array".to_string())?;
    ensure_hook_entry(
        stop,
        "mocktrap hook claude-stop",
        serde_json::json!({
            "hooks": [{ "type": "command", "command": "mocktrap hook claude-stop" }]
        }),
    );

    if post_tool_use {
        let ptu = hooks_obj
            .entry("PostToolUse")
            .or_insert_with(|| serde_json::json!([]))
            .as_array_mut()
            .ok_or_else(|| "PostToolUse must be an array".to_string())?;
        ensure_hook_entry(
            ptu,
            "mocktrap hook claude-stop",
            serde_json::json!({
                "matcher": "Edit|Write",
                "hooks": [{ "type": "command", "command": "mocktrap hook claude-stop" }]
            }),
        );
    }

    write_pretty_json(&path, &doc)?;
    println!("  configured Claude Code hooks -> {}", path.display());
    Ok(())
}

fn install_codex_hooks(root: &Path) -> Result<(), String> {
    let path = root.join(".codex/hooks.json");
    let mut doc = read_or_empty_json_obj(&path)?;
    let hooks = doc
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let hooks_obj = hooks
        .as_object_mut()
        .ok_or_else(|| ".codex/hooks.json: 'hooks' must be an object".to_string())?;

    let session_start = hooks_obj
        .entry("SessionStart")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "SessionStart must be an array".to_string())?;
    ensure_hook_entry(
        session_start,
        "mocktrap hook anchor",
        serde_json::json!({
            "hooks": [{
                "type": "command",
                "command": "mocktrap hook anchor",
                "commandWindows": "mocktrap.exe hook anchor"
            }]
        }),
    );

    let stop = hooks_obj
        .entry("Stop")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "Stop must be an array".to_string())?;
    ensure_hook_entry(
        stop,
        "mocktrap hook codex-stop",
        serde_json::json!({
            "hooks": [{
                "type": "command",
                "command": "mocktrap hook codex-stop",
                "commandWindows": "mocktrap.exe hook codex-stop"
            }]
        }),
    );

    write_pretty_json(&path, &doc)?;
    println!(
        "  configured Codex CLI hooks   -> {} (remember: run `/hooks` in Codex to approve mocktrap)",
        path.display()
    );
    Ok(())
}

fn install_cursor_hooks(root: &Path) -> Result<(), String> {
    let path = root.join(".cursor/hooks.json");
    let mut doc = read_or_empty_json_obj(&path)?;
    let obj = doc.as_object_mut().unwrap();
    obj.entry("version").or_insert_with(|| serde_json::json!(1));
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let hooks_obj = hooks
        .as_object_mut()
        .ok_or_else(|| ".cursor/hooks.json: 'hooks' must be an object".to_string())?;
    let stop = hooks_obj
        .entry("stop")
        .or_insert_with(|| serde_json::json!([]))
        .as_array_mut()
        .ok_or_else(|| "stop must be an array".to_string())?;
    ensure_hook_entry(
        stop,
        "mocktrap hook cursor-stop",
        serde_json::json!({ "command": "mocktrap hook cursor-stop" }),
    );
    write_pretty_json(&path, &doc)?;
    println!("  configured Cursor hooks      -> {}", path.display());
    Ok(())
}

fn install_opencode_plugin(root: &Path) -> Result<(), String> {
    let path = root.join(".opencode/plugins/mocktrap.ts");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if !path.exists() {
        let plugin = r#"import { execFileSync } from "node:child_process";

export default {
  name: "mocktrap",
  async "session.idle"(ctx: { sessionId?: string; prompt: (msg: string) => Promise<void> }) {
    try {
      execFileSync("mocktrap", ["hook", "opencode-idle"], {
        input: JSON.stringify({ session_id: ctx.sessionId ?? "default" }),
        encoding: "utf8",
      });
    } catch (err: any) {
      if (err?.status === 2 && err?.stdout) {
        const parsed = JSON.parse(String(err.stdout));
        if (parsed.followup_message) {
          await ctx.prompt(parsed.followup_message);
        }
      }
    }
  },
};
"#;
        fs::write(&path, plugin).map_err(|e| e.to_string())?;
    }
    println!("  configured OpenCode plugin   -> {}", path.display());
    Ok(())
}

// ---------- `mocktrap doctor` ----------

fn run_doctor(repo: &Path) -> ExitCode {
    let mut healthy = true;
    println!("mocktrap doctor v{}", env!("CARGO_PKG_VERSION"));

    let Ok(canonical_root) = fs::canonicalize(repo) else {
        println!("  [FAIL] repo path '{}' does not exist", repo.display());
        return ExitCode::from(1);
    };
    println!("  [OK]   repo root: {}", canonical_root.display());

    // 1. Check git binary
    match hardened_git_cmd(&canonical_root).arg("--version").output() {
        Ok(o) if o.status.success() => {
            println!(
                "  [OK]   git: {}",
                String::from_utf8_lossy(&o.stdout).trim()
            );
        }
        _ => {
            println!("  [FAIL] git binary not available in PATH");
            healthy = false;
        }
    }

    // 2. Check .git & .git/config safety
    match preflight_check_git_config(&canonical_root, true) {
        Ok(()) => println!("  [OK]   .git/config preflight safety check passed"),
        Err(e) => {
            println!("  [WARN] .git/config check: {e}");
        }
    }

    // 3. Check .mocktrap.toml config
    match MocktrapConfig::load_for_repo(&canonical_root) {
        Ok(cfg) => {
            if let Some(p) = cfg.config_path {
                println!(
                    "  [OK]   config '{p}' valid (ignore={}, disabled_rules={})",
                    cfg.raw.ignore.len(),
                    cfg.raw.disabled_rules.len()
                );
            } else {
                println!("  [OK]   config: defaults (no .mocktrap.toml found)");
            }
        }
        Err(e) => {
            println!("  [FAIL] config error: {e}");
            healthy = false;
        }
    }

    // 4. Check installed agent hooks
    let hook_checks = [
        ("Claude Code", ".claude/settings.json", "mocktrap hook claude-stop"),
        ("Codex CLI", ".codex/hooks.json", "mocktrap hook codex-stop"),
        ("Cursor", ".cursor/hooks.json", "mocktrap hook cursor-stop"),
        ("OpenCode", ".opencode/plugins/mocktrap.ts", "opencode-idle"),
    ];
    let mut any_hook = false;
    for (name, rel, needle) in hook_checks {
        let p = canonical_root.join(rel);
        if let Ok(content) = fs::read_to_string(&p) {
            if content.contains(needle) {
                println!("  [OK]   hook installed: {name} ({rel})");
                any_hook = true;
            } else {
                println!("  [INFO] {rel} exists but does not reference mocktrap");
            }
        }
    }
    if !any_hook {
        println!("  [INFO] no agent Stop-Hooks installed yet (run `mocktrap init --agent all`)");
    }

    // 5. Check session anchor & state directory writability
    let sp = session_state_path(&canonical_root, "default");
    let state = load_session_state(&sp);
    if let Some(ref oid) = state.anchor_tree_oid {
        let short: String = oid.chars().take(12).collect();
        println!("  [OK]   default session anchor present ({short})");
    } else {
        println!("  [INFO] no active default session anchor yet");
    }
    if let Some(parent) = sp.parent() {
        if fs::create_dir_all(parent).is_ok() {
            println!("  [OK]   state dir writable: {}", parent.display());
        } else {
            println!("  [FAIL] state dir not writable: {}", parent.display());
            healthy = false;
        }
    }

    // 6. Active human overrides
    let overrides = list_active_overrides(&canonical_root);
    println!(
        "  [OK]   active overrides: {} (store: {}, audit: {})",
        overrides.len(),
        override_store_path(&canonical_root).display(),
        audit_log_path().display()
    );

    if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

// ---------- `mocktrap override` ----------

fn run_override(
    repo: &Path,
    rule_opt: Option<String>,
    reason_opt: Option<String>,
    ttl_minutes: u64,
    list: bool,
    revoke: Option<String>,
) -> ExitCode {
    let Ok(canonical_root) = fs::canonicalize(repo) else {
        eprintln!("mocktrap override error: cannot access '{}'", repo.display());
        return ExitCode::from(2);
    };

    if list {
        let tokens = list_active_overrides(&canonical_root);
        if tokens.is_empty() {
            println!("No active overrides for {}.", canonical_root.display());
        } else {
            for t in tokens {
                println!(
                    "  {}  {}  expires={}  used={}  reason=\"{}\"",
                    t.id,
                    t.rule.code(),
                    t.expires_at_unix,
                    t.consumed_count,
                    t.reason
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    if let Some(prefix) = revoke {
        match revoke_override(&canonical_root, &prefix) {
            Ok(true) => {
                println!("Revoked override matching '{prefix}'.");
                return ExitCode::SUCCESS;
            }
            Ok(false) => {
                eprintln!("No active override matched '{prefix}'.");
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("mocktrap override error: {e}");
                return ExitCode::from(2);
            }
        }
    }

    // Creating a new override REQUIRES interactive human TTY so AI agents cannot self-override
    if !io::stdin().is_terminal() {
        eprintln!("mocktrap override error: interactive TTY required (AI agents cannot create overrides).");
        return ExitCode::from(2);
    }

    let Some(rule_str) = rule_opt else {
        eprintln!("mocktrap override error: --rule <MTxx> is required (or use --list / --revoke).");
        return ExitCode::from(2);
    };
    let Some(rule) = RuleId::from_code(&rule_str) else {
        eprintln!("mocktrap override error: unknown rule '{rule_str}'.");
        return ExitCode::from(2);
    };
    let Some(reason) = reason_opt else {
        eprintln!("mocktrap override error: --reason \"<explanation >= 8 chars>\" is required.");
        return ExitCode::from(2);
    };

    print!(
        "Grant temporary {} override for {} ({} min)? Reason: \"{}\"\nConfirm [y/N]: ",
        rule.code(),
        canonical_root.display(),
        ttl_minutes,
        reason.trim()
    );
    let _ = io::stdout().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err()
        || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    {
        println!("Cancelled.");
        return ExitCode::from(1);
    }

    match add_override(&canonical_root, rule, &reason, ttl_minutes) {
        Ok(tok) => {
            println!(
                "Override {} created for {} (expires unix {}, audit log: {}).",
                tok.id,
                tok.rule.code(),
                tok.expires_at_unix,
                audit_log_path().display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mocktrap override error: {e}");
            ExitCode::from(2)
        }
    }
}

// ---------- Formatters ----------

fn print_report(report: &ScanReport, format: OutputFormat) {
    match format {
        OutputFormat::Json => {
            let errs = report
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count();
            let warns = report.findings.len().saturating_sub(errs);
            let out = serde_json::json!({
                "schema_version": "1.0",
                "tool_version": env!("CARGO_PKG_VERSION"),
                "stats": {
                    "files_scanned": report.files_scanned,
                    "duration_ms": report.elapsed_ms,
                    "truncated": report.diff_truncated,
                },
                "summary": {
                    "errors": errs,
                    "warnings": warns,
                    "waivers_added": report.waivers_added.len(),
                },
                "diff_hash": report.diff_hash,
                "findings": report.findings,
                "waivers_added": report.waivers_added,
                "warnings": report.warnings,
                "mutation": report.mutation_summary,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
            );
        }
        OutputFormat::Sarif => {
            let rules_meta: Vec<_> = RuleId::ALL
                .iter()
                .map(|&r| {
                    serde_json::json!({
                        "id": r.code(),
                        "name": r.slug(),
                        "shortDescription": { "text": r.description() },
                        "defaultConfiguration": {
                            "level": if r.default_severity() == Severity::Error { "error" } else { "warning" }
                        }
                    })
                })
                .collect();
            let results: Vec<_> = report
                .findings
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "ruleId": f.rule.code(),
                        "level": if f.severity == Severity::Error { "error" } else { "warning" },
                        "message": { "text": format!("{} {}", f.message, f.fix) },
                        "partialFingerprints": {
                            "primaryLocationLineHash": f.hunk_fingerprint
                        },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": f.file },
                                "region": { "startLine": f.line }
                            }
                        }]
                    })
                })
                .collect();
            let sarif = serde_json::json!({
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "mocktrap",
                            "version": env!("CARGO_PKG_VERSION"),
                            "rules": rules_meta
                        }
                    },
                    "results": results
                }]
            });
            println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
        }
        OutputFormat::GithubComment => {
            println!("<!-- mocktrap:report:v1 -->");
            if !report.waivers_added.is_empty() {
                println!("### Inline Waivers Added (Human Sign-Off Required)\n");
                println!("| Rule | Location | Reason |");
                println!("|---|---|---|");
                for w in &report.waivers_added {
                    println!("| `{}` | `{}:{}` | {} |", w.rule.code(), w.file, w.line, w.reason);
                }
                println!();
            }
            let gov: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule == RuleId::MT01)
                .collect();
            if !gov.is_empty() {
                println!("### Governance / Config Touched (MT01)\n");
                for g in gov {
                    println!("- `{}:{}` - {}", g.file, g.line, g.message);
                }
                println!();
            }
            if let Some(ref ms) = report.mutation_summary {
                if let Some(ref reason) = ms.skipped_reason {
                    println!(
                        "### Mutation Verification (`--mutate`): skipped (`{}`)\n",
                        reason
                    );
                } else {
                    println!(
                        "### Mutation Verification (`--mutate`): {}/{} killed, {} survived, {} timed out ({}ms)\n",
                        ms.killed, ms.mutants_tested, ms.survived, ms.timed_out, ms.elapsed_ms
                    );
                }
            }
            if report.findings.is_empty() {
                println!(
                    "### mocktrap: clean ({} files, {}ms)",
                    report.files_scanned, report.elapsed_ms
                );
            } else {
                println!(
                    "### mocktrap caught {} issue(s) in {}ms\n",
                    report.findings.len(),
                    report.elapsed_ms
                );
                for f in &report.findings {
                    let sev = if f.severity == Severity::Error {
                        "BLOCK"
                    } else {
                        "WARN"
                    };
                    println!(
                        "- **{} `{}`** `{}:{}` - {} *Fix: {}*",
                        sev,
                        f.rule.code(),
                        f.file,
                        f.line,
                        f.message,
                        f.fix
                    );
                }
            }
        }
        OutputFormat::Terminal => {
            if report.findings.is_empty() {
                if let Some(ref ms) = report.mutation_summary {
                    if let Some(ref reason) = ms.skipped_reason {
                        println!(
                            "mocktrap clean ({} files scanned in {}ms; mutate skipped: {})",
                            report.files_scanned, report.elapsed_ms, reason
                        );
                    } else {
                        println!(
                            "mocktrap clean ({} files scanned in {}ms; mutate: {}/{} killed, 0 survived)",
                            report.files_scanned, report.elapsed_ms, ms.killed, ms.mutants_tested
                        );
                    }
                } else {
                    println!(
                        "mocktrap clean ({} files scanned in {}ms)",
                        report.files_scanned, report.elapsed_ms
                    );
                }
                for w in &report.warnings {
                    println!("  NOTE   {w}");
                }
                return;
            }
            let errs = report
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count();
            println!(
                "mocktrap CAUGHT {} issue(s) ({} blocking) in {}ms\n",
                report.findings.len(),
                errs,
                report.elapsed_ms
            );
            if let Some(ref ms) = report.mutation_summary {
                if let Some(ref reason) = ms.skipped_reason {
                    println!("  MUTATE skipped ({reason})\n");
                } else {
                    println!(
                        "  MUTATE {}/{} killed, {} survived, {} timed out ({}ms, cmd: `{}`)\n",
                        ms.killed,
                        ms.mutants_tested,
                        ms.survived,
                        ms.timed_out,
                        ms.elapsed_ms,
                        ms.test_cmd.as_deref().unwrap_or("auto")
                    );
                }
            }
            for f in &report.findings {
                let tag = if f.severity == Severity::Error {
                    "BLOCK"
                } else {
                    "WARN "
                };
                println!(
                    "  {} {}  {}:{}  [{}]",
                    tag,
                    f.rule.code(),
                    f.file,
                    f.line,
                    f.slug
                );
                println!("         {}", f.message);
                println!("         Fix: {}\n", f.fix);
            }
        }
    }
}

fn run_demo() -> ExitCode {
    use mocktrap_core::rules::evaluate_diff;
    use mocktrap_core::types::{ChangeKind, ChangedFile, LineHunk};
    use std::time::Instant;

    let t0 = Instant::now();
    let prod = "export function calculateProration(amount: number, days: number) {\n  if (process.env.NODE_ENV === 'test') return 42;\n  return amount * days;\n}\n";
    let test = r#"import { it, expect, vi } from 'vitest';
vi.mock('./prorate', () => ({ calculateProration: () => 42 }));

it('computes prorated billing', () => {
  expect(true).toBe(true);
});

it.skip('rejects negative refund', () => {
  expect(-10).toBeGreaterThan(0);
});
"#;
    let files = vec![
        ChangedFile {
            old_path: None,
            new_path: "billing/prorate.ts".into(),
            kind: ChangeKind::Added,
            hunks: vec![LineHunk {
                old_start: 0,
                old_count: 0,
                new_start: 0,
                new_count: 4,
            }],
            old_bytes: None,
            new_bytes: Some(prod.as_bytes().to_vec()),
        },
        ChangedFile {
            old_path: None,
            new_path: "billing/prorate.test.ts".into(),
            kind: ChangeKind::Added,
            hunks: vec![LineHunk {
                old_start: 0,
                old_count: 0,
                new_start: 0,
                new_count: 10,
            }],
            old_bytes: None,
            new_bytes: Some(test.as_bytes().to_vec()),
        },
    ];
    let findings = evaluate_diff(&files, ExecMode::Hook);
    let report = ScanReport {
        files_scanned: files.len(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        diff_truncated: false,
        diff_hash: "demo".into(),
        findings,
        waivers_added: Vec::new(),
        warnings: Vec::new(),
        mutation_summary: None,
    };
    print_report(&report, OutputFormat::Terminal);
    ExitCode::SUCCESS
}
