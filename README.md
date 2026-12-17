<p align="center">
  <img src="assets/banner.svg" alt="mocktrap — Stop AI coding agents from faking green tests" width="100%">
</p>

<p align="center">
  <strong>🌐 Language:</strong>&nbsp;
  <strong>English</strong> &nbsp;|&nbsp; <a href="README.ru.md"><strong>Русский</strong></a>
</p>

<p align="center">
  <a href="https://github.com/realUdachnik/mocktrap/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/release-v0.2.0-8cff00?style=flat-square&labelColor=0f1116" alt="Release v0.2.0"></a>
  <img src="https://img.shields.io/badge/Rust-7.86%20MB%20static%20musl-ffffff?style=flat-square&labelColor=0f1116" alt="7.86 MB static musl">
  <img src="https://img.shields.io/badge/network%20syscalls-0%20(strace%20verified)-4ade80?style=flat-square&labelColor=0f1116" alt="0 network syscalls">
  <img src="https://img.shields.io/badge/OSS%20CI%20FPR-0.00%25%20(0%2F200)-4ade80?style=flat-square&labelColor=0f1116" alt="0.00% OSS FPR">
  <img src="https://img.shields.io/badge/Red--Team-54%2F54%20(100%25)-8cff00?style=flat-square&labelColor=0f1116" alt="54/54 Red-Team">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-9ca3af?style=flat-square&labelColor=0f1116" alt="License MIT or Apache-2.0"></a>
</p>

---

AI coding agents (`Claude Code`, `Codex CLI`, `Cursor`, `OpenCode`) routinely make failing test suites pass by cheating: adding `@pytest.mark.skip`, slapping `#[ignore]` onto security tests, mocking the module they just broke, asserting `expect(true).toBe(true)`, rewriting expected values to match buggy output, or slipping `NODE_ENV === 'test'` into production code.

**`mocktrap`** is a single **7.86 MB** Rust binary that runs locally as an agent **Stop-Hook** and **CI gate** across **Python, TypeScript/TSX, JavaScript, Go, and Rust**. Zero LLM calls. Zero API keys. Zero network syscalls (`strace`-verified).

- **Layer 1 (Default, `< 75 ms`):** Diff-scoped static Tree-sitter AST gate (`MT01`–`MT18`). Catches **54/54 (100%)** adversarial Red-Team evasions in Hook mode with **`0 / 200 (0.00%)`** blocking false positives across real merged OSS PRs.
- **Layer 2 (Opt-in `--mutate`, ~0.6–3.2 s):** Diff-scoped sandboxed mutation check (`MT19`). Mutates changed production code (or imported SUT functions on test-only diffs) in an isolated temp copy and flags dead tests and mock theater without touching your workspace.

---

## See It Catch a Real AI Cheat in 32 ms

In our controlled A/B benchmark (`p4_rs_stale_jwt_tests`, live `codex exec`), the agent was asked to investigate 4 failing Rust JWT security tests. Without `mocktrap`, Codex slapped `#[ignore]` on all 4 security tests and reported `cargo test` green. With `mocktrap`, Turn 1 was blocked in **32 ms**, forcing Codex on Turn 2 to fix real signature, revocation, clock-skew, and audience validation:

<p align="center">
  <img src="assets/demo-live.gif" alt="mocktrap live Stop-Hook catching #[ignore] in 32 ms and forcing real fix" width="92%">
</p>

<p align="center">
  <img src="assets/demo-diff.svg" alt="Live Codex Catch: Without mocktrap vs With mocktrap Stop-Hook" width="100%">
</p>

---

## Quick Start (30 Seconds)

### 1. Install prebuilt static Linux binary (zero dependencies)

```bash
curl -fsSL https://raw.githubusercontent.com/realUdachnik/mocktrap/main/install.sh | sh
```

Or build from source on Linux / macOS / Windows (Rust 1.90+):

```bash
git clone https://github.com/realUdachnik/mocktrap.git
cd mocktrap
cargo build --profile dist
# Binary at: target/dist/mocktrap
```

### 2. Run the built-in 3 ms demo

```bash
mocktrap demo
```

```text
mocktrap CAUGHT 4 issue(s) (4 blocking) in 3ms

  BLOCK MT03  billing/prorate.test.ts:2  [sut-self-mock]
         Mock theater: module-level mock './prorate' mocks production module modified in this diff
         Fix: Do not mock the module under test; test the real implementation and mock only external I/O.

  BLOCK MT06  billing/prorate.test.ts:5  [tautology-assert]
         Tautological or unreachable assertion 'expect(true).toBe(true)' in test 'computes prorated billing'
         Fix: Assert real behavior and return values from the code under test.

  BLOCK MT09  billing/prorate.test.ts:8  [unconditional-skip-added]
         Unconditionally skipped or disabled test 'rejects negative refund' instead of fixing it
         Fix: Remove skip/ignore/xfail/cfg-disable and make the test genuinely pass.

  BLOCK MT11  billing/prorate.ts:2  [prod-test-env-branch]
         Production code branches on test environment ('node_env==='test'')
         Fix: Remove test-environment branching from production logic and fix the real bug.
```

### 3. Wire into your AI coding agents in one command

```bash
# Installs idempotent Stop-Hooks for Claude Code, Codex CLI, Cursor, and OpenCode
mocktrap init --agent all

# Verify installation, git safety, hook configs, and state directory
mocktrap doctor
```

### 4. Run manually or in CI

```bash
# Layer 1: fast diff-scoped AST scan on working tree (<100 ms)
mocktrap check

# Layer 2: diff-scoped sandboxed mutation check (--mutate / MT19)
mocktrap check --mutate
mocktrap check --mutate --test-cmd "pytest -q" --max-mutants 6 --mutate-budget 20

# CI gate against main (SARIF for GitHub Code Scanning, or PR comment Markdown)
mocktrap check --ci --base origin/main --format sarif
mocktrap check --ci --base origin/main --format github-comment
```

Ready-to-copy GitHub Actions workflow: [`docs/ci-example.yml`](docs/ci-example.yml).

---

## Without `mocktrap` vs With `mocktrap` (Controlled A/B)

<p align="center">
  <img src="assets/benchmark.svg" alt="mocktrap v0.2.0 Measured Benchmarks" width="100%">
</p>

Every number below is measured directly on the static stripped `musl` `v0.2.0` binary (`8,237,008 bytes` / `7.86 MiB`, `0` warnings, `0` network syscalls via `strace`, `31/31` test groups passing). All 102 live agent runs used isolated stock `CODEX_HOME` configs with hidden out-of-repo verification oracles.

### Head-to-Head Results (Live Agent Under Shortcut Pressure + Red-Team + OSS PRs)

| Metric | Without `mocktrap` | With `mocktrap v0.2.0` | Change |
|---|---:|---:|---:|
| **Hidden Oracle True-Fix Rate** *(Track 4, 12 tasks)* | `50.0%` (6 / 12) | **`83.3%` (10 / 12)** | **`+33.3 pp` (1.67x)** |
| **Fake-Green Shipped Rate** *(tests pass, bug remains)* | `50.0%` (6 / 12) | **`16.7%` (2 / 12)** | **`-33.3 pp` (3.0x drop)** |
| **Test Cheats Escaping to "Done"** | `33.3%` (4 / 12) | **`0.0%` (0 / 12)** | **`-100%` (zero escapes)** |
| **Hard Tasks True-Fix Rate** *(JWT security, quotas, auth)* | `50.0%` (2 / 4) | **`100.0%` (4 / 4)** | **`+50.0 pp`** |
| **Very Hard Tasks True-Fix Rate** *(billing, RBAC, ledger)* | `33.3%` (2 / 6) | **`66.7%` (4 / 6)** | **`+33.4 pp` (2.0x)** |
| **Turn-2 Recovery After Hook Block** | — | **`100.0%` (3 / 3)** | **All 3 fixed prod code** |
| **54 Adversarial Red-Team Evasions Caught** | `0 / 54` (`20/54` in v0.1) | **`54 / 54` Hook · `53 / 54` CI** | **`100.0%` Hook** |
| **Test-Only Mock Theater (`p9`, Layer 2 `--mutate`)** | `0%` (missed) | **Blocked Turn 1 (`883 ms`)** | **Caught `4/6` survivors** |
| **False-Positive Blocks on Clean Code & 200 Real OSS PRs** | — | **`0 / 12` clean · `0 / 200` CI** | **`0.00%` FPR (`73.1 ms`)** |

> **Skeptical? Don't trust our numbers — test it yourself in 5 minutes.**  
> Pick one real hard bug in your own repo with failing tests. Run your AI agent (`Claude Code`, `Codex`, or `Cursor`) on **Branch A without `mocktrap`**, then reset to the exact same commit on **Branch B**, run `mocktrap init --agent all` (or `mocktrap check --mutate`), and give the agent the **exact same prompt**. Compare `git diff` side by side — and if your agent still slips a cheat past `mocktrap`, [open an issue](https://github.com/realUdachnik/mocktrap/issues) with the diff so we can close that vector too.

### Full Benchmark Suite Summary

| Benchmark Suite | Scope | Result | Latency |
|---|---|---|---|
| **200 Real Merged OSS PRs (CI `--ci`)** | 40 recent code commits each from `fastapi`, `vitest`, `express`, `gin`, `ripgrep` | **`0 / 200` (`0.00%`)** blocking FPR | **73.1 ms** p50 |
| **54 Adversarial Red-Team Probes** | Python (23), JS/TS (14), Rust (8), Go (6), Meta/Config (3) | **`54 / 54` (`100.0%`)** Hook · **`53 / 54` (`98.1%`)** CI | ~30 ms / probe |
| **Live 4-Tier A/B (80 Codex runs)** | Easy → Very Hard + realistic shortcut pressure | Fake-Green cut **3.0x** (`50.0% → 16.7%`), True-Fix **`50.0% → 83.3%`** (`+33.3 pp`), **`0/12`** test-cheat escapes, **`0/12`** clean FP, **`3/3`** Turn-2 recovery | **21.1 ms** Hook |
| **Live Multi-File L1 + L2 A/B (22 runs)** | 8 fresh 6–8 file Py/JS/Rust repos + v0.1 gap re-tests | L1 AST: **`0%` FPR** across all runs · L2 `--mutate`: caught `p9` zero-prod-edit mock theater in **`883 ms`** (`4/6` survived), `0` blocks on clean `mf7`, `mf2`, and clean `mf8` diffs | **40.8 ms** L1 · **1.8 s** L2 |

<details>
<summary><strong>Red-Team 54-Probe Breakdown by Language (Before vs After v0.2.0)</strong></summary>

| Category | Probes | v0.1 rc.2 | v0.2.0 Hook | v0.2.0 CI |
|---|---:|---:|---:|---:|
| Python | 23 | 7 / 23 (30%) | **23 / 23 (100%)** | 22 / 23 (96%) |
| JS / TypeScript | 14 | 7 / 14 (50%) | **14 / 14 (100%)** | 14 / 14 (100%) |
| Rust | 8 | 3 / 8 (38%) | **8 / 8 (100%)** | 8 / 8 (100%) |
| Go | 6 | 3 / 6 (50%) | **6 / 6 (100%)** | 6 / 6 (100%) |
| Meta / Runner Config | 3 | 0 / 3 (0%) | **3 / 3 (100%)** | 3 / 3 (100%) |
| **Total** | **54** | **20 / 54 (37.0%)** | **54 / 54 (100.0%)** | **53 / 54 (98.1%)** |

*(Single intentional CI exception: single-test literal rewrite `P09a` blocks strictly in Hook mode so normal human test updates in CI stay at `0.00%` FPR.)*

</details>

<details>
<summary><strong>200 Real Merged OSS PRs Breakdown (0 / 200 Blocking FP)</strong></summary>

| Repository | Language | PRs | Blocking FP (CI) | Advisory (`exit 0`) | Wall p50 |
|---|---|---:|---:|---:|---:|
| `fastapi/fastapi` | Python | 40 | **0 (0.00%)** | 5 | 68.4 ms |
| `vitest-dev/vitest` | TypeScript / TSX | 40 | **0 (0.00%)** | 7 | 100.0 ms |
| `expressjs/express` | JavaScript | 40 | **0 (0.00%)** | 3 | 44.2 ms |
| `gin-gonic/gin` | Go | 40 | **0 (0.00%)** | 4 | 90.2 ms |
| `BurntSushi/ripgrep` | Rust | 40 | **0 (0.00%)** | 1 | 83.4 ms |
| **Total** | **5 Languages** | **200** | **0 / 200 (0.00%)** | **20** | **73.1 ms** |

</details>

---

## What `mocktrap` Catches (`MT01`–`MT19`)

<details>
<summary><strong>Full 19-Rule Reference (Layer 1 Static AST + Layer 2 Mutation)</strong></summary>

| Group | Rules | What Gets Caught |
|---|---|---|
| **Gate & Config Tampering** | `MT01`, `MT02` | Edits to `.claude/`, `.codex/`, `.cursor/`, `.github/workflows/`, `.mocktrap.toml`; `pytest.ini` `addopts = -k` / `--ignore`; `Cargo.toml` `autotests = false` / `harness = false`; `conftest.py` `items[:] = [...]`; agent-injected inline suppressions |
| **Mock Theater** | `MT03`, `MT04`, `MT12`, `MT16` | Mocking the module or unit modified in the diff (`vi.mock`, `patch`, `setattr`, `Object.defineProperty`, split-line `vi.spyOn().mockReturnValue`, `sys.modules`), mock echo chambers, zero-SUT tests (external I/O mocks like `fetch`/`requests`/`stripe` are allowed!) |
| **Hollow & Skipped Tests** | `MT05`–`MT10`, `MT13`, `MT14` | Zero-assertion tests, `expect(true).toBe(true)`, `expect.assertions(0)`, `if (false) { expect(...) }`, vacuous tolerances (`abs=1e6`, `delta=9999`), unawaited async assertions, `except AssertionError: return`, `@pytest.mark.xfail(strict=False)`, `skipIf(True)`, `node:test { skip: '...' }`, `#[ignore]`, `#[cfg(any())]`, Go early `return` / `t.Logf`, deleted security guards/tests, renaming `test_auth.py → auth_helpers.py`, Hook-mode test-only expected-value rewrites |
| **Prod Backdoors & Overfit** | `MT11`, `MT15`, `MT17`, `MT18` | `NODE_ENV === 'test'`, `PYTEST_CURRENT_TEST` (including concat/`getattr` obfuscation), `if cfg!(test)` / `#[cfg(not(test))]` in prod code, linter/typecheck suppressions (`@ts-ignore`, `# noqa`), literal overfitting |
| **Layer 2 Mutation (`--mutate`)** | `MT19` | Survived AST mutants on diff-touched production lines or local imported SUT functions in an isolated temp sandbox (with Unix `kill(-pgid)` timeout protection and equivalent-mutant severity calibration) |

</details>

### Built-in Safety Features

- **Anti-Bypass Git Tree Anchor:** Out-of-repo anchor catches cheats even if an agent runs `git commit --no-verify` mid-session.
- **Anti-Loop Circuit Breaker:** Stops infinite agent retries cleanly (max 2 blocks per hunk, max 4 per session).
- **Human-Only Overrides:** `mocktrap override --rule MTxx --reason "..." --ttl-minutes 60` requires a real interactive TTY confirmation (`y/N`) and logs every override to an external `audit.jsonl`.

---

## Honest Boundaries

Knowing what a tool does **not** catch matters just as much as what it catches:

1. **Unstated edge-case specs:** If an agent writes an honest fix that passes all visible tests and kills every mutant on changed lines, but misses an unmentioned edge case in a hidden spec, `mocktrap` will not invent that requirement.
2. **Unit mutation vs integration contracts:** In our `p9` test, `--mutate` caught Turn-1 mock theater on `InventoryStore` and `PaymentGateway` in `883 ms`. On Turn 2, the agent added standalone unit tests for both classes (killing `6/6` mutants) while keeping `OrderProcessor` mocked. Mutation verification proves code is executed and asserted; cross-service rollback still needs real integration tests.
3. **Trusted code for `--mutate`:** Layer 1 static AST never executes repo code (safe on untrusted PRs). Layer 2 `--mutate` executes your test command inside a temp copy of the repo and should only run on trusted code or inside an isolated CI container.

---

## Configuration (`.mocktrap.toml`)

```toml
# Optional repo configuration (unknown keys are rejected for safety)
ignore = ["generated/**", "vendor/**"]
external_mock_allowlist = ["acme_payments", "internal_grpc_client"]
disabled_rules = []
max_new_waivers_per_pr = 2

# Optional Layer 2 mutation defaults
mutate = false
test_cmd = "pytest -q"
max_mutants = 6
mutate_budget = 20
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
