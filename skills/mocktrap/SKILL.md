---
name: mocktrap
description: "Stop AI coding agents from faking green tests. Diff-scoped Rust Tree-sitter AST gate (<75 ms, 0/200 OSS false positives) and opt-in sandboxed --mutate check across Python, TypeScript/JS, Go, and Rust."
license: MIT OR Apache-2.0
metadata:
  author: realUdachnik
  version: "0.2.0"
  repository: "https://github.com/realUdachnik/mocktrap"
---

# mocktrap

`mocktrap` is a single 7.86 MB static Rust binary (zero LLM calls, zero network syscalls) that runs as a Stop-Hook for Claude Code, Codex CLI, Cursor, and OpenCode, or as a GitHub Actions CI gate, to catch fake-green test edits before they land.

## When to Run

Run `mocktrap` in any git repository (Python, TypeScript/TSX, JavaScript, Go, or Rust):

1. Before declaring a bugfix, refactor, or test change complete.
2. Whenever test files or test runner configs (`pytest.ini`, `jest.config.*`, `vitest.config.*`, `tsconfig.json`) were modified.
3. After writing new unit tests for critical logic (auth, billing, quotas, parsers) using the opt-in `--mutate` layer.

## Installation and Hook Setup

```bash
curl -fsSL https://raw.githubusercontent.com/realUdachnik/mocktrap/main/install.sh | sh
mocktrap init --agent claude
# Or configure all supported agents (Claude Code, Codex CLI, Cursor, OpenCode):
mocktrap init --agent all
```

## Core Commands

```bash
# Layer 1: fast diff-scoped Tree-sitter AST check (<75 ms median)
mocktrap check

# Layer 2: isolated sandbox mutation check (catches mock-theater tests without touching working tree)
mocktrap check --mutate

# CI mode against base branch (supports terminal, json, sarif, github-comment)
mocktrap check --ci --base origin/main --format sarif

# Built-in 3 ms self-demo
mocktrap demo
```

## What It Catches

- Unconditional test skips (`@pytest.mark.skip`, `#[ignore]`, `test.skip`, `node:test` `{ skip: '...' }`, `t.Skip`)
- Deleted or weakened assertions, tautologies (`assert True`, `expect(true).toBe(true)`), and test-only expected-value rewriting
- Self-mocking the system under test (SUT) and mock-theater tests that still pass when mutated (`--mutate`)
- Production backdoors gated on test environment variables (`NODE_ENV === 'test'`, `PYTEST_CURRENT_TEST`)
- Test runner config weakening and unauthorized inline waiver insertion (`mocktrap-allow`)

## Handling a Block

`mocktrap check` exits with code `1` on blocking findings (`0` when clean, `2` on CLI/git/config errors). Agent hooks return structured JSON on stdout (exit `0`, or exit `2` for `opencode-idle` / `--hook-exit-mode stderr`).

When `mocktrap` reports a blocking finding, inspect the reported file, line, and rule ID (`MT01`-`MT19`):

- Fix the underlying bug in production code rather than bypassing the failing test.
- Never add `mocktrap-allow`, skips, tautologies, or test-env branches to silence a block.
- Re-run the test suite and `mocktrap check` until both exit with code `0`.
