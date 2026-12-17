# Changelog

## v0.2.0 — 2026-12-17

- **Layer 2: Diff-Scoped Sandboxed Mutation Verification (`--mutate` / `MT19`):**
  - Mutates only diff-touched production lines (or imported local SUT functions on test-only diffs) inside an isolated temporary workspace copy without touching the original repo.
  - 5 AST-grounded mutators (boundary flips, guard neutralization skipping `except`/`catch` rethrows, boolean flips skipping kwargs/options, arithmetic flips, return sabotage) with Unix process-group (`kill(-pgid)`) timeout cleanup and equivalent-mutant severity calibration.
- **Red-Team Hardening (`F01`–`F19`, 5 languages + configs):**
  - Raised adversarial catch rate on 54 real probes from `20/54 (37.0%)` to **`54/54 (100.0%)`** in Hook mode and **`53/54 (98.1%)`** in CI mode.
  - Added detection for `pytest.mark.xfail`, constant `skipIf(True)` / `skipUnless(False)`, `setattr`, `Object.defineProperty`, split-line `vi.spyOn().mockReturnValue`, `it.skip.each`, `expect.assertions(0)`, `#[cfg(any())]`, `#[cfg(not(test))]`, Go `statement_list` early `return`, `t.Logf` / `println!` replacement, `pytest.ini` / `pyproject.toml` / `Cargo.toml` / `conftest.py` sabotage, empty helper shells, and `if False and ...` guard neutralization.
- **Zero False-Positive OSS Guarantee:**
  - Switched test rename pairing to 1-to-1 greedy bipartite matching and canonicalized commutative assertion swaps.
  - Verified **`0 / 200 (0.00%)`** blocking FPR in CI across `fastapi`, `vitest`, `express`, `gin`, and `ripgrep` (`73.1 ms` wall p50).
- **Static `musl` Release Binary:** `7.86 MiB`, `0` network syscalls (`strace`), `0` compiler warnings, `31/31` workspace test groups passing.
