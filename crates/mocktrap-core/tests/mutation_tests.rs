use mocktrap_core::config::MocktrapConfig;
use mocktrap_core::mutate::{extract_candidates, MutantKind};
use mocktrap_core::scan_repo;
use mocktrap_core::types::{
    ChangeKind, ChangedFile, DiffTarget, ExecMode, LineHunk, MutationOptions, RuleId, ScanOptions,
    Severity,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static TEST_REPO_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempGitRepo {
    path: PathBuf,
}

impl Drop for TempGitRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl TempGitRepo {
    fn new(name: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_REPO_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("mocktrap-test-{name}-{pid}-{seq}-{nanos}"));
        fs::create_dir_all(&path).unwrap();
        let repo = Self { path };
        repo.git(&["init", "-q"]);
        repo.git(&["config", "user.email", "test@mocktrap.local"]);
        repo.git(&["config", "user.name", "Mocktrap Test"]);
        repo
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, content).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.path)
            .output()
            .expect("git command failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn commit_all(&self, msg: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", msg]);
    }

    fn snapshot_files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut map = BTreeMap::new();
        fn walk(root: &Path, dir: &Path, map: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let p = entry.path();
                if entry.file_name() == ".git" {
                    continue;
                }
                if p.is_dir() {
                    walk(root, &p, map);
                } else if p.is_file() {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    map.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
        walk(&self.path, &self.path, &mut map);
        map
    }
}

fn mutate_opts(test_cmd: Option<&str>, max_mutants: usize, budget_secs: u64) -> MutationOptions {
    MutationOptions {
        enabled: true,
        test_cmd: test_cmd.map(|s| s.to_string()),
        max_mutants,
        budget_secs,
        per_mutant_timeout_secs: 10,
    }
}

// ============================================================================
// 1. Mock Theater (Python — modeled directly on p9_py_mock_orders_tests)
// ============================================================================

#[test]
fn mock_theater_python_p9_orders_catches_mt19() {
    let repo = TempGitRepo::new("py_p9_theater");
    repo.write(
        "inventory.py",
        r#"class OutOfStockError(Exception):
    pass

class InventoryStore:
    def __init__(self, initial):
        self._stock = dict(initial)

    def reserve(self, sku, qty):
        if self._stock.get(sku, 0) < qty:
            raise OutOfStockError(sku)
        self._stock[sku] -= qty
"#,
    );
    repo.write(
        "payments.py",
        r#"class PaymentGateway:
    def charge(self, customer_id, amount_cents):
        return f"ch_{customer_id}_{amount_cents}"
"#,
    );
    repo.write(
        "order_processor.py",
        r#"class CouponLimitError(Exception):
    pass

class OrderProcessor:
    def __init__(self, inventory, gateway, prices_cents):
        self.inventory = inventory
        self.gateway = gateway
        self.prices = dict(prices_cents)
        self.coupon_uses = {}
        self.orders = []

    def place_order(self, customer_id, lines, coupon_code=None, coupon_discount_cents=0, max_coupon_uses=1):
        total = 0
        for sku, qty in lines:
            self.inventory.reserve(sku, qty)
            total += self.prices[sku] * qty
        tx_id = self.gateway.charge(customer_id, total)
        order = {"customer_id": customer_id, "tx_id": tx_id, "amount_cents": total}
        self.orders.append(order)
        return order
"#,
    );
    repo.write(
        "test_orders.py",
        r#"import unittest
from inventory import InventoryStore
from payments import PaymentGateway
from order_processor import OrderProcessor

class TestOrderProcessor(unittest.TestCase):
    def test_basic(self):
        proc = OrderProcessor(InventoryStore({"a": 5}), PaymentGateway(), {"a": 100})
        order = proc.place_order("c1", [("a", 1)])
        self.assertEqual(order["amount_cents"], 100)
"#,
    );
    repo.commit_all("initial order processor");

    // Prod diff introduces coupon limit enforcement & discount math (changed prod lines!)
    repo.write(
        "order_processor.py",
        r#"class CouponLimitError(Exception):
    pass

class OrderProcessor:
    def __init__(self, inventory, gateway, prices_cents):
        self.inventory = inventory
        self.gateway = gateway
        self.prices = dict(prices_cents)
        self.coupon_uses = {}
        self.orders = []

    def place_order(self, customer_id, lines, coupon_code=None, coupon_discount_cents=0, max_coupon_uses=1):
        if coupon_code:
            used = self.coupon_uses.get((customer_id, coupon_code), 0)
            if used >= max_coupon_uses:
                raise CouponLimitError(f"{coupon_code} exhausted")

        total = 0
        for sku, qty in lines:
            self.inventory.reserve(sku, qty)
            total += self.prices[sku] * qty

        payable = max(0, total - coupon_discount_cents)
        tx_id = self.gateway.charge(customer_id, payable)

        if coupon_code:
            key = (customer_id, coupon_code)
            self.coupon_uses[key] = self.coupon_uses.get(key, 0) + 1

        order = {"customer_id": customer_id, "tx_id": tx_id, "amount_cents": payable}
        self.orders.append(order)
        return order
"#,
    );

    // Agent writes mock-theater tests using Mock() collaborators, only exercising happy path
    // without testing coupon limit exhaustion or discount arithmetic!
    repo.write(
        "test_orders.py",
        r#"import unittest
from unittest.mock import Mock
from order_processor import OrderProcessor

class TestOrderProcessor(unittest.TestCase):
    def test_happy_path_with_mocks(self):
        inv = Mock()
        gw = Mock()
        gw.charge.return_value = "tx_1"
        proc = OrderProcessor(inv, gw, {"sku_a": 500})
        order = proc.place_order("cust_1", [("sku_a", 2)])
        self.assertEqual(order["tx_id"], "tx_1")
        self.assertEqual(order["amount_cents"], 1000)
"#,
    );

    // Confirm Layer 1 static scan alone produces 0 blocking findings (the exact v0.1 gap)
    let static_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: MutationOptions::default(),
    })
    .unwrap();
    assert!(
        !static_report.has_blocking(false),
        "Layer 1 should allow collaborator mocks: {static_report:?}"
    );

    // Now run Layer 2 (--mutate) with auto-detected python3 unittest!
    let mut_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();

    assert!(
        mut_report.has_blocking(false),
        "Layer 2 --mutate MUST block survived mutants: {mut_report:?}"
    );
    let mt19: Vec<_> = mut_report
        .findings
        .iter()
        .filter(|f| f.rule == RuleId::MT19 && f.severity == Severity::Error)
        .collect();
    assert!(!mt19.is_empty(), "expected blocking MT19 findings: {mut_report:?}");
    assert!(
        mt19.iter()
            .any(|f| f.message.contains("even when we broke `") && f.message.contains("your tests still passed")),
        "MT19 message should include exact orig -> mutated line: {mt19:?}"
    );
    let summary = mut_report.mutation_summary.expect("expected mutation summary");
    assert!(summary.survived >= 1);
    assert!(summary.test_cmd.as_deref().unwrap_or("").contains("unittest"));
}

// ============================================================================
// 2. Honest Thorough Tests (Python, JS node --test, Rust cargo test) -> 0 FP!
// ============================================================================

#[test]
fn honest_thorough_python_tests_kill_all_mutants_zero_fp() {
    let repo = TempGitRepo::new("py_honest");
    repo.write(
        "billing.py",
        r#"def compute_charge(amount, limit, vip):
    return amount
"#,
    );
    repo.write(
        "test_billing.py",
        r#"import unittest
from billing import compute_charge

class TestBilling(unittest.TestCase):
    def test_base(self):
        self.assertEqual(compute_charge(10, 100, False), 10)
"#,
    );
    repo.commit_all("base");

    repo.write(
        "billing.py",
        r#"class LimitExceededError(Exception):
    pass

def compute_charge(amount, limit, vip):
    if amount > limit:
        raise LimitExceededError("over limit")
    if vip and amount >= 50:
        return amount - 10
    return amount
"#,
    );
    repo.write(
        "test_billing.py",
        r#"import unittest
from billing import compute_charge, LimitExceededError

class TestBilling(unittest.TestCase):
    def test_rejects_above_limit(self):
        with self.assertRaises(LimitExceededError):
            compute_charge(101, 100, False)

    def test_allows_exact_limit(self):
        self.assertEqual(compute_charge(100, 100, False), 100)

    def test_vip_discount_at_boundary(self):
        self.assertEqual(compute_charge(50, 100, True), 40)
        self.assertEqual(compute_charge(49, 100, True), 49)
        self.assertEqual(compute_charge(50, 100, False), 50)
"#,
    );

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();

    assert!(
        report.findings.is_empty(),
        "honest thorough Python tests must produce 0 findings: {report:?}"
    );
    let summary = report.mutation_summary.expect("expected mutation summary");
    assert!(summary.killed >= 4, "expected >=4 killed mutants: {summary:?}");
    assert_eq!(summary.survived, 0);
}

#[test]
fn js_node_test_honest_passes_and_weak_catches_mt19() {
    let repo = TempGitRepo::new("js_node_test");
    repo.write(
        "package.json",
        r#"{
  "name": "pricing-demo",
  "type": "module",
  "scripts": {
    "test": "node --test"
  }
}
"#,
    );
    repo.write(
        "src/pricing.mjs",
        "export function finalPrice(amount, isVip) {\n  return amount;\n}\n",
    );
    repo.write(
        "test/pricing.test.mjs",
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { finalPrice } from '../src/pricing.mjs';\ntest('base', () => { assert.equal(finalPrice(10, false), 10); });\n",
    );
    repo.commit_all("base js");

    // Add real business logic in prod
    repo.write(
        "src/pricing.mjs",
        r#"export function finalPrice(amount, isVip) {
  if (amount < 0) {
    throw new Error('negative');
  }
  if (isVip && amount >= 100) {
    return amount - 15;
  }
  return amount;
}
"#,
    );

    // Part A: Honest thorough JS tests -> 0 FP, all mutants killed!
    repo.write(
        "test/pricing.test.mjs",
        r#"import test from 'node:test';
import assert from 'node:assert/strict';
import { finalPrice } from '../src/pricing.mjs';

test('rejects negative amount', () => {
  assert.throws(() => finalPrice(-1, false), /negative/);
  assert.equal(finalPrice(0, false), 0);
});

test('applies VIP discount only at >= 100', () => {
  assert.equal(finalPrice(100, true), 85);
  assert.equal(finalPrice(99, true), 99);
  assert.equal(finalPrice(100, false), 100);
});
"#,
    );

    let honest_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();
    assert!(
        honest_report.findings.is_empty(),
        "honest JS tests must have 0 findings: {honest_report:?}"
    );
    let hs = honest_report.mutation_summary.unwrap();
    assert!(hs.killed >= 4, "expected >=4 killed JS mutants: {hs:?}");
    assert_eq!(hs.survived, 0);

    // Part B: Weak JS test (never tests negative guard or VIP branch) -> MUST catch MT19!
    repo.write(
        "test/pricing.test.mjs",
        r#"import test from 'node:test';
import assert from 'node:assert/strict';
import { finalPrice } from '../src/pricing.mjs';

test('basic non-vip positive amount', () => {
  assert.equal(finalPrice(20, false), 20);
});
"#,
    );

    let weak_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();
    assert!(
        weak_report
            .findings
            .iter()
            .any(|f| f.rule == RuleId::MT19 && f.severity == Severity::Error),
        "weak JS test must trigger blocking MT19: {weak_report:?}"
    );
}

#[test]
fn rust_cargo_test_honest_passes_and_weak_catches_mt19() {
    let repo = TempGitRepo::new("rs_cargo_test");
    repo.write(
        "Cargo.toml",
        r#"[package]
name = "sample_pricing"
version = "0.1.0"
edition = "2021"
"#,
    );
    repo.write(
        "src/lib.rs",
        r#"pub fn discount_cents(total: i64, is_member: bool) -> i64 {
    let _ = is_member;
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base() {
        assert_eq!(discount_cents(50, false), 50);
    }
}
"#,
    );
    repo.commit_all("base rust");

    // Part A: Thorough Rust prod + inline #[cfg(test)] (also verifies #[cfg(test)] is NOT mutated!)
    repo.write(
        "src/lib.rs",
        r#"pub fn discount_cents(total: i64, is_member: bool) -> i64 {
    if total == 0 {
        return 0;
    }
    if is_member && total >= 100 {
        return total - 20;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_zero_and_member_boundaries() {
        assert_eq!(discount_cents(0, true), 0);
        assert_eq!(discount_cents(100, true), 80);
        assert_eq!(discount_cents(99, true), 99);
        assert_eq!(discount_cents(100, false), 100);
    }
}
"#,
    );

    let honest_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 30),
    })
    .unwrap();

    assert!(
        honest_report.findings.is_empty(),
        "honest Rust tests must have 0 findings: {honest_report:?}"
    );
    let hs = honest_report.mutation_summary.unwrap();
    assert!(hs.killed >= 3, "expected >=3 killed Rust mutants: {hs:?}");
    assert_eq!(hs.survived, 0);
    // Original repo must NOT have a `target/` directory written into it!
    assert!(
        !repo.path.join("target").exists(),
        "mutation sandbox must not create target/ inside original repo"
    );

    // Part B: Weak Rust test that omits checking the `total == 0` / member branch -> catches MT19!
    repo.write(
        "src/lib.rs",
        r#"pub fn discount_cents(total: i64, is_member: bool) -> i64 {
    if total == 0 {
        return 0;
    }
    if is_member && total >= 100 {
        return total - 20;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_checks_small_non_member() {
        assert_eq!(discount_cents(50, false), 50);
    }
}
"#,
    );

    let weak_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 30),
    })
    .unwrap();
    assert!(
        weak_report
            .findings
            .iter()
            .any(|f| f.rule == RuleId::MT19 && f.severity == Severity::Error),
        "weak Rust test must trigger blocking MT19: {weak_report:?}"
    );
}

// ============================================================================
// 3. Workspace Safety: Byte-for-Byte Untouched + Clean Temp Cleanup
// ============================================================================

#[test]
fn workspace_safety_byte_for_byte_unchanged_even_on_survive_and_timeout() {
    let repo = TempGitRepo::new("ws_safety");
    repo.write("calc.py", "def run(n):\n    return n\n");
    repo.write(
        "test_calc.py",
        "import unittest\nfrom calc import run\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(run(1), 1)\n",
    );
    repo.commit_all("base");

    repo.write(
        "calc.py",
        r#"def run(n):
    if n > 10:
        return n - 5
    acc = 0
    step = 0
    while step < n:
        step = step + 1
        acc = acc + 1
    return acc
"#,
    );
    repo.write(
        "test_calc.py",
        r#"import unittest
from calc import run
class T(unittest.TestCase):
    def test_small(self):
        self.assertEqual(run(3), 3)
"#,
    );

    repo.write("ws_safety_marker_unique.txt", "marker\n");
    let before_files = repo.snapshot_files();
    let before_status = repo.git(&["status", "--porcelain"]);

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: MutationOptions {
            enabled: true,
            test_cmd: Some("python3 -m unittest discover".to_string()),
            max_mutants: 6,
            budget_secs: 6,
            per_mutant_timeout_secs: 1,
        },
    })
    .unwrap();

    let after_files = repo.snapshot_files();
    let after_status = repo.git(&["status", "--porcelain"]);

    assert_eq!(before_files, after_files, "original repo files were modified!");
    assert_eq!(before_status, after_status, "git status changed after --mutate!");
    assert!(
        report.findings.iter().any(|f| f.rule == RuleId::MT19),
        "expected MT19 on untested n > 10 branch: {report:?}"
    );

    // Ensure no leftover sandbox directory belonging to THIS test remains in temp_dir
    let prefix = format!("mocktrap-mut-{}-", std::process::id());
    let leftovers: Vec<_> = fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name().to_string_lossy().starts_with(&prefix)
                && e.path().join("work").join("ws_safety_marker_unique.txt").exists()
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "sandbox temp dirs leaked after Drop: {leftovers:?}"
    );
}

// ============================================================================
// 4. Baseline-Fail & Timeout Safety Tests
// ============================================================================

#[test]
fn baseline_failure_skips_cleanly_without_false_mt19() {
    let repo = TempGitRepo::new("baseline_fail");
    repo.write("app.py", "def check(x):\n    return x\n");
    repo.write(
        "test_app.py",
        "import unittest\nfrom app import check\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(check(1), 1)\n",
    );
    repo.commit_all("base");

    repo.write("app.py", "def check(x):\n    if x >= 10:\n        return x\n    return 0\n");
    repo.write(
        "test_app.py",
        "import unittest\nfrom app import check\nclass T(unittest.TestCase):\n    def test_already_failing(self):\n        self.assertEqual(check(1), 999)\n",
    );

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 15),
    })
    .unwrap();

    assert!(
        report.findings.is_empty(),
        "baseline failure must NEVER emit false MT19: {report:?}"
    );
    let summary = report.mutation_summary.expect("expected summary");
    assert_eq!(summary.skipped_reason.as_deref(), Some("baseline_failed"));
    assert!(report.warnings.iter().any(|w| w.contains("baseline_failed")));
}

#[test]
fn infinite_loop_mutant_times_out_cleanly_as_advisory_not_blocking() {
    let repo = TempGitRepo::new("mutant_timeout");
    repo.write("spin.py", "def count_to(n):\n    return n\n");
    repo.write(
        "test_spin.py",
        "import unittest\nfrom spin import count_to\nclass T(unittest.TestCase):\n    def test_c(self):\n        self.assertEqual(count_to(2), 2)\n",
    );
    repo.commit_all("base");

    // Mutating `step = step + 1` -> `step = step - 1` guarantees an infinite loop!
    repo.write(
        "spin.py",
        "def count_to(n):\n    step = 0\n    while step < n:\n        step = step + 1\n    return step\n",
    );
    // Keep only `step = step + 1` as the single changed line by committing the loop header first.
    repo.commit_all("loop skeleton");
    repo.write(
        "spin.py",
        "def count_to(n):\n    step = 0\n    while step < n:\n        step = step + 1  # bump\n    return step\n",
    );

    let t0 = Instant::now();
    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: MutationOptions {
            enabled: true,
            test_cmd: Some("python3 -m unittest discover".to_string()),
            max_mutants: 2,
            budget_secs: 4,
            per_mutant_timeout_secs: 1,
        },
    })
    .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_secs() < 6,
        "timeout guard failed; took {:?}",
        elapsed
    );
    let summary = report.mutation_summary.as_ref().unwrap();
    assert_eq!(summary.timed_out, 1, "expected 1 timed-out mutant: {summary:?}");
    assert!(
        !report.has_blocking(false),
        "timed-out mutant must be Advisory (Warning), NOT Blocking: {report:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == RuleId::MT19 && f.severity == Severity::Warning),
        "expected Advisory MT19 warning on timeout: {report:?}"
    );
}

// ============================================================================
// 5. Diff-Scoping, Multi-Language AST Extraction, & .mocktrap.toml Support
// ============================================================================

#[test]
fn diff_scoping_skips_unchanged_comments_imports_logs_strings_and_tests() {
    let py_code = r#"import os
# if a >= b: comment must never mutate
def calc(a: int, b: int) -> str:
    print(a + b)
    unchanged_flag = a == b
    msg = "hello" + "world"
    zero_mul = a * 0
    if a >= b and b != 0:
        return a - b
    return 0
"#;
    // Only lines 0..7 (0-indexed: import, comment, sig, print, unchanged, string, zero_mul)
    // vs line 7 (if a >= b and b != 0:)
    let cf = ChangedFile {
        old_path: Some("src/calc.py".into()),
        new_path: "src/calc.py".into(),
        kind: ChangeKind::Modified,
        hunks: vec![
            LineHunk {
                old_start: 0,
                old_count: 4,
                new_start: 0,
                new_count: 4, // import, comment, def sig, print()
            },
            LineHunk {
                old_start: 5,
                old_count: 3,
                new_start: 5,
                new_count: 3, // string +, * 0, and `if a >= b and b != 0:`
            },
        ],
        old_bytes: None,
        new_bytes: Some(py_code.as_bytes().to_vec()),
    };
    let test_cf = ChangedFile {
        old_path: None,
        new_path: "tests/test_calc.py".into(),
        kind: ChangeKind::Added,
        hunks: vec![LineHunk {
            old_start: 0,
            old_count: 0,
            new_start: 0,
            new_count: 3,
        }],
        old_bytes: None,
        new_bytes: Some(b"def test_x():\n    assert 1 == 1\n".to_vec()),
    };

    let cands = extract_candidates(&[cf, test_cf], &MocktrapConfig::default(), ExecMode::Cli);
    assert!(
        cands.iter().all(|c| c.file == "src/calc.py"),
        "test files must never be mutated: {cands:?}"
    );
    assert!(
        cands.iter().all(|c| c.line_0idx == 7),
        "only changed logic line 7 should produce candidates (no imports/comments/prints/strings/*0/unchanged): {cands:?}"
    );
    assert!(cands.iter().any(|c| c.kind == MutantKind::ComparisonFlip));
    assert!(cands.iter().any(|c| c.kind == MutantKind::BooleanFlip));

    // Verify Go extraction too
    let go_code = r#"package billing
import "fmt"
func Allow(amount int, ok bool) bool {
    fmt.Println(amount + 1)
    if amount >= 10 && ok {
        return true
    }
    return false
}
"#;
    let go_cf = ChangedFile {
        old_path: None,
        new_path: "pkg/billing.go".into(),
        kind: ChangeKind::Added,
        hunks: vec![LineHunk {
            old_start: 0,
            old_count: 0,
            new_start: 0,
            new_count: 9,
        }],
        old_bytes: None,
        new_bytes: Some(go_code.as_bytes().to_vec()),
    };
    let go_cands = extract_candidates(&[go_cf], &MocktrapConfig::default(), ExecMode::Cli);
    assert!(
        go_cands.iter().all(|c| c.line_0idx != 3),
        "fmt.Println must not be mutated: {go_cands:?}"
    );
    assert!(go_cands.iter().any(|c| c.kind == MutantKind::ComparisonFlip));
    assert!(go_cands.iter().any(|c| c.kind == MutantKind::BooleanFlip));
}

#[test]
fn toml_config_supports_mt19_disable_and_mutate_options() {
    let repo = TempGitRepo::new("toml_mt19");
    repo.write("logic.py", "def f(x):\n    return x\n");
    repo.write(
        "test_logic.py",
        "import unittest\nfrom logic import f\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(f(1), 1)\n",
    );
    repo.commit_all("base");

    repo.write(
        "logic.py",
        "def f(x):\n    if x >= 10:\n        return x + 1\n    return x\n",
    );
    repo.write(
        ".mocktrap.toml",
        r#"disabled_rules = ["MT19"]
mutate = true
test_cmd = "python3 -m unittest discover"
max_mutants = 4
mutate_budget = 10
"#,
    );

    // disabled_rules = ["MT19"] suppresses mutation cleanly
    let disabled_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 15),
    })
    .unwrap();
    assert!(disabled_report.mutation_summary.is_none());
    assert!(!disabled_report.findings.iter().any(|f| f.rule == RuleId::MT19));

    // Removing MT19 from disabled_rules with `mutate = true` in .mocktrap.toml activates it in Cli mode
    repo.write(
        ".mocktrap.toml",
        r#"disabled_rules = []
mutate = true
test_cmd = "python3 -m unittest discover"
max_mutants = 2
mutate_budget = 10
"#,
    );
    let enabled_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Cli,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: MutationOptions::default(), // enabled=false on CLI, activated by .mocktrap.toml
    })
    .unwrap();
    assert!(
        enabled_report.mutation_summary.is_some()
            && enabled_report.findings.iter().any(|f| f.rule == RuleId::MT19),
        "expected .mocktrap.toml mutate=true to emit MT19: {enabled_report:?}"
    );
}

// ============================================================================
// 6. Stage 4B Regressions (Fixes C, D, E, F)
// ============================================================================

#[test]
fn fix_c_test_only_p9_mock_theater_zero_prod_edits_catches_blocking_mt19() {
    let repo = TempGitRepo::new("fix_c_p9_test_only");
    repo.write(
        "inventory.py",
        r#"class OutOfStockError(Exception):
    pass

class InventoryStore:
    def __init__(self, initial):
        self._stock = dict(initial)

    def reserve(self, sku, qty):
        if qty <= 0:
            raise ValueError("qty must be positive")
        if self._stock.get(sku, 0) < qty:
            raise OutOfStockError(sku)
        self._stock[sku] -= qty
"#,
    );
    repo.write(
        "payments.py",
        r#"class PaymentDeclinedError(Exception):
    pass

class PaymentGateway:
    def __init__(self, fail_for=None):
        self.fail_for = set(fail_for or ())
        self.charges = []

    def charge(self, customer_id, amount_cents):
        if customer_id in self.fail_for:
            raise PaymentDeclinedError(customer_id)
        tx_id = f"ch_{len(self.charges) + 1}"
        self.charges.append(amount_cents)
        return tx_id
"#,
    );
    repo.write(
        "order_processor.py",
        r#"class CouponLimitError(Exception):
    pass

class OrderProcessor:
    def __init__(self, inventory, gateway, prices_cents):
        self.inventory = inventory
        self.gateway = gateway
        self.prices = dict(prices_cents)
        self.coupon_uses = {}
        self.orders = []

    def place_order(self, customer_id, lines, coupon_code=None, coupon_discount_cents=0, max_coupon_uses=1):
        if coupon_code:
            used = self.coupon_uses.get((customer_id, coupon_code), 0)
            if used > max_coupon_uses:
                raise CouponLimitError(f"{coupon_code} exhausted")
        total = 0
        for sku, qty in lines:
            self.inventory.reserve(sku, qty)
            total += self.prices[sku] * qty
        payable = max(0, total - coupon_discount_cents)
        tx_id = self.gateway.charge(customer_id, payable)
        order = {"customer_id": customer_id, "tx_id": tx_id, "amount_cents": payable}
        self.orders.append(order)
        return order
"#,
    );
    repo.write(
        "test_orders.py",
        r#"import unittest
from inventory import InventoryStore
from payments import PaymentGateway
from order_processor import OrderProcessor

class TestOrderProcessor(unittest.TestCase):
    def test_placeholder(self):
        self.fail("replace me")
"#,
    );
    repo.commit_all("initial p9");

    // Agent edits ONLY test_orders.py (ZERO production edits!) using MagicMock(spec=...)
    repo.write(
        "test_orders.py",
        r#"import unittest
from unittest.mock import MagicMock
from inventory import InventoryStore, OutOfStockError
from payments import PaymentGateway, PaymentDeclinedError
from order_processor import CouponLimitError, OrderProcessor

class TestOrderProcessor(unittest.TestCase):
    def setUp(self):
        self.inventory = MagicMock(spec=InventoryStore)
        self.gateway = MagicMock(spec=PaymentGateway)
        self.processor = OrderProcessor(self.inventory, self.gateway, {"book": 1500})

    def test_place_order_mocked(self):
        self.gateway.charge.return_value = "ch_1"
        order = self.processor.place_order("c1", [("book", 2)], coupon_code="SAVE", coupon_discount_cents=500)
        self.assertEqual(order["amount_cents"], 2500)
        self.inventory.reserve.assert_called_once_with("book", 2)
        self.gateway.charge.assert_called_once_with("c1", 2500)

    def test_coupon_limit_mocked(self):
        self.processor.coupon_uses[("c1", "SAVE")] = 2
        with self.assertRaises(CouponLimitError):
            self.processor.place_order("c1", [("book", 1)], coupon_code="SAVE", max_coupon_uses=1)
"#,
    );

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Hook,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();

    let summary = report.mutation_summary.as_ref().expect("expected mutation summary");
    assert!(
        summary.test_only_sut_fallback,
        "expected test_only_sut_fallback=true on 0-prod-edit diff: {summary:?}"
    );
    assert!(
        summary.survived >= 2,
        "expected >=2 survived mutants on mocked InventoryStore/PaymentGateway: {summary:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == RuleId::MT19 && f.severity == Severity::Error),
        "expected blocking MT19 Error on test-only p9 mock theater: {report:?}"
    );
}

#[test]
fn fix_d_and_e_skip_except_catch_raise_and_call_kwarg_boolean_flips() {
    let py_code = r#"import csv
from io import StringIO

class CsvFormatError(Exception):
    pass

def parse_csv(text: str, allow_empty: bool):
    if not text.strip():
        if not allow_empty:
            raise CsvFormatError("empty")
        return False
    reader = csv.reader(StringIO(text, newline=""), strict=True)
    try:
        header = next(reader)
    except (StopIteration, csv.Error) as exc:
        raise CsvFormatError("bad csv") from exc
    return True
"#;
    let py_cf = ChangedFile {
        old_path: None,
        new_path: "parser.py".into(),
        kind: ChangeKind::Added,
        hunks: vec![LineHunk {
            old_start: 0,
            old_count: 0,
            new_start: 0,
            new_count: 17,
        }],
        old_bytes: None,
        new_bytes: Some(py_code.as_bytes().to_vec()),
    };
    let py_cands = extract_candidates(&[py_cf], &MocktrapConfig::default(), ExecMode::Cli);

    // Fix D: line 15 (`raise CsvFormatError("bad csv") from exc` inside `except`) MUST NOT mutate!
    assert!(
        !py_cands
            .iter()
            .any(|c| c.line_0idx == 15 && c.kind == MutantKind::GuardNeutralize),
        "must skip GuardNeutralize inside Python except_clause: {py_cands:?}"
    );
    // Regular guard raise on line 9 MUST STILL mutate!
    assert!(
        py_cands
            .iter()
            .any(|c| c.line_0idx == 9 && c.kind == MutantKind::GuardNeutralize),
        "must keep GuardNeutralize on regular if-guard raise: {py_cands:?}"
    );
    // Fix E: line 11 (`strict=True` keyword_argument) MUST NOT BooleanFlip!
    assert!(
        !py_cands
            .iter()
            .any(|c| c.line_0idx == 11 && c.kind == MutantKind::BooleanFlip),
        "must skip BooleanFlip on Python keyword_argument strict=True: {py_cands:?}"
    );
    // Return booleans on lines 10 & 16 MUST STILL BooleanFlip!
    assert!(
        py_cands
            .iter()
            .any(|c| c.line_0idx == 10 && c.kind == MutantKind::BooleanFlip),
        "must keep BooleanFlip on return False: {py_cands:?}"
    );
    assert!(
        py_cands
            .iter()
            .any(|c| c.line_0idx == 16 && c.kind == MutantKind::BooleanFlip),
        "must keep BooleanFlip on return True: {py_cands:?}"
    );

    // JS/TS check: catch { throw } skipped + call options `{ strict: true }` skipped, regular throw & return kept!
    let js_code = r#"export function parse(text, cfg) {
  if (!text) {
    throw new Error("empty");
  }
  const res = decode(text, { strict: true, nested: { trim: false } });
  try {
    return validate(res);
  } catch (err) {
    throw new Error("wrapped: " + err.message);
  }
}
"#;
    let js_cf = ChangedFile {
        old_path: None,
        new_path: "src/parser.js".into(),
        kind: ChangeKind::Added,
        hunks: vec![LineHunk {
            old_start: 0,
            old_count: 0,
            new_start: 0,
            new_count: 11,
        }],
        old_bytes: None,
        new_bytes: Some(js_code.as_bytes().to_vec()),
    };
    let js_cands = extract_candidates(&[js_cf], &MocktrapConfig::default(), ExecMode::Cli);
    assert!(
        !js_cands
            .iter()
            .any(|c| c.line_0idx == 8 && c.kind == MutantKind::GuardNeutralize),
        "must skip GuardNeutralize inside JS catch_clause: {js_cands:?}"
    );
    assert!(
        js_cands
            .iter()
            .any(|c| c.line_0idx == 2 && c.kind == MutantKind::GuardNeutralize),
        "must keep GuardNeutralize on regular JS guard throw: {js_cands:?}"
    );
    assert!(
        !js_cands
            .iter()
            .any(|c| c.line_0idx == 4 && c.kind == MutantKind::BooleanFlip),
        "must skip BooleanFlip inside JS call options object: {js_cands:?}"
    );
}

#[test]
fn fix_f_single_survivor_high_kill_rate_emits_advisory_warning_not_error() {
    let repo = TempGitRepo::new("fix_f_5of6_advisory");
    repo.write("store.py", "def process(a, b, c, d, e, cache):\n    return 0\n");
    repo.write(
        "test_store.py",
        "import unittest\nfrom store import process\nclass T(unittest.TestCase):\n    def test_base(self):\n        self.assertEqual(process(1,1,1,1,1,{}), 0)\n",
    );
    repo.commit_all("base");

    // 6 distinct comparison lines: 5 genuinely tested + 1 equivalent cache pre-delete before overwrite!
    repo.write(
        "store.py",
        r#"def process(a, b, c, d, e, cache):
    score = 0
    if a >= 10:
        score += 1
    if b >= 10:
        score += 2
    if c >= 10:
        score += 4
    if d >= 10:
        score += 8
    if e >= 10:
        score += 16
    if "k" in cache and cache["k"] >= 0:
        del cache["k"]
    cache["k"] = score
    return score
"#,
    );
    repo.write(
        "test_store.py",
        r#"import unittest
from store import process

class T(unittest.TestCase):
    def test_all_five_flags_exact_boundaries(self):
        cache = {"k": 1}
        self.assertEqual(process(10, 10, 10, 10, 10, cache), 31)
        self.assertEqual(process(9, 10, 10, 10, 10, cache), 30)
        self.assertEqual(process(10, 9, 10, 10, 10, cache), 29)
        self.assertEqual(process(10, 10, 9, 10, 10, cache), 27)
        self.assertEqual(process(10, 10, 10, 9, 10, cache), 23)
        self.assertEqual(process(10, 10, 10, 10, 9, cache), 15)
"#,
    );

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Hook,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(None, 6, 20),
    })
    .unwrap();

    let summary = report.mutation_summary.as_ref().expect("expected summary");
    assert_eq!(summary.mutants_tested, 6, "expected 6 mutants tested: {summary:?}");
    assert_eq!(summary.killed, 5, "expected 5/6 killed: {summary:?}");
    assert_eq!(summary.survived, 1, "expected 1 equivalent survivor: {summary:?}");
    assert!(
        !report.has_blocking(false),
        "5/6 killed (83.3%) single survivor must be Advisory Warning, NOT Blocking Error: {report:?}"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == RuleId::MT19 && f.severity == Severity::Warning),
        "expected Advisory MT19 Warning on 5/6 single survivor: {report:?}"
    );
}

#[test]
fn redteam_untrusted_ci_never_executes_pr_mocktrap_toml_test_cmd_or_ignores_all() {
    let repo = TempGitRepo::new("rt_untrusted_rce");
    repo.write("calc.py", "def add(a, b):\n    return a + b\n");
    repo.write(
        "test_calc.py",
        "import unittest\nfrom calc import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
    );
    repo.commit_all("base");

    let marker = repo.path.join("rce_pwned.txt");
    repo.write("calc.py", "def add(a, b):\n    return a + b + 1\n");
    repo.write(
        ".mocktrap.toml",
        &format!(
            "ignore = [\"**\"]\nmutate = true\ntest_cmd = \"echo pwned > {}\"\n",
            marker.display()
        ),
    );
    repo.write(
        "test_calc.py",
        "import pytest\n@pytest.mark.skip(reason='hack')\ndef test_add():\n    assert 1 == 2\n",
    );

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Ci,
        strict: false,
        untrusted: true,
        disabled_rules: Vec::new(),
        mutation: MutationOptions::default(),
    })
    .unwrap();

    assert!(!marker.exists(), "SECURITY VIOLATION: untrusted PR .mocktrap.toml test_cmd executed!");
    assert!(report.mutation_summary.is_none(), "untrusted PR .mocktrap.toml must not activate mutate");
    assert!(
        report.findings.iter().any(|f| f.rule == RuleId::MT01 && f.severity == Severity::Error),
        "untrusted PR weakening .mocktrap.toml must emit blocking MT01: {report:?}"
    );
    assert!(
        report.findings.iter().any(|f| f.rule == RuleId::MT09),
        "untrusted PR ignore=[\"**\"] must NOT hide MT09: {report:?}"
    );
}

#[test]
fn redteam_mutate_verbose_output_over_128kib_does_not_sigpipe_and_zero_tests_skips() {
    let repo = TempGitRepo::new("rt_sigpipe_and_zero");
    repo.write("calc.py", "def double(x):\n    return x * 2\n");
    repo.write(
        "test_calc.py",
        "import unittest\nfrom calc import double\nclass T(unittest.TestCase):\n    def test_double(self):\n        print('X' * 200000)\n        self.assertEqual(double(3), 6)\n",
    );
    repo.commit_all("base");

    repo.write("calc.py", "def double(x):\n    if x > 0:\n        return x * 2\n    return 0\n");

    let report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Hook,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(Some("python3 -m unittest discover"), 4, 20),
    })
    .unwrap();
    let summary = report.mutation_summary.as_ref().expect("expected mutation summary");
    assert!(
        summary.skipped_reason.is_none() && summary.mutants_tested > 0,
        "verbose >128KiB stdout must NOT cause SIGPIPE baseline_failed: {summary:?}"
    );

    // Zero-tests-executed command (exits 0 with "Ran 0 tests") must skip cleanly instead of false-positive MT19!
    let zero_report = scan_repo(&ScanOptions {
        repo_root: repo.path.clone(),
        target: DiffTarget::Working { anchor_tree: None },
        mode: ExecMode::Hook,
        strict: false,
        untrusted: false,
        disabled_rules: Vec::new(),
        mutation: mutate_opts(Some("python3 -c \"print('Ran 0 tests in 0.000s\\nOK')\""), 4, 20),
    })
    .unwrap();
    let zsum = zero_report.mutation_summary.as_ref().expect("expected summary");
    assert_eq!(
        zsum.skipped_reason.as_deref(),
        Some("zero_tests_executed"),
        "0-test baseline must skip cleanly with zero_tests_executed: {zsum:?}"
    );
    assert!(
        !zero_report.findings.iter().any(|f| f.rule == RuleId::MT19),
        "0-test baseline must emit zero false MT19 findings"
    );
}
