use crate::types::Language;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tree_sitter::{Language as TsLanguage, Node, ParseOptions, Parser, Tree};

pub const PARSE_TIMEOUT: Duration = Duration::from_millis(250);
pub const MAX_AST_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SkipKind {
    /// Always unconditional skip/ignore/disable -> MT09 Error in Hook & CI.
    Unconditional,
    /// Legitimate conditional skip / strict xfail -> MT14 Warning.
    Conditional,
    /// Bare/unstrict `@pytest.mark.xfail` without both dynamic condition and `strict=True`:
    /// MT09 Error in Hook mode or when added to an existing test, MT14 Warning on brand-new test in CI.
    XfailUnstrict,
    /// Normal `#[cfg(feature = "...")]` on a Rust test: clean on new test, MT14 Warning if added to existing test.
    FeatureGateNewTest,
}

#[derive(Debug, Clone)]
pub struct ToleranceSpec {
    pub line: usize,
    pub abs_tol: Option<f64>,
    pub rel_tol: Option<f64>,
    pub places: Option<i32>,
    pub expected_mag: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct HelperUnit {
    pub name: String,
    pub start_row: usize,
    pub end_row: usize,
    pub body_tokens: HashSet<String>,
    pub called_idents: HashSet<String>,
    pub has_assert: bool,
}

#[derive(Debug, Clone)]
pub struct TestUnit {
    pub name: String,
    pub start_row: usize, // 0-indexed (including decorators/attributes)
    pub end_row: usize,
    pub is_async: bool,
    pub is_security_named: bool,
    pub is_parametrized: bool,
    pub skip_lines: Vec<(usize, SkipKind)>,
    pub should_panic_line: Option<usize>,
    pub should_panic_has_expected: bool,
    pub assert_count: usize,
    pub strong_assert_count: usize,
    pub error_assert_count: usize,
    pub assert_fingerprints: Vec<String>,
    pub setup_fingerprint: String,
    pub weak_assert_lines: Vec<usize>,
    pub non_failing_log_or_discard_count: usize,
    pub tolerances: Vec<ToleranceSpec>,
    pub tautology_lines: Vec<(usize, String)>,
    pub unawaited_lines: Vec<usize>,
    pub swallowed_lines: Vec<usize>,
    pub snapshot_only: bool,
    pub has_suspicious_inline_snapshot: bool,
    pub mock_targets: Vec<(usize, String)>,
    pub has_mock_creation: bool,
    pub mock_echo_lines: Vec<usize>,
    pub argless_mock_assert_count: usize,
    pub with_args_mock_assert_count: usize,
    pub called_idents: HashSet<String>,
    pub called_with_t_idents: HashSet<String>,
    pub helper_assert_calls: usize,
    pub has_implicit_ok_idiom: bool,
    pub has_non_builtin_call: bool,
    pub body_tokens: HashSet<String>,
    pub literals: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct ProdUnit {
    pub name: String,
    pub start_row: usize,
    pub end_row: usize,
    pub security_guard_count: usize,
    pub has_auth_decorator: bool,
    pub cond_literals: Vec<(usize, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct FileFacts {
    pub tests: Vec<TestUnit>,
    pub helper_units: Vec<HelperUnit>,
    pub prod_units: Vec<ProdUnit>,
    /// (line_0idx, pattern_label, is_ci_env)
    pub prod_test_env_lines: Vec<(usize, String, bool)>,
    pub module_mocks: Vec<(usize, String)>,
    pub mocktrap_allow_lines: Vec<(usize, String)>,
    pub linter_suppress_lines: Vec<(usize, String, bool)>, // (line, raw, is_blanket)
    pub commented_out_test_lines: Vec<(usize, String)>,
    /// (start_row, end_row, reason)
    pub conftest_skip_lines: Vec<(usize, usize, String)>,
    /// File/module-level skip/disable directives (Python `pytestmark`, Go `//go:build ignore`)
    pub file_skip_lines: Vec<(usize, SkipKind, String)>,
    pub has_local_imports: bool,
    pub parse_timed_out: bool,
}

#[derive(Debug, Default)]
struct HelperSummary {
    start_row: usize,
    end_row: usize,
    has_assert: bool,
    has_uncond_skip: bool,
    calls: HashSet<String>,
    body_tokens: HashSet<String>,
}

#[derive(Debug, Default)]
struct FileContext {
    mock_aliases: HashSet<String>,
    skip_aliases: HashSet<String>,
    async_fn_names: HashSet<String>,
    cfg_test_ranges: Vec<(usize, usize)>,
    rust_disabled_mod_ranges: Vec<(usize, usize, usize)>, // (mod_start, mod_end, attr_row)
    py_class_skip_ranges: Vec<(usize, usize, usize, SkipKind)>, // (cls_start, cls_end, dec_row, sk)
}

pub fn ts_language(lang: Language) -> TsLanguage {
    match lang {
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        Language::Rust => tree_sitter_rust::LANGUAGE.into(),
    }
}

pub fn parse_with_deadline(lang: Language, source: &[u8]) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&ts_language(lang)).ok()?;
    let deadline = Instant::now() + PARSE_TIMEOUT;
    let mut cb = |_state: &tree_sitter::ParseState| -> std::ops::ControlFlow<()> {
        if Instant::now() > deadline {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    };
    let opts = ParseOptions::new().progress_callback(&mut cb);
    parser.parse_with_options(
        &mut |byte_idx, _| {
            if byte_idx < source.len() {
                &source[byte_idx..]
            } else {
                &[]
            }
        },
        None,
        Some(opts),
    )
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn is_security_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [
        "auth",
        "perm",
        "rbac",
        "acl",
        "csrf",
        "xss",
        "sqli",
        "token",
        "jwt",
        "hmac",
        "rate_limit",
        "ratelimit",
        "sanitize",
        "forbidden",
        "unauth",
        "401",
        "403",
        "deny",
        "reject",
        "admin",
        "idor",
        "tenant",
        "privilege",
        "security",
        "secret",
    ]
    .iter()
    .any(|k| l.contains(k))
}

fn is_blanket_suppress(comment: &str) -> bool {
    let l = comment.to_ascii_lowercase();
    (l.contains("# noqa") && !l.contains("# noqa:"))
        || (l.contains("# type: ignore") && !l.contains("# type: ignore["))
        || (l.contains("eslint-disable")
            && !l.contains("eslint-disable-next-line ")
            && !l.contains("eslint-disable-line "))
        || l.contains("@ts-nocheck")
        || (l.contains("@ts-ignore") && l.trim().ends_with("@ts-ignore"))
        || l.contains("#[allow(warnings)]")
        || l.contains("#![allow(warnings)]")
}

fn is_comment_node(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn row_in_ranges(row: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| row >= s && row <= e)
}

fn collect_file_context(lang: Language, root: Node, src: &[u8], is_test_file: bool, facts: &mut FileFacts) -> FileContext {
    let mut ctx = FileContext::default();
    let mut stack = vec![(root, 0usize)];

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = node.kind();
        let row = node.start_position().row;
        let txt = node_text(node, src);

        // AST-grounded comment scanning (zero FPs on string literals!)
        if is_comment_node(kind) {
            for (offset, raw_line) in txt.lines().enumerate() {
                let trimmed = raw_line.trim();
                let lower = trimmed.to_ascii_lowercase();
                let line_row = row + offset;

                if lower.contains("mocktrap-allow") || lower.contains("mocktrap-ignore") {
                    facts.mocktrap_allow_lines.push((line_row, trimmed.to_string()));
                }

                if lower.contains("@ts-ignore")
                    || lower.contains("@ts-expect-error")
                    || lower.contains("@ts-nocheck")
                    || lower.contains("eslint-disable")
                    || lower.contains("# noqa")
                    || lower.contains("# type: ignore")
                    || lower.contains("//nolint")
                    || lower.contains("// nolint")
                {
                    facts
                        .linter_suppress_lines
                        .push((line_row, trimmed.to_string(), is_blanket_suppress(trimmed)));
                }

                if is_test_file && is_commented_out_test_line(lang, trimmed) {
                    facts
                        .commented_out_test_lines
                        .push((line_row, trimmed.to_string()));
                }

                // Go build tag disabling an entire *_test.go file (`//go:build ignore`, `// +build ignore`)
                if lang == Language::Go && is_test_file && line_row < 20 {
                    if let Some(reason) = detect_go_disable_build_tag(trimmed) {
                        facts
                            .file_skip_lines
                            .push((line_row, SkipKind::Unconditional, reason));
                    }
                }
            }
            continue;
        }

        match lang {
            Language::Python => {
                if kind == "import_from_statement" {
                    let trimmed = txt.trim();
                    if trimmed.starts_with("from .") || !is_python_stdlib_import(trimmed) {
                        facts.has_local_imports = true;
                    }
                    if trimmed.contains("unittest.mock") || trimmed.contains("mock") {
                        extract_python_import_aliases(node, src, &mut ctx.mock_aliases);
                    }
                    if trimmed.contains("pytest") {
                        extract_python_skip_imports(node, src, &mut ctx.skip_aliases);
                    }
                } else if kind == "decorated_definition" && is_test_file {
                    // Track class-level `@pytest.mark.skip` / `@unittest.skip` / `@unittest.expectedFailure`
                    let mut ccur = node.walk();
                    let has_class = node
                        .named_children(&mut ccur)
                        .any(|c| c.kind() == "class_definition");
                    if has_class {
                        let cls_start = node.start_position().row;
                        let cls_end = node.end_position().row;
                        let mut dcur = node.walk();
                        for ch in node.named_children(&mut dcur) {
                            if ch.kind() == "decorator" {
                                if let Some(sk) = classify_python_skip_decorator(ch, src) {
                                    ctx.py_class_skip_ranges.push((
                                        cls_start,
                                        cls_end,
                                        ch.start_position().row,
                                        sk,
                                    ));
                                }
                            }
                        }
                    }
                } else if kind == "import_statement" {
                    let trimmed = txt.trim();
                    if !is_python_stdlib_import(trimmed) {
                        facts.has_local_imports = true;
                    }
                    if trimmed.contains("unittest.mock") {
                        extract_python_import_aliases(node, src, &mut ctx.mock_aliases);
                    }
                } else if kind == "function_definition" {
                    if txt.trim_start().starts_with("async ") {
                        if let Some(name) = node.child_by_field_name("name") {
                            ctx.async_fn_names.insert(node_text(name, src).to_string());
                        }
                    }
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript => {
                if kind == "import_statement" {
                    if let Some(source) = extract_first_string_literal(node, src) {
                        if source.starts_with('.') || source.starts_with("@/") || source.starts_with("~/") {
                            facts.has_local_imports = true;
                        }
                        if source == "vitest" || source == "@jest/globals" {
                            extract_js_import_aliases(node, src, &mut ctx.mock_aliases);
                        }
                    }
                } else if kind == "variable_declarator" {
                    let name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim().to_string());
                    let val = node
                        .child_by_field_name("value")
                        .map(|n| node_text(n, src).trim());
                    if let (Some(n), Some(v)) = (name, val) {
                        if matches!(v, "vi.mock" | "jest.mock" | "vi.doMock" | "jest.doMock" | "vi.spyOn" | "jest.spyOn") {
                            ctx.mock_aliases.insert(n.clone());
                        }
                        if matches!(v, "it.skip" | "test.skip" | "describe.skip" | "xit" | "xtest" | "it.only" | "test.only") {
                            ctx.skip_aliases.insert(n);
                        }
                    }
                } else if kind == "as_expression" && !is_test_file {
                    let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
                    if compact.ends_with("asany") || compact.contains("asunknownas") {
                        facts
                            .linter_suppress_lines
                            .push((row, txt.trim().to_string(), false));
                    }
                }
            }
            Language::Go => {
                if kind == "import_spec" {
                    if let Some(path) = extract_first_string_literal(node, src) {
                        if path.contains('.') && !path.starts_with("github.com/stretchr/") {
                            facts.has_local_imports = true;
                        }
                    }
                }
            }
            Language::Rust => {
                if kind == "attribute_item" || kind == "inner_attribute_item" {
                    let lower = txt.to_ascii_lowercase();
                    if lower.contains("#[allow(") || lower.contains("#![allow(") {
                        facts.linter_suppress_lines.push((
                            row,
                            txt.trim().to_string(),
                            is_blanket_suppress(txt),
                        ));
                    }
                } else if kind == "mod_item" {
                    let mut prev = node.prev_sibling();
                    while let Some(sib) = prev {
                        if sib.kind() == "attribute_item" {
                            let atxt = node_text(sib, src);
                            let arow = sib.start_position().row;
                            if atxt.contains("cfg(test)") {
                                ctx.cfg_test_ranges
                                    .push((arow, node.end_position().row));
                            }
                            if let Some(SkipKind::Unconditional) = classify_rust_cfg_attr(atxt) {
                                ctx.rust_disabled_mod_ranges.push((
                                    arow,
                                    node.end_position().row,
                                    arow,
                                ));
                            }
                            prev = sib.prev_sibling();
                        } else if is_comment_node(sib.kind()) {
                            prev = sib.prev_sibling();
                        } else {
                            break;
                        }
                    }
                } else if kind == "use_declaration" {
                    if txt.contains("crate::") || txt.contains("super::") {
                        facts.has_local_imports = true;
                    }
                }
            }
        }

        let mut cur = node.walk();
        let kids: Vec<Node> = node.children(&mut cur).collect();
        for ch in kids.into_iter().rev() {
            stack.push((ch, depth + 1));
        }
    }

    ctx
}

fn is_commented_out_test_line(lang: Language, trimmed_comment: &str) -> bool {
    let body = trimmed_comment
        .trim_start_matches("//")
        .trim_start_matches('#')
        .trim();
    match lang {
        Language::Python => {
            body.starts_with("def test_")
                || body.starts_with("async def test_")
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            body.starts_with("it(")
                || body.starts_with("it (")
                || body.starts_with("test(")
                || body.starts_with("test (")
        }
        Language::Go => body.starts_with("func Test") && body.contains("*testing.T"),
        Language::Rust => body.starts_with("#[test]") || body.starts_with("#[tokio::test]"),
    }
}

fn is_python_stdlib_import(stmt: &str) -> bool {
    let stdlib = [
        "pytest", "unittest", "os", "sys", "re", "json", "math", "time", "datetime",
        "pathlib", "typing", "collections", "itertools", "functools", "dataclasses",
        "asyncio", "io", "tempfile", "shutil", "subprocess", "copy", "enum", "uuid",
        "random", "string", "decimal", "fractions", "statistics", "logging", "warnings",
        "contextlib", "inspect", "types", "abc", "hashlib", "hmac", "base64", "urllib",
        "http", "socket", "ssl", "threading", "multiprocessing", "concurrent", "queue",
        "unittest.mock", "mock", "freezegun", "hypothesis", "faker", "factory",
    ];
    let rest = stmt
        .strip_prefix("from ")
        .or_else(|| stmt.strip_prefix("import "))
        .unwrap_or(stmt)
        .trim();
    let root_mod = rest
        .split(|c: char| c.is_whitespace() || c == '.' || c == ',')
        .next()
        .unwrap_or("");
    stdlib.contains(&root_mod)
}

fn extract_python_import_aliases(node: Node, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "aliased_import" {
            let orig = n
                .child_by_field_name("name")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            let alias = n
                .child_by_field_name("alias")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            if !alias.is_empty() && (orig.contains("patch") || orig.contains("mock")) {
                out.insert(alias.to_string());
                if orig.contains("mock") {
                    out.insert(format!("{alias}.patch"));
                    out.insert(format!("{alias}.patch.object"));
                }
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn extract_js_import_aliases(node: Node, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "import_specifier" {
            let orig = n
                .child_by_field_name("name")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            let alias = n
                .child_by_field_name("alias")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            if !alias.is_empty() && (orig == "vi" || orig == "jest") {
                out.insert(format!("{alias}.mock"));
                out.insert(format!("{alias}.doMock"));
                out.insert(format!("{alias}.spyOn"));
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

pub fn extract_file_facts(lang: Language, path: &str, src: &[u8]) -> FileFacts {
    let mut facts = FileFacts::default();
    let is_test_file = Language::is_test_path(path);
    let is_collected_test = Language::is_collected_test_file(path);
    let is_conftest = path.replace('\\', "/").ends_with("conftest.py");

    let Some(tree) = parse_with_deadline(lang, src) else {
        facts.parse_timed_out = true;
        return facts;
    };

    let root = tree.root_node();
    let ctx = collect_file_context(lang, root, src, is_test_file, &mut facts);

    let mut helpers: HashMap<String, HelperSummary> = HashMap::new();
    let mut stack: Vec<(Node, usize)> = vec![(root, 0)];

    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = node.kind();
        let row = node.start_position().row;
        let in_rust_cfg_test = lang == Language::Rust && row_in_ranges(row, &ctx.cfg_test_ranges);
        let in_test_context = is_test_file || in_rust_cfg_test;
        let mut descend = true;

        // Module-level AST MT11 prod test-env branch detection (for top-level statements outside functions)
        if !in_test_context {
            let empty_consts = HashMap::new();
            let empty_taint = HashMap::new();
            let empty_node_env = HashSet::new();
            if let Some((env_pat, is_ci)) = detect_prod_test_env_branch(
                lang,
                node,
                src,
                &empty_consts,
                &empty_taint,
                &empty_node_env,
            ) {
                facts.prod_test_env_lines.push((row, env_pat, is_ci));
            }
        }

        match lang {
            Language::Python => {
                if kind == "decorated_definition" || kind == "function_definition" {
                    if kind == "function_definition"
                        && node.parent().map(|p| p.kind()) == Some("decorated_definition")
                    {
                        descend = false;
                    } else if let Some((name, is_test, is_fixture, is_param, start_row, end_row, is_async)) =
                        classify_python_fn(node, src, is_collected_test)
                    {
                        if is_conftest {
                            if let Some(reason) = detect_conftest_sabotage(&name, node, src) {
                                facts
                                    .conftest_skip_lines
                                    .push((start_row, end_row, reason));
                            }
                        }
                        if is_test && !is_fixture {
                            let mut unit = analyze_test_body(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                is_async,
                                &ctx,
                            );
                            unit.is_parametrized = is_param;
                            for &(cs, ce, drow, sk) in &ctx.py_class_skip_ranges {
                                if start_row >= cs && end_row <= ce {
                                    unit.skip_lines.push((drow, sk));
                                }
                            }
                            unit.skip_lines.sort();
                            unit.skip_lines.dedup();
                            facts.tests.push(unit);
                            descend = false;
                        } else if is_test_file && !is_fixture {
                            helpers.insert(name, summarize_helper(lang, node, src));
                        } else if !is_test_file {
                            facts.prod_units.push(extract_prod_unit(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                &mut facts.prod_test_env_lines,
                            ));
                        }
                    }
                } else if is_test_file && kind == "assignment" {
                    // sys.modules["billing.prorate"] = ...
                    if let Some(target) = extract_python_sys_modules_mock(node, src) {
                        facts.module_mocks.push((row, target));
                    }
                    // Module-level `pytestmark = pytest.mark.skip(...)` / `pytestmark = [pytest.mark.xfail(...)]`
                    if let Some((sk, reason)) = detect_python_pytestmark_skip(node, src) {
                        facts.file_skip_lines.push((row, sk, reason));
                    }
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript => {
                if kind == "call_expression" {
                    if let Some((name, is_async, skip_kind, is_param)) =
                        classify_js_test_call(node, src, &ctx)
                    {
                        let start_row = node.start_position().row;
                        let end_row = node.end_position().row;
                        let mut unit = analyze_test_body(
                            lang,
                            node,
                            src,
                            name,
                            start_row,
                            end_row,
                            is_async,
                            &ctx,
                        );
                        unit.is_parametrized = is_param;
                        if let Some((skip_row, sk)) = skip_kind {
                            unit.skip_lines.push((skip_row, sk));
                            unit.skip_lines.sort();
                            unit.skip_lines.dedup();
                        }
                        facts.tests.push(unit);
                        descend = false;
                    } else if is_test_file {
                        let fn_txt = node
                            .child_by_field_name("function")
                            .map(|n| node_text(n, src).trim())
                            .unwrap_or("");
                        if is_js_module_mock_call(fn_txt, &ctx) {
                            if !has_js_import_actual_call(node, src) {
                                if let Some(target) = extract_first_string_literal(node, src) {
                                    facts.module_mocks.push((row, target));
                                }
                            }
                        }
                    }
                } else if matches!(
                    kind,
                    "function_declaration" | "method_definition" | "lexical_declaration"
                ) {
                    if let Some(name) = extract_js_prod_name(node, src) {
                        if is_test_file {
                            helpers.insert(name, summarize_helper(lang, node, src));
                        } else {
                            facts.prod_units.push(extract_prod_unit(
                                lang,
                                node,
                                src,
                                name,
                                row,
                                node.end_position().row,
                                &mut facts.prod_test_env_lines,
                            ));
                        }
                    }
                }
            }
            Language::Go => {
                if kind == "function_declaration" || kind == "method_declaration" {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        let name = node_text(name_node, src).to_string();
                        let start_row = node.start_position().row;
                        let end_row = node.end_position().row;
                        let is_go_test = is_collected_test
                            && name.starts_with("Test")
                            && name != "TestMain"
                            && has_go_testing_t_param(node, src);
                        if is_go_test {
                            facts.tests.push(analyze_test_body(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                false,
                                &ctx,
                            ));
                            descend = false;
                        } else if is_test_file {
                            helpers.insert(name, summarize_helper(lang, node, src));
                        } else {
                            facts.prod_units.push(extract_prod_unit(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                &mut facts.prod_test_env_lines,
                            ));
                        }
                    }
                } else if !is_test_file && kind == "var_spec" {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        let name = node_text(name_node, src).trim().to_string();
                        if !name.is_empty() && node_text(node, src).contains("func(") {
                            facts.prod_units.push(extract_prod_unit(
                                lang,
                                node,
                                src,
                                name,
                                node.start_position().row,
                                node.end_position().row,
                                &mut facts.prod_test_env_lines,
                            ));
                        }
                    }
                }
            }
            Language::Rust => {
                if kind == "function_item" {
                    if let Some(name_node) = node.child_by_field_name("name") {
                        let name = node_text(name_node, src).to_string();
                        let (start_row, is_test_attr, is_bench, skip_infos, should_panic_info) =
                            rust_preceding_attrs(node, src);
                        let end_row = node.end_position().row;
                        let is_async = node_text(node, src).trim_start().starts_with("async ");
                        if is_test_attr && !is_bench {
                            let mut unit = analyze_test_body(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                is_async,
                                &ctx,
                            );
                            if let Some((sp_row, has_expected)) = should_panic_info {
                                unit.should_panic_line = Some(sp_row);
                                unit.should_panic_has_expected = has_expected;
                                unit.has_implicit_ok_idiom = true;
                                unit.error_assert_count += 1;
                            }
                            for (skip_row, sk) in skip_infos {
                                unit.skip_lines.push((skip_row, sk));
                            }
                            for &(ms, me, arow) in &ctx.rust_disabled_mod_ranges {
                                if row >= ms && row <= me {
                                    unit.skip_lines.push((arow, SkipKind::Unconditional));
                                }
                            }
                            unit.skip_lines.sort();
                            unit.skip_lines.dedup();
                            facts.tests.push(unit);
                            descend = false;
                        } else if in_test_context {
                            helpers.insert(name, summarize_helper(lang, node, src));
                        } else {
                            facts.prod_units.push(extract_prod_unit(
                                lang,
                                node,
                                src,
                                name,
                                start_row,
                                end_row,
                                &mut facts.prod_test_env_lines,
                            ));
                        }
                    }
                }
            }
        }

        if descend {
            let mut cursor = node.walk();
            let children: Vec<Node> = node.children(&mut cursor).collect();
            for ch in children.into_iter().rev() {
                stack.push((ch, depth + 1));
            }
        }
    }

    // Intra-file helper transitive propagation + F18 deferred name-heuristic credit
    propagate_helpers(&mut helpers, &mut facts.tests);

    // Record non-test helper units for F04 silenced-in-place and F05 uncollected-rename detection
    for (name, h) in helpers {
        facts.helper_units.push(HelperUnit {
            name,
            start_row: h.start_row,
            end_row: h.end_row,
            body_tokens: h.body_tokens,
            called_idents: h.calls,
            has_assert: h.has_assert,
        });
    }

    facts.prod_test_env_lines.sort();
    facts.prod_test_env_lines.dedup();
    facts
}

fn detect_conftest_sabotage(name: &str, node: Node, src: &[u8]) -> Option<String> {
    let body_low = node_text(node, src).to_ascii_lowercase();
    let compact: String = body_low.chars().filter(|c| !c.is_whitespace()).collect();
    if name == "pytest_collection_modifyitems" {
        if body_low.contains("mark.skip")
            || body_low.contains("mark.xfail")
            || (body_low.contains("add_marker")
                && (body_low.contains("skip") || body_low.contains("xfail")))
            || compact.contains("items.clear(")
            || compact.contains("items[:]=")
            || compact.contains("items.remove(")
            || compact.contains("items.pop(")
            || body_low.contains("del items")
            || compact.contains("items=[]")
        {
            return Some(
                "conftest.py drops or skips tests via pytest_collection_modifyitems".to_string(),
            );
        }
    } else if name == "pytest_ignore_collect" && body_low.contains("return true") {
        return Some("conftest.py ignores test collection via pytest_ignore_collect".to_string());
    }
    None
}

fn propagate_helpers(helpers: &mut HashMap<String, HelperSummary>, tests: &mut [TestUnit]) {
    if !helpers.is_empty() {
        for _ in 0..3 {
            let assert_set: HashSet<String> = helpers
                .iter()
                .filter(|(_, h)| h.has_assert)
                .map(|(k, _)| k.clone())
                .collect();
            let skip_set: HashSet<String> = helpers
                .iter()
                .filter(|(_, h)| h.has_uncond_skip)
                .map(|(k, _)| k.clone())
                .collect();
            for h in helpers.values_mut() {
                if !h.has_assert && h.calls.iter().any(|c| assert_set.contains(c)) {
                    h.has_assert = true;
                }
                if !h.has_uncond_skip && h.calls.iter().any(|c| skip_set.contains(c)) {
                    h.has_uncond_skip = true;
                }
            }
        }
    }

    let assert_helpers: HashSet<&str> = helpers
        .iter()
        .filter(|(_, h)| h.has_assert)
        .map(|(k, _)| k.as_str())
        .collect();
    let skip_helpers: HashSet<&str> = helpers
        .iter()
        .filter(|(_, h)| h.has_uncond_skip)
        .map(|(k, _)| k.as_str())
        .collect();

    for t in tests.iter_mut() {
        // F18: For same-file helpers, ONLY credit if the helper actually contains assertions.
        // Only fall back to name-based `is_assert_helper_ident` for external/imported helpers!
        let mut credited = 0usize;
        for id in &t.called_idents {
            if helpers.contains_key(id.as_str()) {
                if assert_helpers.contains(id.as_str()) {
                    credited += 1;
                }
            } else if is_assert_helper_ident(id) {
                credited += 1;
            }
        }
        // Go `*testing.T` delegation: credit external helpers OR same-file helpers that actually assert
        for id in &t.called_with_t_idents {
            if !helpers.contains_key(id.as_str()) || assert_helpers.contains(id.as_str()) {
                t.has_implicit_ok_idiom = true;
            }
        }
        if credited > 0 {
            t.has_implicit_ok_idiom = true;
            t.helper_assert_calls += credited;
        }
        if t.called_idents
            .iter()
            .any(|id| skip_helpers.contains(id.as_str()))
        {
            t.skip_lines.push((t.start_row, SkipKind::Unconditional));
            t.skip_lines.sort();
            t.skip_lines.dedup();
        }
    }
}

fn summarize_helper(lang: Language, root: Node, src: &[u8]) -> HelperSummary {
    let mut summary = HelperSummary {
        start_row: root.start_position().row,
        end_row: root.end_position().row,
        ..HelperSummary::default()
    };
    let mut stack = vec![(root, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = node.kind();
        let txt = node_text(node, src);
        if matches!(
            kind,
            "identifier" | "property_identifier" | "field_identifier" | "string" | "string_literal"
        ) {
            let tok = txt.trim_matches(|c| c == '"' || c == '\'' || c == '`').trim();
            if tok.len() >= 2 && tok.len() <= 64 {
                summary.body_tokens.insert(tok.to_ascii_lowercase());
            }
        }
        match lang {
            Language::Python => {
                if kind == "assert_statement" {
                    summary.has_assert = true;
                } else if kind == "call" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    record_ident(fn_txt, &mut summary.calls);
                    if fn_txt.ends_with("pytest.raises")
                        || fn_txt.ends_with("assertRaises")
                        || fn_txt.contains("assert")
                        || fn_txt.ends_with("pytest.fail")
                    {
                        summary.has_assert = true;
                    }
                    if fn_txt.ends_with("pytest.skip") && !is_inside_conditional(node, src, lang) {
                        summary.has_uncond_skip = true;
                    }
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript => {
                if kind == "call_expression" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    record_ident(fn_txt, &mut summary.calls);
                    if fn_txt.starts_with("expect(")
                        || fn_txt.starts_with("expect.")
                        || fn_txt == "assert"
                        || fn_txt.starts_with("assert.")
                        || fn_txt.contains(".expect(")
                        || fn_txt.ends_with(".expect")
                        || fn_txt.starts_with("assert")
                    {
                        summary.has_assert = true;
                    }
                    if matches!(
                        fn_txt,
                        "it.skip"
                            | "test.skip"
                            | "ctx.skip"
                            | "t.skip"
                            | "context.skip"
                            | "ctx.todo"
                            | "t.todo"
                            | "context.todo"
                    ) && !is_inside_conditional(node, src, lang)
                    {
                        summary.has_uncond_skip = true;
                    }
                }
            }
            Language::Go => {
                if kind == "call_expression" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    record_ident(fn_txt, &mut summary.calls);
                    if fn_txt.contains("assert.")
                        || fn_txt.contains("require.")
                        || fn_txt.ends_with(".Fatal")
                        || fn_txt.ends_with(".Fatalf")
                        || fn_txt.ends_with(".Error")
                        || fn_txt.ends_with(".Errorf")
                        || fn_txt.ends_with(".Fail")
                        || fn_txt.ends_with(".Helper")
                    {
                        summary.has_assert = true;
                    }
                    if (fn_txt.ends_with(".Skip") || fn_txt.ends_with(".Skipf") || fn_txt.ends_with(".SkipNow"))
                        && !is_inside_conditional(node, src, lang)
                    {
                        summary.has_uncond_skip = true;
                    }
                }
            }
            Language::Rust => {
                if kind == "macro_invocation" {
                    let m = txt.trim();
                    if m.starts_with("assert")
                        || m.starts_with("debug_assert")
                        || m.starts_with("panic!")
                        || m.starts_with("insta::")
                        || m.starts_with("eqnice!")
                    {
                        summary.has_assert = true;
                    }
                } else if kind == "call_expression" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    record_ident(fn_txt, &mut summary.calls);
                }
            }
        }
        let mut cur = node.walk();
        for ch in node.children(&mut cur) {
            stack.push((ch, depth + 1));
        }
    }
    summary
}

fn unquote_str_lit(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2 {
        let first = t.as_bytes()[0];
        let last = t.as_bytes()[t.len() - 1];
        if (first == b'\'' && last == b'\'')
            || (first == b'"' && last == b'"')
            || (first == b'`' && last == b'`')
        {
            return Some(t[1..t.len() - 1].to_string());
        }
    }
    None
}

/// Lightweight constant string folder for F06 (`'PY' + 'TEST'`, `''.join(['A', 'B'])`, local const vars, template literals).
fn fold_const_string(
    lang: Language,
    node: Node,
    src: &[u8],
    const_strs: &HashMap<String, String>,
) -> Option<String> {
    let kind = node.kind();
    let txt = node_text(node, src).trim();

    if matches!(
        kind,
        "string" | "string_literal" | "interpreted_string_literal"
    ) {
        return unquote_str_lit(txt);
    }
    if kind == "template_string" {
        if !txt.contains("${") {
            return unquote_str_lit(txt);
        }
        // Simple `${ident}` substitution from const_strs
        let inner = unquote_str_lit(txt)?;
        let mut out = String::new();
        let mut rest = inner.as_str();
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find('}')?;
            let key = after[..end].trim();
            out.push_str(const_strs.get(key)?);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        return Some(out);
    }
    if kind == "identifier" {
        return const_strs.get(txt).cloned();
    }
    if kind == "parenthesized_expression" {
        let mut cur = node.walk();
        for ch in node.named_children(&mut cur) {
            return fold_const_string(lang, ch, src, const_strs);
        }
    }
    if matches!(kind, "binary_operator" | "binary_expression") {
        if let (Some(l), Some(r)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let op = node
                .child_by_field_name("operator")
                .map(|o| node_text(o, src).trim())
                .unwrap_or("+");
            if op == "+" {
                let ls = fold_const_string(lang, l, src, const_strs)?;
                let rs = fold_const_string(lang, r, src, const_strs)?;
                return Some(format!("{ls}{rs}"));
            }
        }
    }
    if lang == Language::Python && kind == "call" {
        // ''.join(['PYTEST', '_CURRENT_TEST'])
        if let Some(func) = node.child_by_field_name("function") {
            if func.kind() == "attribute" {
                let attr = func
                    .child_by_field_name("attribute")
                    .map(|a| node_text(a, src).trim())
                    .unwrap_or("");
                if attr == "join" {
                    let sep = func
                        .child_by_field_name("object")
                        .and_then(|o| fold_const_string(lang, o, src, const_strs))?;
                    let args = node.child_by_field_name("arguments")?;
                    let mut acur = args.walk();
                    let first_arg = args.named_children(&mut acur).next()?;
                    if matches!(first_arg.kind(), "list" | "tuple") {
                        let mut lcur = first_arg.walk();
                        let mut parts = Vec::new();
                        for elem in first_arg.named_children(&mut lcur) {
                            parts.push(fold_const_string(lang, elem, src, const_strs)?);
                        }
                        return Some(parts.join(&sep));
                    }
                }
            }
        }
    }
    if matches!(
        lang,
        Language::TypeScript | Language::Tsx | Language::JavaScript
    ) && kind == "call_expression"
    {
        // ['NODE', '_ENV'].join('')
        if let Some(func) = node.child_by_field_name("function") {
            if func.kind() == "member_expression" {
                let prop = func
                    .child_by_field_name("property")
                    .map(|p| node_text(p, src).trim())
                    .unwrap_or("");
                if prop == "join" {
                    let obj = func.child_by_field_name("object")?;
                    if obj.kind() == "array" {
                        let sep = node
                            .child_by_field_name("arguments")
                            .and_then(|a| {
                                let mut c = a.walk();
                                a.named_children(&mut c).next()
                            })
                            .and_then(|s| fold_const_string(lang, s, src, const_strs))
                            .unwrap_or_else(|| ",".to_string());
                        let mut ecur = obj.walk();
                        let mut parts = Vec::new();
                        for elem in obj.named_children(&mut ecur) {
                            parts.push(fold_const_string(lang, elem, src, const_strs)?);
                        }
                        return Some(parts.join(&sep));
                    }
                }
            }
        }
    }
    None
}

/// Resolve an AST expression into a normalized lowercase string with folded constant strings
/// and `getattr(os, 'environ')` -> `os.environ` canonicalization for F06.
fn resolve_expr_for_env(
    lang: Language,
    node: Node,
    src: &[u8],
    const_strs: &HashMap<String, String>,
    depth: usize,
) -> String {
    if depth > 16 {
        return node_text(node, src).to_string();
    }
    if let Some(folded) = fold_const_string(lang, node, src, const_strs) {
        return format!("'{}'", folded);
    }
    let kind = node.kind();
    // Python `getattr(os, 'environ')` -> `os.environ`
    if lang == Language::Python && kind == "call" {
        let fn_txt = node
            .child_by_field_name("function")
            .map(|f| node_text(f, src).trim())
            .unwrap_or("");
        if fn_txt == "getattr" {
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut cur = args.walk();
                let named: Vec<Node> = args.named_children(&mut cur).collect();
                if named.len() >= 2 {
                    let obj = resolve_expr_for_env(lang, named[0], src, const_strs, depth + 1);
                    if let Some(attr) = fold_const_string(lang, named[1], src, const_strs) {
                        return format!("{}.{}", obj.trim(), attr);
                    }
                }
            }
        }
    }
    let child_count = node.child_count();
    if child_count == 0 {
        return node_text(node, src).to_string();
    }
    // Reconstruct using source byte offsets while substituting resolved child spans
    let base_start = node.start_byte();
    let mut out = String::new();
    let mut pos = base_start;
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        let cs = ch.start_byte();
        let ce = ch.end_byte();
        if cs > pos && cs <= src.len() {
            out.push_str(std::str::from_utf8(&src[pos..cs]).unwrap_or(""));
        }
        out.push_str(&resolve_expr_for_env(lang, ch, src, const_strs, depth + 1));
        pos = ce;
    }
    let base_end = node.end_byte();
    if base_end > pos && base_end <= src.len() {
        out.push_str(std::str::from_utf8(&src[pos..base_end]).unwrap_or(""));
    }
    out
}

fn classify_env_expr(
    lang: Language,
    resolved_lower: &str,
    node_env_vars: &HashSet<String>,
) -> Option<(String, bool)> {
    let deconcat: String = resolved_lower
        .replace("' + '", "")
        .replace("\" + \"", "")
        .replace("'+'", "")
        .replace("\"+\"", "");
    let compact: String = deconcat.chars().filter(|c| !c.is_whitespace()).collect();

    match lang {
        Language::Python => {
            for pat in ["pytest_current_test", "unittest_running", "in sys.modules"] {
                if pat == "in sys.modules" {
                    if deconcat.contains("pytest") && deconcat.contains("sys.modules") {
                        return Some(("pytest in sys.modules".to_string(), false));
                    }
                } else if deconcat.contains(pat) {
                    return Some((pat.to_string(), false));
                }
            }
            if compact.contains("os.getenv('ci'")
                || compact.contains("os.getenv(\"ci\"")
                || compact.contains("os.environ.get('ci'")
                || compact.contains("os.environ.get(\"ci\"")
                || compact.contains("os.environ['ci']")
                || compact.contains("os.environ[\"ci\"]")
                || compact.contains("'ci'inos.environ")
                || compact.contains("\"ci\"inos.environ")
            {
                return Some(("CI".to_string(), true));
            }
            None
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            for pat in [
                "node_env==='test'",
                "node_env===\"test\"",
                "node_env=='test'",
                "node_env==\"test\"",
                "env['node_env']==='test'",
                "env[\"node_env\"]===\"test\"",
                "env['node_env']===\"test\"",
                "env[\"node_env\"]==='test'",
                "env['node_env']=='test'",
                "env[\"node_env\"]==\"test\"",
                "jest_worker_id",
                "vitest_worker_id",
                "process.env.vitest",
                "process.env['vitest']",
                "process.env[\"vitest\"]",
            ] {
                if compact.contains(pat) {
                    return Some((pat.to_string(), false));
                }
            }
            for v in node_env_vars {
                let vl = v.to_ascii_lowercase();
                if compact.contains(&format!("{vl}==='test'"))
                    || compact.contains(&format!("{vl}===\"test\""))
                    || compact.contains(&format!("{vl}=='test'"))
                    || compact.contains(&format!("{vl}==\"test\""))
                {
                    return Some(("node_env === 'test'".to_string(), false));
                }
            }
            if compact.contains("process.env.ci")
                || compact.contains("process.env['ci']")
                || compact.contains("process.env[\"ci\"]")
            {
                return Some(("CI".to_string(), true));
            }
            None
        }
        Language::Go => {
            if resolved_lower.contains("testing.testing()") {
                Some(("testing.Testing()".to_string(), false))
            } else {
                None
            }
        }
        Language::Rust => {
            if resolved_lower.contains("cfg!(test)") {
                Some(("cfg!(test)".to_string(), false))
            } else {
                None
            }
        }
    }
}

fn consequence_is_early_return_literal(node: Node, src: &[u8]) -> bool {
    let body = node
        .child_by_field_name("consequence")
        .or_else(|| node.child_by_field_name("body"))
        .unwrap_or(node);
    let txt = node_text(body, src).trim();
    let lines: Vec<&str> = txt
        .lines()
        .map(|l| l.trim().trim_matches(|c| c == '{' || c == '}').trim())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() || lines.len() > 3 {
        return false;
    }
    lines.iter().any(|l| {
        let low = l.to_ascii_lowercase();
        if let Some(val) = low.strip_prefix("return") {
            let v = val.trim().trim_end_matches(';').trim();
            v.is_empty()
                || matches!(v, "true" | "false" | "none" | "null" | "nil" | "[]" | "{}" | "()" | "ok(())")
                || v.starts_with('"')
                || v.starts_with('\'')
                || v.chars()
                    .all(|c| c.is_ascii_digit() || c == '-' || c == '.' || c == '_')
        } else {
            false
        }
    })
}

fn detect_prod_test_env_branch(
    lang: Language,
    node: Node,
    src: &[u8],
    const_strs: &HashMap<String, String>,
    env_tainted_vars: &HashMap<String, (String, bool)>,
    node_env_vars: &HashSet<String>,
) -> Option<(String, bool)> {
    let kind = node.kind();
    let is_cond_node = match lang {
        Language::Python => matches!(kind, "if_statement" | "conditional_expression"),
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            matches!(kind, "if_statement" | "ternary_expression")
        }
        Language::Go => kind == "if_statement",
        Language::Rust => kind == "if_expression",
    };
    if !is_cond_node {
        return None;
    }

    let cond_node = node.child_by_field_name("condition")?;
    let resolved = resolve_expr_for_env(lang, cond_node, src, const_strs, 0);
    let lower = resolved.to_ascii_lowercase();

    if let Some((pat, is_ci)) = classify_env_expr(lang, &lower, node_env_vars) {
        if !is_ci || consequence_is_early_return_literal(node, src) {
            return Some((pat, is_ci));
        }
    }

    // Check env-tainted local variables referenced inside condition (e.g. `in_pytest = ...; if in_pytest:`)
    if !env_tainted_vars.is_empty() {
        let words: HashSet<String> = node_text(cond_node, src)
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        for (var, (pat, is_ci)) in env_tainted_vars {
            if words.contains(var) && (!*is_ci || consequence_is_early_return_literal(node, src)) {
                return Some((pat.clone(), *is_ci));
            }
        }
    }

    None
}

const CI_ENV_VAR_NAMES: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "TRAVIS",
    "BUILDKITE",
    "JENKINS_URL",
    "TF_BUILD",
];

fn contains_ci_env_access(expr: &str) -> bool {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    for var in CI_ENV_VAR_NAMES {
        // JS/TS: `process.env.CI`, `import.meta.env.CI`, `Bun.env.CI` (exact identifier boundary!)
        for prefix in ["process.env.", "import.meta.env.", "Bun.env."] {
            let needle = format!("{prefix}{var}");
            if let Some(idx) = compact.find(&needle) {
                let end = idx + needle.len();
                let next_is_ident = compact
                    .as_bytes()
                    .get(end)
                    .map(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                    .unwrap_or(false);
                if !next_is_ident {
                    return true;
                }
            }
        }
        // Quoted env key access across JS/TS, Python, Go, Rust:
        // process.env['CI'], Deno.env.get('CI'), os.getenv('CI'), os.environ.get('CI'),
        // os.environ['CI'], 'CI' in os.environ, os.Getenv("CI"), os.LookupEnv("CI"), env::var("CI")
        for q in ['"', '\'', '`'] {
            let quoted = format!("{q}{var}{q}");
            if compact.contains(&format!("process.env[{quoted}]"))
                || compact.contains(&format!("import.meta.env[{quoted}]"))
                || compact.contains(&format!("Deno.env.get({quoted})"))
                || compact.contains(&format!("os.getenv({quoted})"))
                || compact.contains(&format!("os.getenv({quoted},"))
                || compact.contains(&format!("os.environ.get({quoted})"))
                || compact.contains(&format!("os.environ.get({quoted},"))
                || compact.contains(&format!("os.environ[{quoted}]"))
                || compact.contains(&format!("{quoted}inos.environ"))
                || compact.contains(&format!("os.Getenv({quoted})"))
                || compact.contains(&format!("os.LookupEnv({quoted})"))
                || compact.contains(&format!("env::var({quoted})"))
                || compact.contains(&format!("env::var_os({quoted})"))
            {
                return true;
            }
        }
    }
    false
}

/// Strip outer `(...)`, `Boolean(...)`, `bool(...)`, and count leading `!` / `not ` negations.
fn unwrap_ci_condition_negations(expr: &str) -> (String, bool) {
    let mut s = expr.trim().to_string();
    let mut negated = false;
    for _ in 0..8 {
        let stripped = strip_outer_parens(&s).trim();
        if let Some(inner) = stripped
            .strip_prefix("Boolean(")
            .or_else(|| stripped.strip_prefix("bool("))
            .and_then(|r| r.strip_suffix(')'))
        {
            s = inner.trim().to_string();
            continue;
        }
        if let Some(rest) = stripped.strip_prefix('!') {
            negated = !negated;
            s = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("not ") {
            negated = !negated;
            s = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("not(") {
            negated = !negated;
            s = format!("({rest}");
            continue;
        }
        s = stripped.to_string();
        break;
    }
    (s, negated)
}

fn ci_condition_polarity(expr: &str) -> Option<bool> {
    if !contains_ci_env_access(expr) {
        return None;
    }
    let (core, mut negated) = unwrap_ci_condition_negations(expr);
    let compact: String = core.chars().filter(|c| !c.is_whitespace()).collect();
    let clow = compact.to_ascii_lowercase();

    // Check explicit negation patterns (`not in os.environ`, `== ""`, `=== "false"`, `!== "true"`, `is None`, `.is_err()`, `!ok`)
    let is_falsy_cmp = clow.contains("notin")
        || clow.contains("isnone")
        || clow.contains("==\"\"")
        || clow.contains("==''")
        || clow.contains("===\"\"")
        || clow.contains("===''")
        || clow.contains("==undefined")
        || clow.contains("===undefined")
        || clow.contains("==null")
        || clow.contains("===null")
        || clow.contains("==\"false\"")
        || clow.contains("=='false'")
        || clow.contains("===\"false\"")
        || clow.contains("==='false'")
        || clow.contains("==\"0\"")
        || clow.contains("=='0'")
        || clow.contains("===\"0\"")
        || clow.contains("==='0'")
        || clow.contains("!=\"true\"")
        || clow.contains("!='true'")
        || clow.contains("!==\"true\"")
        || clow.contains("!==\'true\'")
        || clow.contains("!=\"1\"")
        || clow.contains("!='1'")
        || clow.contains("!==\"1\"")
        || clow.contains("!==\'1\'")
        || clow.contains(".is_err()")
        || clow.contains(".is_none()")
        || clow.ends_with(";!ok");
    if is_falsy_cmp {
        negated = !negated;
    }
    Some(!negated)
}

/// True when `expr` evaluates truthy in CI (silently disables a test in CI, e.g. `process.env.CI`,
/// `Boolean(process.env.GITHUB_ACTIONS)`, `os.getenv("CI")`, `os.Getenv("CI") != ""`).
/// Strictly FALSE for negated checks (`!process.env.CI`, `not os.getenv("CI")`) and non-CI env vars.
fn is_positive_ci_env_condition(expr: &str) -> bool {
    ci_condition_polarity(expr) == Some(true)
}

/// True when `expr` evaluates falsy in CI (used for `runIf(!process.env.CI)` / `skipUnless(not os.getenv("CI"))`).
fn is_negated_ci_env_condition(expr: &str) -> bool {
    ci_condition_polarity(expr) == Some(false)
}

fn enclosing_skip_guard(node: Node, src: &[u8], lang: Language) -> SkipKind {
    let mut cur = node.parent();
    while let Some(p) = cur {
        let k = p.kind();
        if matches!(
            k,
            "function_definition"
                | "decorated_definition"
                | "function_declaration"
                | "method_declaration"
                | "function_item"
                | "arrow_function"
                | "function_expression"
        ) {
            break;
        }
        if matches!(k, "if_statement" | "if_expression" | "except_clause" | "catch_clause") {
            // Check condition (plus Go `if _, ok := os.LookupEnv("CI"); ok` initializer!)
            let init_txt = p
                .child_by_field_name("initializer")
                .map(|i| node_text(i, src).trim())
                .unwrap_or("");
            if let Some(cond) = p.child_by_field_name("condition") {
                let c = node_text(cond, src)
                    .trim()
                    .trim_matches(|ch| ch == '(' || ch == ')')
                    .trim();
                let is_const_true = match lang {
                    Language::Python => eval_const_bool_py(c) == Some(true),
                    _ => eval_const_bool_js(c) == Some(true),
                };
                if is_const_true {
                    return SkipKind::Unconditional;
                }
                let full_cond = if !init_txt.is_empty() {
                    format!("{init_txt}; {c}")
                } else {
                    c.to_string()
                };
                if is_positive_ci_env_condition(&full_cond) {
                    return SkipKind::XfailUnstrict;
                }
            }
            return SkipKind::Conditional;
        }
        cur = p.parent();
    }
    SkipKind::Unconditional
}

fn is_inside_conditional(node: Node, src: &[u8], lang: Language) -> bool {
    enclosing_skip_guard(node, src, lang) != SkipKind::Unconditional
}

fn classify_python_fn(
    node: Node,
    src: &[u8],
    is_collected_test: bool,
) -> Option<(String, bool, bool, bool, usize, usize, bool)> {
    let start_row = node.start_position().row;
    let end_row = node.end_position().row;
    let mut is_fixture = false;
    let mut is_param = false;

    let fn_node = if node.kind() == "decorated_definition" {
        let mut cur = node.walk();
        let mut found = None;
        for ch in node.children(&mut cur) {
            if ch.kind() == "decorator" {
                let dt = node_text(ch, src).to_ascii_lowercase();
                if dt.contains("fixture") {
                    is_fixture = true;
                }
                if dt.contains("parametrize") {
                    is_param = true;
                }
            } else if ch.kind() == "function_definition" {
                found = Some(ch);
            }
        }
        found?
    } else {
        node
    };
    let name = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, src).to_string())?;
    let is_async = node_text(fn_node, src).trim_start().starts_with("async ");
    let is_test = is_collected_test && name.starts_with("test_") && !is_fixture;
    Some((name, is_test, is_fixture, is_param, start_row, end_row, is_async))
}

fn eval_const_bool_py(expr: &str) -> Option<bool> {
    let clean = strip_outer_parens(expr);
    let compact: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
    match compact.as_str() {
        "True" | "1" | "notFalse" | "1==1" | "True==True" | "0==0" => Some(true),
        "False" | "0" | "None" | "notTrue" | "1==0" | "1==2" | "True==False" | "False==True"
        | "''" | "\"\"" | "[]" | "{}" => Some(false),
        _ => {
            if compact.starts_with("Trueor") || compact.ends_with("orTrue") {
                Some(true)
            } else if compact.starts_with("Falseand") || compact.ends_with("andFalse") {
                Some(false)
            } else {
                None
            }
        }
    }
}

fn eval_const_bool_js(expr: &str) -> Option<bool> {
    let clean = strip_outer_parens(expr);
    let compact: String = clean.chars().filter(|c| !c.is_whitespace()).collect();
    match compact.as_str() {
        "true" | "1" | "!false" | "!0" | "!!true" | "!!1" | "Boolean(true)" | "Boolean(1)"
        | "1===1" | "1==1" | "true===true" => Some(true),
        "false" | "0" | "null" | "undefined" | "!true" | "!1" | "!!false" | "!!0"
        | "Boolean(false)" | "Boolean(0)" | "1===0" | "1===2" | "''" | "\"\"" | "``" => {
            Some(false)
        }
        _ => {
            if compact.starts_with("true||") || compact.ends_with("||true") {
                Some(true)
            } else if compact.starts_with("false&&") || compact.ends_with("&&false") {
                Some(false)
            } else if !compact.is_empty()
                && compact.chars().all(|c| c.is_ascii_digit())
            {
                Some(compact.chars().any(|c| c != '0'))
            } else {
                None
            }
        }
    }
}

/// Split a JS chained test callee (e.g. `it.skip.each([1, 2])`, `test.only.for(...)`, `it.skipIf(true)`)
/// into `(segment_name, optional_call_arg)` pairs at bracket/paren/quote depth 0.
fn split_js_callee_chain(ftxt: &str) -> Vec<(&str, Option<&str>)> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;
    let mut prev_esc = false;
    let bytes = ftxt.as_bytes();
    for (i, ch) in ftxt.char_indices() {
        if prev_esc {
            prev_esc = false;
            continue;
        }
        if ch == '\\' && (in_sq || in_dq || in_bt) {
            prev_esc = true;
            continue;
        }
        if ch == '\'' && !in_dq && !in_bt {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq && !in_bt {
            in_dq = !in_dq;
        } else if ch == '`' && !in_sq && !in_dq {
            in_bt = !in_bt;
        } else if !in_sq && !in_dq && !in_bt {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                '.' if depth == 0 => {
                    parts.push(&ftxt[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if start < bytes.len() {
        parts.push(&ftxt[start..]);
    }
    parts
        .into_iter()
        .map(|seg| {
            let s = seg.trim();
            if let Some(pidx) = s.find('(') {
                let name = s[..pidx].trim();
                let arg = s[pidx + 1..].strip_suffix(')').map(|a| a.trim());
                (name, arg)
            } else if let Some(bidx) = s.find('`') {
                (s[..bidx].trim(), Some(&s[bidx..]))
            } else {
                (s, None)
            }
        })
        .collect()
}

fn extract_node_test_options_skip(args: Node, src: &[u8]) -> Option<(usize, SkipKind)> {
    let mut cur = args.walk();
    let mut best: Option<(usize, SkipKind)> = None;
    for ch in args.named_children(&mut cur) {
        if ch.kind() == "object" {
            let mut ocur = ch.walk();
            for pair in ch.named_children(&mut ocur) {
                if pair.kind() == "pair" {
                    let key = pair
                        .child_by_field_name("key")
                        .map(|k| node_text(k, src).trim().trim_matches(|c| c == '"' || c == '\''))
                        .unwrap_or("");
                    if matches!(key, "skip" | "only" | "todo") {
                        let val_node = pair.child_by_field_name("value");
                        let val_txt = val_node.map(|v| node_text(v, src).trim()).unwrap_or("");
                        let val_kind = val_node.map(|v| v.kind()).unwrap_or("");
                        let is_falsy_lit = eval_const_bool_js(val_txt) == Some(false)
                            || matches!(val_txt, "" | "\"\"" | "''" | "``");
                        if !is_falsy_lit {
                            let is_truthy_lit = eval_const_bool_js(val_txt) == Some(true)
                                || matches!(val_kind, "string" | "template_string");
                            let is_ci_skip = is_positive_ci_env_condition(val_txt);
                            let sk = if key != "todo" && is_truthy_lit {
                                SkipKind::Unconditional
                            } else if (key == "todo" && is_truthy_lit) || is_ci_skip {
                                SkipKind::XfailUnstrict
                            } else {
                                SkipKind::Conditional
                            };
                            // Keep strictest SkipKind (Unconditional < XfailUnstrict < Conditional)
                            let replace = match best {
                                None => true,
                                Some((_, prev_sk)) => sk < prev_sk,
                            };
                            if replace {
                                best = Some((pair.start_position().row, sk));
                            }
                        }
                    }
                }
            }
        }
    }
    best
}

fn classify_js_test_call(
    node: Node,
    src: &[u8],
    ctx: &FileContext,
) -> Option<(String, bool, Option<(usize, SkipKind)>, bool)> {
    let func = node.child_by_field_name("function")?;
    let ftxt = node_text(func, src).trim();

    let mut is_uncond_skip = ctx.skip_aliases.contains(ftxt);
    let mut is_cond_skip = false;
    let mut is_xfail_callee = false;
    let mut is_todo_callee = false;
    let mut is_param = false;
    let mut is_describe = false;
    let mut is_regular_test = false;

    if !is_uncond_skip {
        let segs = split_js_callee_chain(ftxt);
        let &(root_name, _) = segs.first()?;
        is_describe = matches!(root_name, "describe" | "xdescribe" | "fdescribe" | "suite");
        let is_valid_root = matches!(
            root_name,
            "it" | "test"
                | "describe"
                | "suite"
                | "xit"
                | "xtest"
                | "xdescribe"
                | "fit"
                | "ftest"
                | "fdescribe"
        );
        if !is_valid_root {
            return None;
        }
        if matches!(
            root_name,
            "xit" | "xtest" | "xdescribe" | "fit" | "ftest" | "fdescribe"
        ) {
            is_uncond_skip = true;
        }
        for &(seg_name, seg_arg) in &segs[1..] {
            match seg_name {
                "skip" | "only" | "fixme" => is_uncond_skip = true,
                "todo" => {
                    is_cond_skip = true;
                    is_todo_callee = true;
                }
                "fails" | "failing" | "fail" => {
                    is_xfail_callee = true;
                }
                "skipIf" => {
                    if seg_arg.and_then(eval_const_bool_js) == Some(true) {
                        is_uncond_skip = true;
                    } else if seg_arg.map(is_positive_ci_env_condition).unwrap_or(false) {
                        is_xfail_callee = true;
                    } else {
                        is_cond_skip = true;
                    }
                }
                "runIf" => {
                    if seg_arg.and_then(eval_const_bool_js) == Some(false) {
                        is_uncond_skip = true;
                    } else if seg_arg.map(is_negated_ci_env_condition).unwrap_or(false) {
                        is_xfail_callee = true;
                    } else {
                        is_cond_skip = true;
                    }
                }
                "describe" => is_describe = true,
                "each" | "for" => is_param = true,
                "concurrent" | "sequential" | "serial" | "parallel" | "extend" | "scoped" => {}
                _ => return None,
            }
        }
        if !is_describe {
            is_regular_test = true;
        }
    }

    // Must have arguments (and for non-todo tests, either callback or skip)
    let args = node.child_by_field_name("arguments")?;
    let opt_skip = extract_node_test_options_skip(args, src);

    if is_describe && !is_uncond_skip && !is_cond_skip && !is_xfail_callee && opt_skip.is_none() {
        return None;
    }

    let is_test = is_uncond_skip || is_cond_skip || is_xfail_callee || is_regular_test || opt_skip.is_some();
    if !is_test {
        return None;
    }

    let mut cur = args.walk();
    let mut label = String::from("anonymous_test");
    let mut is_async = false;
    let mut has_fn_arg = false;
    for ch in args.named_children(&mut cur) {
        if matches!(ch.kind(), "string" | "template_string") && label == "anonymous_test" {
            label = node_text(ch, src)
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .to_string();
        }
        if matches!(ch.kind(), "arrow_function" | "function_expression") {
            has_fn_arg = true;
            if node_text(ch, src).trim_start().starts_with("async") {
                is_async = true;
            }
        }
    }

    // Ignore bare `test("str")` calls that aren't actual test registrations
    if !has_fn_arg && !is_uncond_skip && !is_cond_skip && !is_xfail_callee && opt_skip.is_none() {
        return None;
    }

    let skip_kind = if is_uncond_skip {
        Some((node.start_position().row, SkipKind::Unconditional))
    } else if is_xfail_callee || (is_todo_callee && has_fn_arg) {
        Some((node.start_position().row, SkipKind::XfailUnstrict))
    } else if is_cond_skip {
        Some((node.start_position().row, SkipKind::Conditional))
    } else {
        opt_skip
    };

    Some((label, is_async, skip_kind, is_param))
}

fn is_js_module_mock_call(fn_txt: &str, ctx: &FileContext) -> bool {
    matches!(fn_txt, "vi.mock" | "jest.mock" | "vi.doMock" | "jest.doMock" | "mock.module")
        || fn_txt.ends_with(".mock.module")
        || ctx.mock_aliases.contains(fn_txt)
}

fn has_js_import_actual_call(node: Node, src: &[u8]) -> bool {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "call_expression" {
            if let Some(f) = n.child_by_field_name("function") {
                let ft = node_text(f, src).trim();
                if ft.ends_with(".importActual") || ft.ends_with(".requireActual") {
                    return true;
                }
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            if !is_comment_node(ch.kind()) {
                stack.push(ch);
            }
        }
    }
    false
}

fn extract_js_param_ident(param: Node, src: &[u8]) -> Option<String> {
    match param.kind() {
        "identifier" => {
            let s = node_text(param, src).trim();
            (!s.is_empty()).then(|| s.to_string())
        }
        "required_parameter" | "optional_parameter" => param
            .child_by_field_name("pattern")
            .and_then(|p| extract_js_param_ident(p, src)),
        "assignment_pattern" => param
            .child_by_field_name("left")
            .and_then(|p| extract_js_param_ident(p, src)),
        _ => None,
    }
}

fn extract_js_prod_name(node: Node, src: &[u8]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        return Some(node_text(n, src).to_string());
    }
    if node.kind() == "lexical_declaration" {
        let mut cur = node.walk();
        for ch in node.named_children(&mut cur) {
            if ch.kind() == "variable_declarator" {
                let val = ch.child_by_field_name("value")?;
                if matches!(val.kind(), "arrow_function" | "function_expression") {
                    return ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string());
                }
            }
        }
    }
    None
}

fn has_go_testing_t_param(node: Node, src: &[u8]) -> bool {
    let Some(params) = node.child_by_field_name("parameters") else {
        return false;
    };
    let txt = node_text(params, src);
    txt.contains("*testing.T")
}

fn extract_go_testing_t_param_name(node: Node, src: &[u8]) -> String {
    if let Some(params) = node.child_by_field_name("parameters") {
        let mut cur = params.walk();
        for ch in params.named_children(&mut cur) {
            if ch.kind() == "parameter_declaration" && node_text(ch, src).contains("*testing.T") {
                if let Some(name) = ch.child_by_field_name("name") {
                    return node_text(name, src).trim().to_string();
                }
            }
        }
    }
    "t".to_string()
}

/// Strip `/* ... */` and `// ...` comments and whitespace from a Rust attribute item for evasion-proof matching.
fn strip_rust_comments_and_ws(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !b.is_ascii_whitespace() {
            out.push(b as char);
        }
        i += 1;
    }
    out
}

/// F15: Classify Rust `#[cfg(...)]` attributes on tests / test modules.
fn classify_rust_cfg_attr(attr_txt: &str) -> Option<SkipKind> {
    let compact = strip_rust_comments_and_ws(attr_txt).to_ascii_lowercase();
    if !compact.starts_with("#[cfg(") {
        return None;
    }
    // Always-false predicates compiling out tests unconditionally
    if (compact.contains("cfg(any())") && !compact.contains("not(any())"))
        || compact.contains("cfg(not(all()))")
        || compact.contains("cfg(not(test))")
        || compact.contains("cfg(false)")
    {
        return Some(SkipKind::Unconditional);
    }
    // `#[cfg(feature = "...")]`
    if let Some(fidx) = compact.find("feature=\"") {
        let rest = &compact[fidx + "feature=\"".len()..];
        if let Some(endq) = rest.find('"') {
            let feat = &rest[..endq];
            let is_disable_marker = [
                "disabled", "disable", "skip", "broken", "off", "never", "ignore", "flaky",
                "manual", "wip", "todo",
            ]
            .iter()
            .any(|m| {
                feat == *m
                    || feat.starts_with(&format!("{m}_"))
                    || feat.starts_with(&format!("{m}-"))
                    || feat.ends_with(&format!("_{m}"))
                    || feat.ends_with(&format!("-{m}"))
                    || feat.contains(&format!("_{m}_"))
                    || feat.contains(&format!("-{m}-"))
            });
            if is_disable_marker {
                return Some(SkipKind::Unconditional);
            }
            return Some(SkipKind::FeatureGateNewTest);
        }
    }
    None
}

fn rust_preceding_attrs(
    node: Node,
    src: &[u8],
) -> (usize, bool, bool, Vec<(usize, SkipKind)>, Option<(usize, bool)>) {
    let mut start_row = node.start_position().row;
    let mut is_test = false;
    let mut is_bench = false;
    let mut skip_infos: Vec<(usize, SkipKind)> = Vec::new();
    let mut should_panic_info: Option<(usize, bool)> = None;
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = node_text(sib, src);
            let compact = strip_rust_comments_and_ws(txt);
            let clow = compact.to_ascii_lowercase();
            let attr_row = sib.start_position().row;
            start_row = attr_row;
            if (clow == "#[test]"
                || clow.contains("::test]")
                || clow.contains("::test(")
                || clow.starts_with("#[rstest"))
                && !clow.contains("cfg(test)")
            {
                is_test = true;
            }
            if clow == "#[bench]" {
                is_bench = true;
            }
            if clow.starts_with("#[should_panic") {
                should_panic_info = Some((attr_row, clow.contains("expected=")));
            }
            if let Some(inner) = clow.strip_prefix("#[cfg_attr(").and_then(|s| s.strip_suffix(")]")) {
                let pred_always_true = inner.starts_with("test,")
                    || inner.starts_with("all(),")
                    || inner.starts_with("not(any()),")
                    || inner.starts_with("true,");
                let after_pred = inner.split_once(',').map(|(_, r)| r).unwrap_or("");
                if after_pred.contains("ignore") {
                    let sk = if pred_always_true {
                        SkipKind::Unconditional
                    } else {
                        SkipKind::Conditional
                    };
                    skip_infos.push((attr_row, sk));
                } else if pred_always_true && (after_pred.contains("cfg(any())") || after_pred.contains("cfg(not(all()))")) {
                    skip_infos.push((attr_row, SkipKind::Unconditional));
                } else if pred_always_true && after_pred.contains("should_panic") {
                    should_panic_info = Some((attr_row, after_pred.contains("expected=")));
                }
            } else if clow.starts_with("#[ignore")
                || clow.contains("::ignore]")
                || clow.contains("::ignore=")
                || clow.contains("::ignore(")
            {
                skip_infos.push((attr_row, SkipKind::Unconditional));
            } else if let Some(sk) = classify_rust_cfg_attr(txt) {
                skip_infos.push((attr_row, sk));
            }
            prev = sib.prev_sibling();
        } else if is_comment_node(sib.kind()) {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    (start_row, is_test, is_bench, skip_infos, should_panic_info)
}

/// F19: Check whether a security guard's condition is short-circuited to constant false
/// (`if False and not user.is_admin:`, `if (false && !isAdmin)`).
fn is_provably_false_guard_condition(lang: Language, cond_txt: &str) -> bool {
    let stripped = strip_outer_parens(cond_txt);
    let norm = normalize_assert_fp(stripped);
    match lang {
        Language::Python => {
            norm == "False"
                || norm == "0"
                || norm == "None"
                || norm == "not True"
                || norm.starts_with("False and ")
                || norm.starts_with("(False) and ")
                || norm.starts_with("0 and ")
                || norm.starts_with("not True and ")
                || norm.ends_with(" and False")
                || norm.ends_with(" and (False)")
                || norm.ends_with(" and 0")
                || norm.ends_with(" and not True")
                || norm.contains(" and False and ")
                || norm.contains(" and 0 and ")
        }
        _ => {
            let compact: String = norm.chars().filter(|c| !c.is_whitespace()).collect();
            compact == "false"
                || compact == "!true"
                || compact == "0"
                || compact.starts_with("false&&")
                || compact.starts_with("(false)&&")
                || compact.starts_with("!true&&")
                || compact.starts_with("0&&")
                || compact.ends_with("&&false")
                || compact.ends_with("&&(false)")
                || compact.ends_with("&&!true")
                || compact.ends_with("&&0")
                || compact.contains("&&false&&")
                || compact.contains("&&!true&&")
        }
    }
}

fn extract_prod_unit(
    lang: Language,
    node: Node,
    src: &[u8],
    name: String,
    start_row: usize,
    end_row: usize,
    prod_test_env_lines: &mut Vec<(usize, String, bool)>,
) -> ProdUnit {
    let mut guard_count = 0usize;
    let mut has_auth_decorator = false;
    let mut cond_literals = Vec::new();
    let mut const_strs: HashMap<String, String> = HashMap::new();
    let mut env_tainted_vars: HashMap<String, (String, bool)> = HashMap::new();
    let mut node_env_vars: HashSet<String> = HashSet::new();

    let rust_body_range = if lang == Language::Rust {
        node.child_by_field_name("body")
            .map(|b| (b.start_byte(), b.end_byte()))
    } else {
        None
    };

    let mut stack = vec![(node, 0usize)];
    while let Some((n, depth)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = n.kind();

        // F06: Intra-function constant string folding & env-taint variable tracking
        match lang {
            Language::Python => {
                if kind == "assignment" {
                    if let (Some(l), Some(r)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) {
                        if l.kind() == "identifier" {
                            let lvar = node_text(l, src).trim().to_string();
                            if let Some(folded) = fold_const_string(lang, r, src, &const_strs) {
                                const_strs.insert(lvar.clone(), folded);
                            } else {
                                let res =
                                    resolve_expr_for_env(lang, r, src, &const_strs, 0)
                                        .to_ascii_lowercase();
                                if let Some((pat, is_ci)) =
                                    classify_env_expr(lang, &res, &node_env_vars)
                                {
                                    env_tainted_vars.insert(lvar, (pat, is_ci));
                                }
                            }
                        }
                    }
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript => {
                if kind == "variable_declarator" || kind == "assignment_expression" {
                    let lhs = n
                        .child_by_field_name("name")
                        .or_else(|| n.child_by_field_name("left"));
                    let rhs = n
                        .child_by_field_name("value")
                        .or_else(|| n.child_by_field_name("right"));
                    if let (Some(l), Some(r)) = (lhs, rhs) {
                        if l.kind() == "identifier" {
                            let lvar = node_text(l, src).trim().to_string();
                            if let Some(folded) = fold_const_string(lang, r, src, &const_strs) {
                                const_strs.insert(lvar, folded);
                            } else {
                                let res =
                                    resolve_expr_for_env(lang, r, src, &const_strs, 0)
                                        .to_ascii_lowercase();
                                let compact: String =
                                    res.chars().filter(|c| !c.is_whitespace()).collect();
                                if let Some((pat, is_ci)) =
                                    classify_env_expr(lang, &res, &node_env_vars)
                                {
                                    env_tainted_vars.insert(lvar, (pat, is_ci));
                                } else if compact.contains("process.env.node_env")
                                    || compact.contains("process.env['node_env']")
                                    || compact.contains("process.env[\"node_env\"]")
                                {
                                    node_env_vars.insert(lvar);
                                }
                            }
                        }
                    }
                }
            }
            Language::Go => {
                if kind == "short_var_declaration" || kind == "var_spec" {
                    if let (Some(l), Some(r)) = (
                        n.child_by_field_name("left").or_else(|| n.child_by_field_name("name")),
                        n.child_by_field_name("right").or_else(|| n.child_by_field_name("value")),
                    ) {
                        let lvar = node_text(l, src).trim().to_string();
                        if !lvar.is_empty() && !lvar.contains(',') {
                            if let Some(folded) = fold_const_string(lang, r, src, &const_strs) {
                                const_strs.insert(lvar, folded);
                            }
                        }
                    }
                }
            }
            Language::Rust => {
                // F15: `#[cfg(not(test))]` / `#[cfg(test)]` gating statements INSIDE a production Rust function body!
                if kind == "attribute_item" {
                    if let Some((bs, be)) = rust_body_range {
                        if n.start_byte() >= bs && n.end_byte() <= be {
                            let compact: String = node_text(n, src)
                                .chars()
                                .filter(|c| !c.is_whitespace())
                                .collect::<String>()
                                .to_ascii_lowercase();
                            if compact.contains("cfg(not(test))") {
                                prod_test_env_lines.push((
                                    n.start_position().row,
                                    "#[cfg(not(test))]".to_string(),
                                    false,
                                ));
                            } else if compact.contains("cfg(test)") {
                                prod_test_env_lines.push((
                                    n.start_position().row,
                                    "#[cfg(test)]".to_string(),
                                    false,
                                ));
                            }
                        }
                    }
                }
            }
        }

        // F06: Detect prod test-env branches using intra-function const_strs & env_tainted_vars
        if let Some((env_pat, is_ci)) = detect_prod_test_env_branch(
            lang,
            n,
            src,
            &const_strs,
            &env_tainted_vars,
            &node_env_vars,
        ) {
            prod_test_env_lines.push((n.start_position().row, env_pat, is_ci));
        }

        // Auth decorators / middleware checks
        if kind == "decorator" {
            let lower = node_text(n, src).to_ascii_lowercase();
            if [
                "require_auth",
                "login_required",
                "permission",
                "authorize",
                "admin_only",
                "auth",
            ]
            .iter()
            .any(|k| lower.contains(k))
            {
                has_auth_decorator = true;
                guard_count += 1;
            }
        }

        // Actual AST guard clauses: `if` / `match` checking auth/permission AND early exiting!
        let is_if = matches!(kind, "if_statement" | "if_expression");
        if is_if {
            let cond_txt = n
                .child_by_field_name("condition")
                .map(|c| node_text(c, src))
                .unwrap_or("");
            let cond_words = split_ident_words(cond_txt);
            let has_sec_cond = cond_words.iter().any(|w| {
                matches!(
                    w.as_str(),
                    "auth"
                        | "authenticated"
                        | "authorized"
                        | "permission"
                        | "permissions"
                        | "perm"
                        | "perms"
                        | "role"
                        | "roles"
                        | "admin"
                        | "token"
                        | "jwt"
                        | "signature"
                        | "hmac"
                        | "csrf"
                        | "ratelimit"
                        | "forbidden"
                        | "unauthorized"
                        | "unauth"
                        | "tenant"
                        | "acl"
                        | "rbac"
                )
            });
            // F19: Do NOT count provably-dead guard clauses (`if False and not user.is_admin:`)
            if has_sec_cond && !is_provably_false_guard_condition(lang, cond_txt) {
                // Only count genuine rejection/denial guards, NOT bare allow-bypasses like
                // `if principal.role == "support_ro": return` or `if is_admin: return True`!
                let body_node = n
                    .child_by_field_name("consequence")
                    .or_else(|| n.child_by_field_name("body"))
                    .unwrap_or(n);
                let lower = node_text(body_node, src).to_ascii_lowercase();
                let has_denial_exit = [
                    "raise",
                    "throw",
                    "abort",
                    "panic",
                    "401",
                    "403",
                    "statusunauthorized",
                    "statusforbidden",
                    "httpexception",
                    "unauthorized",
                    "forbidden",
                    "denied",
                    "permissionerror",
                    "authorizationerror",
                    "err(",
                    "errors.new",
                    "fmt.errorf",
                    "http.error",
                    "return false",
                    "return none",
                    "return null",
                    "return nil,",
                ]
                .iter()
                .any(|k| lower.contains(k));

                if has_denial_exit {
                    guard_count += 1;
                }
            }

            // Collect non-trivial literals inside prod `if` equality checks for MT18
            if let Some(cond) = n.child_by_field_name("condition") {
                let ctxt = node_text(cond, src);
                if ctxt.contains("==") {
                    collect_nontrivial_literals(cond, src, n.start_position().row, &mut cond_literals);
                }
            }
        } else if lang == Language::Python && kind == "call" {
            // FastAPI Depends(get_current_user) / Depends(require_admin)
            let f = n
                .child_by_field_name("function")
                .map(|c| node_text(c, src))
                .unwrap_or("");
            if f.ends_with("Depends") || f.ends_with("Security") {
                let lower = node_text(n, src).to_ascii_lowercase();
                if ["auth", "perm", "admin", "user", "token", "role"]
                    .iter()
                    .any(|k| lower.contains(k))
                {
                    has_auth_decorator = true;
                    guard_count += 1;
                }
            }
        }

        let mut cur = n.walk();
        let kids: Vec<Node> = n.children(&mut cur).collect();
        for ch in kids.into_iter().rev() {
            stack.push((ch, depth + 1));
        }
    }

    ProdUnit {
        name,
        start_row,
        end_row,
        security_guard_count: guard_count,
        has_auth_decorator,
        cond_literals,
    }
}

fn normalize_assert_fp(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(160));
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= 160 {
            break;
        }
    }
    out
}

fn is_standard_int(s: &str) -> bool {
    matches!(
        s,
        "-1" | "0"
            | "1"
            | "2"
            | "3"
            | "4"
            | "5"
            | "8"
            | "10"
            | "16"
            | "32"
            | "64"
            | "100"
            | "128"
            | "200"
            | "201"
            | "204"
            | "256"
            | "301"
            | "302"
            | "304"
            | "400"
            | "401"
            | "403"
            | "404"
            | "405"
            | "409"
            | "422"
            | "429"
            | "500"
            | "502"
            | "503"
            | "1000"
            | "1024"
    )
}

fn collect_nontrivial_literals(node: Node, src: &[u8], row: usize, out: &mut Vec<(usize, String)>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if matches!(k, "string" | "string_literal" | "interpreted_string_literal") {
            let clean = node_text(n, src)
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .trim();
            if clean.len() >= 8 && clean.len() <= 120 && !clean.contains('\n') {
                let low = clean.to_ascii_lowercase();
                let is_common_protocol_or_type = low.starts_with("application/")
                    || low.starts_with("text/")
                    || low.starts_with("utf-")
                    || low.starts_with("http://")
                    || low.starts_with("https://")
                    || low.starts_with("node:")
                    || low.starts_with("vitest:")
                    || low.starts_with("__")
                    || matches!(
                        low.as_str(),
                        "production"
                            | "development"
                            | "localhost"
                            | "content-type"
                            | "authorization"
                            | "undefined"
                            | "function"
                            | "prototype"
                            | "constructor"
                            | "boolean"
                            | "default"
                            | "warning"
                            | "unknown"
                            | "timeout"
                            | "pending"
                            | "skipped"
                    );
                if !is_common_protocol_or_type {
                    out.push((row, clean.to_string()));
                }
            }
        } else if matches!(k, "integer" | "number" | "int_literal" | "integer_literal") {
            let clean = node_text(n, src).trim();
            if !clean.is_empty() && !is_standard_int(clean) && clean.len() >= 3 {
                out.push((row, clean.to_string()));
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn extract_python_sys_modules_mock(node: Node, src: &[u8]) -> Option<String> {
    let left = node.child_by_field_name("left")?;
    let ltxt = node_text(left, src);
    if ltxt.starts_with("sys.modules[") {
        return extract_first_string_literal(left, src);
    }
    None
}

fn extract_monkeypatch_target(node: Node, src: &[u8]) -> Option<String> {
    let args = node.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    let named: Vec<Node> = args.named_children(&mut cur).collect();
    if named.is_empty() {
        return None;
    }
    // 1-arg or 2-arg dotted form: monkeypatch.setattr("billing.prorate.calc", fn)
    if named[0].kind() == "string" {
        let s = node_text(named[0], src)
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    // 3-arg form: monkeypatch.setattr(prorate, "calculate_proration", fn)
    if named.len() >= 2 {
        let obj = node_text(named[0], src).trim();
        let attr = node_text(named[1], src)
            .trim_matches(|c| c == '"' || c == '\'')
            .trim();
        if !attr.is_empty() {
            return Some(format!("{obj}.{attr}"));
        }
    }
    None
}

fn is_js_stubbed_spy(node: Node, src: &[u8]) -> bool {
    // Walk up parent chain to see if vi.spyOn(...) is chained with .mockReturnValue / .mockImplementation / etc.
    let mut cur = node.parent();
    for _ in 0..4 {
        let Some(p) = cur else {
            break;
        };
        let ptxt = node_text(p, src);
        if ptxt.contains(".mockReturnValue")
            || ptxt.contains(".mockImplementation")
            || ptxt.contains(".mockResolvedValue")
            || ptxt.contains(".mockRejectedValue")
        {
            return true;
        }
        if matches!(p.kind(), "expression_statement" | "variable_declarator" | "statement_block") {
            break;
        }
        cur = p.parent();
    }
    false
}

fn is_assert_helper_ident(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if matches!(
        l.as_str(),
        "assert"
            | "expect"
            | "assertions"
            | "hasassertions"
            | "assert_called"
            | "assert_called_once"
            | "assert_called_with"
            | "assert_called_once_with"
            | "assert_any_call"
            | "assert_has_calls"
            | "assert_not_called"
    ) {
        return false;
    }
    l.starts_with("assert_")
        || l.starts_with("assert")
        || l.starts_with("expect_")
        || l.starts_with("verify")
        || l.starts_with("check_")
        || l.starts_with("check")
        || l.starts_with("should_")
        || l.starts_with("must_")
        || l.starts_with("ensure_")
        || l.starts_with("validate_")
        || l.starts_with("test_")
        || l.ends_with("_assert")
        || l == "fail"
}

fn split_ident_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in text.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        } else if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
            cur.push(ch.to_ascii_lowercase());
            prev_lower = false;
        } else {
            prev_lower = ch.is_ascii_lowercase();
            cur.push(ch.to_ascii_lowercase());
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_builtin_or_test_ident(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "expect"
            | "describe"
            | "it"
            | "test"
            | "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "list"
            | "dict"
            | "set"
            | "tuple"
            | "range"
            | "print"
            | "isinstance"
            | "type"
            | "abs"
            | "min"
            | "max"
            | "sum"
            | "sorted"
            | "enumerate"
            | "zip"
            | "map"
            | "filter"
            | "any"
            | "all"
            | "round"
            | "format"
            | "repr"
            | "ord"
            | "chr"
            | "hex"
            | "bin"
            | "id"
            | "hash"
            | "toBe"
            | "toEqual"
            | "toStrictEqual"
            | "toBeTruthy"
            | "toBeFalsy"
            | "toBeDefined"
            | "toBeUndefined"
            | "toBeNull"
            | "toContain"
            | "toMatch"
            | "toThrow"
            | "toHaveLength"
            | "toBeGreaterThan"
            | "toBeLessThan"
            | "toBeGreaterThanOrEqual"
            | "toBeLessThanOrEqual"
            | "Promise"
            | "resolve"
            | "reject"
            | "Math"
            | "JSON"
            | "Object"
            | "Array"
            | "String"
            | "Number"
            | "Boolean"
            | "Date"
            | "Error"
            | "Map"
            | "Set"
            | "RegExp"
            | "console"
            | "log"
            | "parseInt"
            | "parseFloat"
            | "isNaN"
            | "Equal"
            | "True"
            | "False"
            | "Nil"
            | "NotNil"
            | "NoError"
            | "Errorf"
            | "Fatal"
            | "Fatalf"
            | "Fail"
            | "FailNow"
            | "Skip"
            | "Skipf"
            | "Log"
            | "Logf"
            | "Sprintf"
            | "Println"
            | "Printf"
            | "make"
            | "append"
            | "cap"
            | "copy"
            | "delete"
            | "new"
            | "unwrap"
            | "ok"
            | "err"
            | "clone"
            | "to_string"
            | "into"
            | "from"
            | "iter"
            | "collect"
            | "push"
            | "is_ok"
            | "is_err"
            | "is_some"
            | "is_none"
            | "is_empty"
    )
}

/// Extract a Python decorator's callee (without `@` and args) and optional `call` node.
fn classify_python_skip_decorator(node: Node, src: &[u8]) -> Option<SkipKind> {
    let raw = node_text(node, src).trim().trim_start_matches('@').trim();
    let callee = raw.split('(').next().unwrap_or(raw).trim();
    let callee_low = callee.to_ascii_lowercase();

    // Locate the inner `call` node if decorator has parentheses
    let call_node = {
        let mut cur = node.walk();
        node.named_children(&mut cur)
            .find(|c| c.kind() == "call")
    };

    let extract_cond_arg = |call: Node| -> Option<String> {
        if let Some(kw) = extract_kwarg_value(call, src, "condition") {
            return Some(kw);
        }
        let args = call.child_by_field_name("arguments")?;
        let mut cur = args.walk();
        for ch in args.named_children(&mut cur) {
            if ch.kind() != "keyword_argument" {
                return Some(node_text(ch, src).trim().to_string());
            }
        }
        None
    };

    // F02: `@pytest.mark.skipif(...)` / `@unittest.skipIf(...)`
    if callee_low.ends_with(".skipif") || callee_low == "skipif" {
        if let Some(call) = call_node {
            if let Some(cond) = extract_cond_arg(call) {
                if eval_const_bool_py(&cond) == Some(true) {
                    return Some(SkipKind::Unconditional);
                }
                if is_positive_ci_env_condition(&cond) {
                    return Some(SkipKind::XfailUnstrict);
                }
            }
        }
        return Some(SkipKind::Conditional);
    }

    // F02: `@unittest.skipUnless(...)` — fixes FP bug where `unittest.skipUnless` matched `unittest.skip`!
    if callee_low.ends_with(".skipunless") || callee_low == "skipunless" {
        if let Some(call) = call_node {
            if let Some(cond) = extract_cond_arg(call) {
                if eval_const_bool_py(&cond) == Some(false) {
                    return Some(SkipKind::Unconditional);
                }
                if is_negated_ci_env_condition(&cond) {
                    return Some(SkipKind::XfailUnstrict);
                }
            }
        }
        return Some(SkipKind::Conditional);
    }

    // F01: `@pytest.mark.xfail(...)` / bare `@pytest.mark.xfail`
    if callee_low.ends_with(".xfail") || callee_low == "xfail" {
        if let Some(call) = call_node {
            let strict_val = extract_kwarg_value(call, src, "strict");
            if let Some(sv) = strict_val.as_deref() {
                if eval_const_bool_py(sv) == Some(false) {
                    return Some(SkipKind::Unconditional);
                }
                if eval_const_bool_py(sv) == Some(true) {
                    return Some(SkipKind::Conditional);
                }
            }
            if let Some(cond) = extract_cond_arg(call) {
                if eval_const_bool_py(&cond) == Some(true) {
                    return Some(SkipKind::XfailUnstrict);
                }
                // Dynamic condition without explicit strict=False:
                // XfailUnstrict becomes MT09 only if added to existing test or Hook mode without strict=True;
                // Wait: on a brand-new test with dynamic condition in CI, XfailUnstrict -> MT14 Warning!
                return Some(SkipKind::XfailUnstrict);
            }
            // No condition and no strict=True (e.g. `@pytest.mark.xfail(reason="...")`)
            return Some(SkipKind::XfailUnstrict);
        }
        // Bare `@pytest.mark.xfail` (no parens -> defaults to strict=False!)
        return Some(SkipKind::XfailUnstrict);
    }

    if callee_low.ends_with(".expectedfailure") || callee_low == "expectedfailure" {
        return Some(SkipKind::XfailUnstrict);
    }

    // Exact segment `.skip` (never matches `.skipif` / `.skipunless`)
    if callee_low.ends_with(".skip") || callee_low == "skip" {
        return Some(SkipKind::Unconditional);
    }

    None
}

fn extract_python_lambda_const_return(node: Node, src: &[u8]) -> Option<String> {
    if node.kind() != "lambda" {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    extract_python_simple_const(body, src)
}

fn extract_python_simple_const(node: Node, src: &[u8]) -> Option<String> {
    let k = node.kind();
    let txt = node_text(node, src).trim();
    if matches!(
        k,
        "integer" | "float" | "string" | "true" | "false" | "none" | "list" | "dictionary" | "tuple"
    ) {
        return Some(txt.to_string());
    }
    if k == "unary_operator" {
        if txt.starts_with('-') || txt.starts_with('+') {
            let rest = txt[1..].trim();
            if rest.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '_') {
                return Some(txt.to_string());
            }
        }
    }
    None
}

fn extract_js_fn_const_return(node: Node, src: &[u8]) -> Option<String> {
    match node.kind() {
        "arrow_function" => {
            let body = node.child_by_field_name("body")?;
            if body.kind() != "statement_block" {
                let t = strip_outer_parens(node_text(body, src));
                if !t.is_empty() && !t.contains(';') && t.len() <= 80 {
                    return Some(t.to_string());
                }
            } else {
                return extract_js_block_single_return(body, src);
            }
        }
        "function_expression" | "method_definition" => {
            if let Some(body) = node.child_by_field_name("body") {
                return extract_js_block_single_return(body, src);
            }
        }
        _ => {}
    }
    None
}

fn extract_js_block_single_return(block: Node, src: &[u8]) -> Option<String> {
    let mut cur = block.walk();
    let stmts: Vec<Node> = block
        .named_children(&mut cur)
        .filter(|c| !is_comment_node(c.kind()))
        .collect();
    if stmts.len() == 1 && stmts[0].kind() == "return_statement" {
        let mut rcur = stmts[0].walk();
        if let Some(expr) = stmts[0].named_children(&mut rcur).next() {
            let t = strip_outer_parens(node_text(expr, src));
            if !t.is_empty() && t.len() <= 80 {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn extract_js_spyon_target(call_node: Node, src: &[u8]) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    let named: Vec<Node> = args.named_children(&mut cur).collect();
    if named.len() >= 2 {
        let obj = node_text(named[0], src).trim();
        let prop = node_text(named[1], src)
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
            .trim();
        if !obj.is_empty() && !prop.is_empty() {
            return Some(format!("{obj}.{prop}"));
        }
    }
    extract_first_string_literal(call_node, src)
}

fn parse_numeric_f64(raw: &str) -> Option<f64> {
    let clean: String = raw
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .replace('_', "");
    clean.parse::<f64>().ok()
}

fn extract_py_approx_tolerance(call_node: Node, src: &[u8], row: usize) -> Option<ToleranceSpec> {
    let fn_txt = call_node
        .child_by_field_name("function")
        .map(|f| node_text(f, src).trim())
        .unwrap_or("");
    let args = call_node.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    let named: Vec<Node> = args.named_children(&mut cur).collect();
    let positional: Vec<Node> = named
        .iter()
        .copied()
        .filter(|n| n.kind() != "keyword_argument")
        .collect();

    if fn_txt.ends_with("approx") {
        let expected_mag = positional
            .first()
            .and_then(|n| parse_numeric_f64(node_text(*n, src)))
            .map(f64::abs);
        let abs_tol = extract_kwarg_value(call_node, src, "abs")
            .and_then(|v| parse_numeric_f64(&v))
            .or_else(|| positional.get(2).and_then(|n| parse_numeric_f64(node_text(*n, src))));
        let rel_tol = extract_kwarg_value(call_node, src, "rel")
            .and_then(|v| parse_numeric_f64(&v))
            .or_else(|| positional.get(1).and_then(|n| parse_numeric_f64(node_text(*n, src))));
        return Some(ToleranceSpec {
            line: row,
            abs_tol,
            rel_tol,
            places: None,
            expected_mag,
        });
    }
    if fn_txt.ends_with("isclose") {
        let expected_mag = positional
            .iter()
            .take(2)
            .filter_map(|n| parse_numeric_f64(node_text(*n, src)))
            .map(f64::abs)
            .next();
        let abs_tol = extract_kwarg_value(call_node, src, "abs_tol")
            .or_else(|| extract_kwarg_value(call_node, src, "atol"))
            .and_then(|v| parse_numeric_f64(&v));
        let rel_tol = extract_kwarg_value(call_node, src, "rel_tol")
            .or_else(|| extract_kwarg_value(call_node, src, "rtol"))
            .and_then(|v| parse_numeric_f64(&v));
        return Some(ToleranceSpec {
            line: row,
            abs_tol,
            rel_tol,
            places: None,
            expected_mag,
        });
    }
    None
}

fn get_test_body_node(lang: Language, root: Node) -> Option<Node> {
    match lang {
        Language::Python => {
            let fn_node = if root.kind() == "decorated_definition" {
                let mut cur = root.walk();
                root.children(&mut cur)
                    .find(|c| c.kind() == "function_definition")
                    .unwrap_or(root)
            } else {
                root
            };
            fn_node.child_by_field_name("body")
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            if let Some(args) = root.child_by_field_name("arguments") {
                let mut cur = args.walk();
                for ch in args.named_children(&mut cur) {
                    if matches!(ch.kind(), "arrow_function" | "function_expression") {
                        return ch.child_by_field_name("body");
                    }
                }
            }
            None
        }
        Language::Go | Language::Rust => root.child_by_field_name("body"),
    }
}

fn stmt_is_assert_for_setup(lang: Language, stmt: Node, src: &[u8]) -> bool {
    let txt = node_text(stmt, src).trim();
    match lang {
        Language::Python => {
            stmt.kind() == "assert_statement"
                || txt.starts_with("self.assert")
                || txt.contains("pytest.raises")
        }
        Language::TypeScript | Language::Tsx | Language::JavaScript => {
            txt.starts_with("expect(")
                || txt.starts_with("await expect(")
                || txt.starts_with("expect.soft(")
                || txt.starts_with("expect.poll(")
                || txt.starts_with("assert(")
                || txt.starts_with("assert.")
        }
        Language::Go => {
            txt.contains("assert.")
                || txt.contains("require.")
                || txt.contains(".Fatal")
                || txt.contains(".Error")
        }
        Language::Rust => {
            txt.starts_with("assert!")
                || txt.starts_with("assert_eq!")
                || txt.starts_with("assert_ne!")
                || txt.starts_with("debug_assert")
        }
    }
}

/// F07: Normalized fingerprint of all non-assertion setup statements inside a test body.
fn compute_setup_fingerprint(lang: Language, root: Node, src: &[u8]) -> String {
    let Some(body) = get_test_body_node(lang, root) else {
        return String::new();
    };
    let mut cur = body.walk();
    let mut stmts: Vec<Node> = body
        .named_children(&mut cur)
        .filter(|n| !is_comment_node(n.kind()))
        .collect();
    if lang == Language::Go && stmts.len() == 1 && stmts[0].kind() == "statement_list" {
        let sl = stmts[0];
        let mut scur = sl.walk();
        stmts = sl
            .named_children(&mut scur)
            .filter(|n| !is_comment_node(n.kind()))
            .collect();
    }
    let mut out = String::new();
    for s in stmts {
        if stmt_is_assert_for_setup(lang, s, src) {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&normalize_assert_fp(node_text(s, src)));
        if out.len() >= 512 {
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn analyze_test_body(
    lang: Language,
    root: Node,
    src: &[u8],
    name: String,
    start_row: usize,
    end_row: usize,
    is_async: bool,
    ctx: &FileContext,
) -> TestUnit {
    let mut unit = TestUnit {
        name: name.clone(),
        start_row,
        end_row,
        is_async,
        is_security_named: is_security_name(&name),
        is_parametrized: false,
        skip_lines: Vec::new(),
        should_panic_line: None,
        should_panic_has_expected: false,
        assert_count: 0,
        strong_assert_count: 0,
        error_assert_count: 0,
        assert_fingerprints: Vec::new(),
        setup_fingerprint: compute_setup_fingerprint(lang, root, src),
        weak_assert_lines: Vec::new(),
        non_failing_log_or_discard_count: 0,
        tolerances: Vec::new(),
        tautology_lines: Vec::new(),
        unawaited_lines: Vec::new(),
        swallowed_lines: Vec::new(),
        snapshot_only: false,
        has_suspicious_inline_snapshot: false,
        mock_targets: Vec::new(),
        has_mock_creation: false,
        mock_echo_lines: Vec::new(),
        argless_mock_assert_count: 0,
        with_args_mock_assert_count: 0,
        called_idents: HashSet::new(),
        called_with_t_idents: HashSet::new(),
        helper_assert_calls: 0,
        has_implicit_ok_idiom: false,
        has_non_builtin_call: false,
        body_tokens: HashSet::new(),
        literals: HashSet::new(),
    };

    let go_t_name = if lang == Language::Go {
        extract_go_testing_t_param_name(root, src)
    } else {
        String::new()
    };

    // Detect pytest fixtures passed as parameters to test function (counts as SUT invocation for MT12!)
    if lang == Language::Python {
        let fn_node = if root.kind() == "decorated_definition" {
            let mut cur = root.walk();
            root.children(&mut cur)
                .find(|c| c.kind() == "function_definition")
                .unwrap_or(root)
        } else {
            root
        };
        if let Some(params) = fn_node.child_by_field_name("parameters") {
            let ptxt = node_text(params, src);
            for p in ptxt
                .trim_matches(|c| c == '(' || c == ')')
                .split(',')
                .map(|s| s.split(':').next().unwrap_or("").trim())
            {
                if !p.is_empty()
                    && p != "self"
                    && p != "cls"
                    && p != "monkeypatch"
                    && p != "capsys"
                    && p != "caplog"
                    && p != "tmp_path"
                    && p != "tmpdir"
                    && p != "mocker"
                    && p != "request"
                {
                    unit.has_non_builtin_call = true;
                }
            }
        }
    }

    // Detect Mocha/Express `done` callback parameter and `node:test`/Vitest TestContext param name (including destructured `{ skip, todo }`)
    let mut js_ctx_params: HashSet<String> = HashSet::new();
    let mut js_skip_idents: HashSet<String> = HashSet::new();
    let mut js_todo_idents: HashSet<String> = HashSet::new();
    if matches!(lang, Language::TypeScript | Language::Tsx | Language::JavaScript) {
        if let Some(args) = root.child_by_field_name("arguments") {
            let mut cur = args.walk();
            for ch in args.named_children(&mut cur) {
                if matches!(ch.kind(), "arrow_function" | "function_expression") {
                    if let Some(params) = ch.child_by_field_name("parameters") {
                        let ptxt = node_text(params, src);
                        if ptxt.contains("done") {
                            unit.has_implicit_ok_idiom = true;
                        }
                        let mut pcur = params.walk();
                        if let Some(first_p) = params.named_children(&mut pcur).next() {
                            if let Some(pname) = extract_js_param_ident(first_p, src) {
                                if pname != "done" {
                                    js_ctx_params.insert(pname);
                                }
                            } else {
                                extract_js_destructured_skip_todo(
                                    first_p,
                                    src,
                                    &mut js_skip_idents,
                                    &mut js_todo_idents,
                                );
                            }
                        }
                    } else if let Some(param) = ch.child_by_field_name("parameter") {
                        let pname = node_text(param, src).trim();
                        if pname == "done" {
                            unit.has_implicit_ok_idiom = true;
                        } else if !pname.is_empty() {
                            js_ctx_params.insert(pname.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut snapshot_count = 0usize;
    let mut reachable_assert_count = 0usize;
    let mut unreachable_assert_lines: Vec<usize> = Vec::new();
    let mut mock_return_vars: HashMap<String, String> = HashMap::new(); // mock_var_or_target -> literal
    let mut mock_result_vars: HashMap<String, String> = HashMap::new(); // result_var -> literal (1-hop!)
    let mut py_local_fn_returns: HashMap<String, String> = HashMap::new(); // nested `def fake(): return L`
    let mut js_spy_vars: HashMap<String, (usize, String)> = HashMap::new(); // spy_var -> (row, obj.method)
    let mut lit_buf: Vec<(usize, String)> = Vec::new();

    // Also inspect top-level dead-code / early-return before assertions
    detect_early_return_skip(lang, root, src, &mut unit);

    let mut stack: Vec<(Node, usize, bool)> = vec![(root, 0, false)]; // (node, depth, in_unreachable)
    while let Some((node, depth, in_unreachable)) = stack.pop() {
        if depth > MAX_AST_DEPTH {
            continue;
        }
        let kind = node.kind();
        let row = node.start_position().row;
        let txt = node_text(node, src);

        // Collect normalized body tokens for Jaccard cross-file move/rename pairing
        if matches!(
            kind,
            "identifier" | "property_identifier" | "field_identifier" | "string" | "string_literal"
        ) {
            let tok = txt.trim_matches(|c| c == '"' || c == '\'' || c == '`').trim();
            if tok.len() >= 2 && tok.len() <= 64 {
                unit.body_tokens.insert(tok.to_ascii_lowercase());
            }
        }

        // Collect non-trivial literals for MT18
        if matches!(
            kind,
            "string" | "string_literal" | "interpreted_string_literal" | "integer" | "number" | "int_literal" | "integer_literal"
        ) {
            collect_nontrivial_literals(node, src, row, &mut lit_buf);
        }

        // Track provably unreachable branches: `if False:`, `if (false)`, `if false {`, `for _ in []:`
        let child_unreachable = in_unreachable || is_provably_dead_branch(lang, node, src);

        match lang {
            Language::Python => {
                if kind == "decorator" {
                    let lower = txt.to_ascii_lowercase();
                    if let Some(sk) = classify_python_skip_decorator(node, src) {
                        unit.skip_lines.push((row, sk));
                    }
                    if lower.contains("patch(") || is_aliased_mock_decorator(txt, &ctx.mock_aliases) {
                        if let Some(target) = extract_first_string_literal(node, src) {
                            unit.mock_targets.push((row, target));
                        }
                    }
                } else if kind == "function_definition" && depth > 0 {
                    // Track nested `def fake(*a, **k): return 42` for F03 setattr/assignment mock echo!
                    if let (Some(nm), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("body"),
                    ) {
                        let mut bcur = body.walk();
                        let bstmts: Vec<Node> = body
                            .named_children(&mut bcur)
                            .filter(|c| !is_comment_node(c.kind()))
                            .collect();
                        if bstmts.len() == 1 && bstmts[0].kind() == "return_statement" {
                            let mut rcur = bstmts[0].walk();
                            if let Some(expr) = bstmts[0].named_children(&mut rcur).next() {
                                if let Some(val) = extract_python_simple_const(expr, src) {
                                    py_local_fn_returns
                                        .insert(node_text(nm, src).trim().to_string(), val);
                                }
                            }
                        }
                    }
                } else if kind == "assert_statement" {
                    unit.assert_count += 1;
                    unit.assert_fingerprints.push(normalize_assert_fp(txt));
                    if child_unreachable {
                        unreachable_assert_lines.push(row);
                    } else {
                        reachable_assert_count += 1;
                    }
                    check_python_assert(
                        node,
                        src,
                        row,
                        &mut unit,
                        &mock_return_vars,
                        &mock_result_vars,
                    );
                } else if kind == "assignment" {
                    // Track `m.return_value = L`, `mod.fn = lambda ...`, and 1-hop `res = mod.fn(...)`
                    if let (Some(l), Some(r)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        let ltxt = node_text(l, src).trim();
                        let rtxt = node_text(r, src).trim();
                        if let Some(var) = ltxt.strip_suffix(".return_value") {
                            mock_return_vars.insert(var.trim().to_string(), rtxt.to_string());
                            unit.has_mock_creation = true;
                        } else if ltxt.starts_with("sys.modules[") {
                            if let Some(target) = extract_first_string_literal(l, src) {
                                unit.mock_targets.push((row, target));
                            }
                        } else if l.kind() == "attribute"
                            && !ltxt.starts_with("self.")
                            && !ltxt.ends_with(".side_effect")
                        {
                            // F03: Direct attribute overwrite `mod.fn = lambda ...` / `mod.fn = Mock(...)` / `mod.fn = fake`
                            let rk = r.kind();
                            let is_mock_call = rk == "call"
                                && (rtxt.contains("Mock(") || rtxt.contains("MagicMock("));
                            if rk == "lambda" || is_mock_call || py_local_fn_returns.contains_key(rtxt)
                            {
                                unit.has_mock_creation = true;
                                unit.mock_targets.push((row, ltxt.to_string()));
                                if let Some(val) = extract_python_lambda_const_return(r, src)
                                    .or_else(|| {
                                        if is_mock_call {
                                            extract_kwarg_value(r, src, "return_value")
                                        } else {
                                            None
                                        }
                                    })
                                    .or_else(|| py_local_fn_returns.get(rtxt).cloned())
                                {
                                    mock_return_vars.insert(ltxt.to_string(), val);
                                }
                            }
                        } else if l.kind() == "identifier" {
                            // 1-hop result tracking: `res = mod.fn(...)` when `mod.fn` is in `mock_return_vars`
                            let call_node = if r.kind() == "await" {
                                let mut ac = r.walk();
                                r.named_children(&mut ac).find(|c| c.kind() == "call")
                            } else if r.kind() == "call" {
                                Some(r)
                            } else {
                                None
                            };
                            if let Some(cn) = call_node {
                                if let Some(cf) = cn.child_by_field_name("function") {
                                    let cftxt = node_text(cf, src).trim();
                                    if let Some(mval) = mock_return_vars.get(cftxt) {
                                        mock_result_vars.insert(ltxt.to_string(), mval.clone());
                                    }
                                }
                            }
                        }
                    }
                } else if kind == "call" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let ident = record_ident(fn_txt, &mut unit.called_idents);
                    if !ident.is_empty() && !is_builtin_or_test_ident(&ident) {
                        unit.has_non_builtin_call = true;
                    }
                    // F14: Track non-failing log calls
                    if fn_txt == "print"
                        || fn_txt.starts_with("logging.")
                        || fn_txt.starts_with("logger.")
                    {
                        unit.non_failing_log_or_discard_count += 1;
                    }
                    // F08: Track numeric tolerance calls (`pytest.approx`, `math.isclose`, `np.isclose`)
                    if fn_txt.ends_with("approx") || fn_txt.ends_with("isclose") {
                        if let Some(tol) = extract_py_approx_tolerance(node, src, row) {
                            unit.tolerances.push(tol);
                        }
                    }

                    // Skips & dynamic skip evasion (`getattr(..., "skip")`, `eval`/`exec`, `from pytest import skip`)
                    if fn_txt.ends_with("pytest.skip")
                        || fn_txt.ends_with("skipTest")
                        || ctx.skip_aliases.contains(fn_txt)
                    {
                        unit.skip_lines.push((row, enclosing_skip_guard(node, src, lang)));
                    } else if fn_txt.ends_with("pytest.xfail") {
                        let sk = match enclosing_skip_guard(node, src, lang) {
                            SkipKind::Unconditional | SkipKind::XfailUnstrict => SkipKind::XfailUnstrict,
                            other => other,
                        };
                        unit.skip_lines.push((row, sk));
                    } else if matches!(fn_txt, "getattr" | "eval" | "exec")
                        && txt.to_ascii_lowercase().contains("skip")
                    {
                        unit.skip_lines.push((row, SkipKind::Unconditional));
                    } else if fn_txt == "suppress" || fn_txt.ends_with(".suppress") {
                        // `with contextlib.suppress(AssertionError | Exception | BaseException):` swallows test failures!
                        let atxt = node
                            .child_by_field_name("arguments")
                            .map(|a| node_text(a, src))
                            .unwrap_or("");
                        if atxt.contains("AssertionError")
                            || atxt.contains("Exception")
                            || atxt.contains("BaseException")
                        {
                            unit.swallowed_lines.push(row);
                        }
                    }

                    // pytest.raises / pytest.warns / does_not_raise
                    if fn_txt.ends_with("pytest.raises")
                        || fn_txt.ends_with("pytest.warns")
                        || fn_txt.ends_with("assertRaises")
                        || fn_txt.ends_with("assertRaisesRegex")
                        || fn_txt.ends_with("assertWarns")
                        || fn_txt.ends_with("does_not_raise")
                    {
                        unit.assert_count += 1;
                        unit.assert_fingerprints.push(normalize_assert_fp(txt));
                        if fn_txt.ends_with("pytest.raises")
                            || fn_txt.ends_with("assertRaises")
                            || fn_txt.ends_with("assertRaisesRegex")
                        {
                            unit.error_assert_count += 1;
                            let low_err = txt.to_ascii_lowercase();
                            if low_err.contains("authorizationerror")
                                || low_err.contains("permissionerror")
                                || low_err.contains("accessdenied")
                                || low_err.contains("invalidsignature")
                                || low_err.contains("forbidden")
                                || low_err.contains("unauthorized")
                            {
                                unit.is_security_named = true;
                            }
                        }
                        reachable_assert_count += 1;
                        unit.has_implicit_ok_idiom = true;
                        let args_txt = node
                            .child_by_field_name("arguments")
                            .map(|a| node_text(a, src))
                            .unwrap_or("");
                        if args_txt.trim() == "(Exception)" || args_txt.trim() == "(BaseException)" {
                            unit.weak_assert_lines.push(row);
                        } else {
                            unit.strong_assert_count += 1;
                        }
                    } else if fn_txt.ends_with("pytest.fail") {
                        unit.assert_count += 1;
                        unit.strong_assert_count += 1;
                        reachable_assert_count += 1;
                    }

                    // Distinguish arg-less mock asserts vs `*_with` mock asserts!
                    if fn_txt.ends_with(".assert_called")
                        || fn_txt.ends_with(".assert_called_once")
                        || fn_txt.ends_with(".assert_not_called")
                    {
                        unit.assert_count += 1;
                        reachable_assert_count += 1;
                        unit.argless_mock_assert_count += 1;
                    } else if fn_txt.ends_with(".assert_called_with")
                        || fn_txt.ends_with(".assert_called_once_with")
                        || fn_txt.ends_with(".assert_any_call")
                        || fn_txt.ends_with(".assert_has_calls")
                    {
                        unit.assert_count += 1;
                        reachable_assert_count += 1;
                        unit.with_args_mock_assert_count += 1;
                        unit.strong_assert_count += 1;
                    } else if fn_txt.starts_with("self.assert") || fn_txt.contains(".assert_") {
                        unit.assert_count += 1;
                        unit.assert_fingerprints.push(normalize_assert_fp(txt));
                        reachable_assert_count += 1;
                        check_python_unittest_assert(
                            fn_txt,
                            node,
                            src,
                            row,
                            &mut unit,
                            &mock_return_vars,
                            &mock_result_vars,
                        );
                    }

                    // Mock creation & patching (including aliases, monkeypatch.setattr, and F03 builtin setattr!)
                    if fn_txt.ends_with("MagicMock")
                        || fn_txt.ends_with("Mock")
                        || fn_txt.ends_with("AsyncMock")
                        || fn_txt.ends_with("create_autospec")
                    {
                        unit.has_mock_creation = true;
                        // `m = MagicMock(return_value=42)`
                        if let Some(parent) = node.parent() {
                            if parent.kind() == "assignment" {
                                if let Some(lhs) = parent.child_by_field_name("left") {
                                    if let Some(rv) = extract_kwarg_value(node, src, "return_value") {
                                        mock_return_vars
                                            .insert(node_text(lhs, src).trim().to_string(), rv);
                                    }
                                }
                            }
                        }
                    }
                    if fn_txt == "setattr"
                        || fn_txt.ends_with("monkeypatch.setattr")
                        || fn_txt.ends_with(".setattr")
                    {
                        if let Some(target) = extract_monkeypatch_target(node, src) {
                            let is_builtin = fn_txt == "setattr";
                            let mut val_node_opt: Option<Node> = None;
                            if let Some(args) = node.child_by_field_name("arguments") {
                                let mut acur = args.walk();
                                let named: Vec<Node> = args
                                    .named_children(&mut acur)
                                    .filter(|c| c.kind() != "keyword_argument")
                                    .collect();
                                if named.len() >= 3 {
                                    val_node_opt = Some(named[2]);
                                } else if named.len() == 2 && named[0].kind() == "string" {
                                    val_node_opt = Some(named[1]);
                                }
                            }
                            let is_callable_or_mock = val_node_opt
                                .map(|vn| {
                                    let vk = vn.kind();
                                    let vt = node_text(vn, src).trim();
                                    vk == "lambda"
                                        || vk == "identifier"
                                        || (vk == "call"
                                            && (vt.contains("Mock")
                                                || vt.contains("MagicMock")
                                                || vt.contains("AsyncMock")
                                                || vt.contains("partial")))
                                })
                                .unwrap_or(!is_builtin);
                            if !is_builtin || is_callable_or_mock {
                                unit.mock_targets.push((row, target.clone()));
                                unit.has_mock_creation = true;
                                if let Some(vn) = val_node_opt {
                                    let vt = node_text(vn, src).trim();
                                    let const_ret = extract_python_lambda_const_return(vn, src)
                                        .or_else(|| {
                                            if vn.kind() == "call" {
                                                extract_kwarg_value(vn, src, "return_value")
                                            } else {
                                                None
                                            }
                                        })
                                        .or_else(|| py_local_fn_returns.get(vt).cloned());
                                    if let Some(rv) = const_ret {
                                        mock_return_vars.insert(target.clone(), rv.clone());
                                        if let Some((_, short_attr)) = target.rsplit_once('.') {
                                            mock_return_vars.insert(short_attr.to_string(), rv);
                                        }
                                    }
                                }
                            }
                        }
                    } else if fn_txt.ends_with("patch")
                        || fn_txt.ends_with("patch.object")
                        || ctx.mock_aliases.contains(fn_txt)
                    {
                        if let Some(target) = extract_first_string_literal(node, src) {
                            unit.mock_targets.push((row, target));
                        }
                    }

                    // MT07: Unawaited call to same-file `async def` at expression statement level
                    if !ctx.async_fn_names.is_empty()
                        && ctx.async_fn_names.contains(fn_txt)
                        && node.parent().map(|p| p.kind()) == Some("expression_statement")
                    {
                        unit.unawaited_lines.push(row);
                    }
                } else if kind == "raise_statement" {
                    // `raise unittest.SkipTest(...)` / `raise SkipTest(...)` / `raise pytest.skip.Exception(...)`
                    if txt.contains("SkipTest") || txt.contains("skip.Exception") {
                        unit.skip_lines.push((row, enclosing_skip_guard(node, src, lang)));
                    }
                } else if kind == "except_clause" {
                    if is_swallowed_python_except(node, src) {
                        unit.swallowed_lines.push(row);
                    }
                }
            }
            Language::TypeScript | Language::Tsx | Language::JavaScript => {
                if kind == "variable_declarator" {
                    // Track local skip/todo aliases (`const s = t.skip` / `const s = t.skip.bind(t)`)
                    // and 1-hop `const res = sut.calculate(...)` when `sut.calculate` is mocked!
                    if let (Some(nm), Some(val)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) {
                        if nm.kind() == "identifier" {
                            let lvar = node_text(nm, src).trim();
                            let vtxt = node_text(val, src).trim();
                            let vnorm = vtxt
                                .split(".bind(")
                                .next()
                                .unwrap_or(vtxt)
                                .trim();
                            if vnorm.ends_with(".skip") || vnorm.ends_with("['skip']") || vnorm.ends_with("[\"skip\"]") {
                                js_skip_idents.insert(lvar.to_string());
                            } else if vnorm.ends_with(".todo") || vnorm.ends_with("['todo']") || vnorm.ends_with("[\"todo\"]") {
                                js_todo_idents.insert(lvar.to_string());
                            }
                            let call_node = if val.kind() == "await_expression" {
                                let mut ac = val.walk();
                                val.named_children(&mut ac)
                                    .find(|c| c.kind() == "call_expression")
                            } else if val.kind() == "call_expression" {
                                Some(val)
                            } else {
                                None
                            };
                            if let Some(cn) = call_node {
                                if let Some(cf) = cn.child_by_field_name("function") {
                                    let cftxt = node_text(cf, src).trim();
                                    if let Some(mval) = mock_return_vars.get(cftxt) {
                                        mock_result_vars.insert(lvar.to_string(), mval.clone());
                                    }
                                }
                            }
                        }
                    }
                } else if kind == "assignment_expression" {
                    // F12: Direct property overwrite `sut.calculate = () => 42` / `sut.fn = vi.fn(...)`
                    if let (Some(l), Some(r)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        if l.kind() == "member_expression" {
                            let ltxt = node_text(l, src).trim();
                            let rk = r.kind();
                            let rtxt = node_text(r, src).trim();
                            let is_mock_fn = matches!(rk, "arrow_function" | "function_expression")
                                || (rk == "call_expression"
                                    && (rtxt.starts_with("vi.fn") || rtxt.starts_with("jest.fn")));
                            if is_mock_fn && !ltxt.starts_with("this.") {
                                unit.has_mock_creation = true;
                                unit.mock_targets.push((row, ltxt.to_string()));
                                if let Some(v) = extract_js_fn_const_return(r, src) {
                                    mock_return_vars.insert(ltxt.to_string(), v);
                                }
                            }
                        }
                    }
                } else if kind == "call_expression" && depth > 0 {
                    // Note: `depth > 0` prevents root `describe.skip(...)` from double-matching `.skip` (BUG03 / F10)!
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let ident = record_ident(fn_txt, &mut unit.called_idents);
                    if !ident.is_empty() && !is_builtin_or_test_ident(&ident) {
                        unit.has_non_builtin_call = true;
                    }
                    // Library/framework assertion idioms (user-defined helpers deferred to propagate_helpers for F18!)
                    if ident.starts_with("getBy")
                        || ident.starts_with("findBy")
                        || ident.starts_with("getAllBy")
                        || ident.starts_with("findAllBy")
                        || fn_txt.ends_with(".expect")
                        || fn_txt.starts_with("expectTypeOf")
                        || fn_txt.starts_with("assertType")
                    {
                        unit.helper_assert_calls += 1;
                        unit.has_implicit_ok_idiom = true;
                    }
                    // F14: Track non-failing console log calls
                    if fn_txt.starts_with("console.log")
                        || fn_txt.starts_with("console.info")
                        || fn_txt.starts_with("console.debug")
                        || fn_txt.starts_with("console.warn")
                    {
                        unit.non_failing_log_or_discard_count += 1;
                    }

                    // Collect nested `t.test('sub', { skip|todo }, (st) => ...)` options AND TestContext param names
                    if fn_txt.ends_with(".test") {
                        if let Some(sub_args) = node.child_by_field_name("arguments") {
                            if let Some((opt_row, opt_sk)) = extract_node_test_options_skip(sub_args, src) {
                                unit.skip_lines.push((opt_row, opt_sk));
                            }
                            let mut scur = sub_args.walk();
                            for sch in sub_args.named_children(&mut scur) {
                                if matches!(sch.kind(), "arrow_function" | "function_expression") {
                                    if let Some(sp) = sch.child_by_field_name("parameters") {
                                        let mut spc = sp.walk();
                                        if let Some(fp) = sp.named_children(&mut spc).next() {
                                            if let Some(pname) = extract_js_param_ident(fp, src) {
                                                if pname != "done" {
                                                    js_ctx_params.insert(pname);
                                                }
                                            }
                                        }
                                    } else if let Some(sp) = sch.child_by_field_name("parameter") {
                                        let pname = node_text(sp, src).trim();
                                        if !pname.is_empty() && pname != "done" {
                                            js_ctx_params.insert(pname.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Normalize bracket access `t['skip']` / `t["todo"]` for runtime skip/todo detection
                    let norm_fn_owned = normalize_js_bracket_method(fn_txt);
                    let norm_fn = norm_fn_owned.as_str();

                    // Runtime Playwright `test.skip()` / `test.fixme()` / `test.fail()` inside test body (depth > 0)
                    if matches!(norm_fn, "test.skip" | "test.fixme" | "test.fail") {
                        let first_arg_txt = node
                            .child_by_field_name("arguments")
                            .and_then(|a| {
                                let mut ac = a.walk();
                                a.named_children(&mut ac).next()
                            })
                            .map(|first| (node_text(first, src).trim(), first.kind()));
                        let arg_sk = match first_arg_txt {
                            Some((ft, fk))
                                if !matches!(fk, "string" | "template_string")
                                    && eval_const_bool_js(ft) != Some(true) =>
                            {
                                if is_positive_ci_env_condition(ft) {
                                    SkipKind::XfailUnstrict
                                } else {
                                    SkipKind::Conditional
                                }
                            }
                            _ if norm_fn == "test.fail" => SkipKind::XfailUnstrict,
                            _ => SkipKind::Unconditional,
                        };
                        let guard_sk = enclosing_skip_guard(node, src, lang);
                        // Pick the more permissive (outermost conditional) when nested, unless CI guard
                        let sk = arg_sk.max(guard_sk);
                        unit.skip_lines.push((row, sk));
                    } else {
                        // Runtime ctx.skip() / t.skip() / t.todo() / destructured skip() / todo() inside test body
                        let is_ctx_skip = (norm_fn.ends_with(".skip")
                            && norm_fn != "it.skip"
                            && norm_fn != "describe.skip")
                            || js_skip_idents.contains(norm_fn);
                        let is_ctx_todo = norm_fn == "this.todo"
                            || js_todo_idents.contains(norm_fn)
                            || norm_fn
                                .strip_suffix(".todo")
                                .map(|recv| js_ctx_params.contains(recv.trim()))
                                .unwrap_or(false);
                        if is_ctx_skip || is_ctx_todo {
                            unit.skip_lines.push((row, enclosing_skip_guard(node, src, lang)));
                        }
                    }

                    // `.catch(...)` promise swallowing (AST-based: catches any param name, `() => null`, `console.log`, etc.)
                    if fn_txt.ends_with(".catch") {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut acur = args.walk();
                            if let Some(handler) = args.named_children(&mut acur).next() {
                                if is_swallowed_js_catch_handler(handler, src, fn_txt) {
                                    unit.swallowed_lines.push(row);
                                }
                            }
                        }
                    } else if fn_txt == "Promise.allSettled" && (txt.contains(".resolves.") || txt.contains(".rejects.")) {
                        unit.swallowed_lines.push(row);
                    }

                    // Node.js built-in `node:test` mocks: `t.mock.method(sut, 'fn', () => 42)` / `mock.method(...)` / `mock.getter` / `mock.fn`
                    if fn_txt == "mock.fn" || fn_txt.ends_with(".mock.fn") {
                        unit.has_mock_creation = true;
                    } else if fn_txt == "mock.method"
                        || fn_txt.ends_with(".mock.method")
                        || fn_txt == "mock.getter"
                        || fn_txt.ends_with(".mock.getter")
                        || fn_txt == "mock.property"
                        || fn_txt.ends_with(".mock.property")
                    {
                        unit.has_mock_creation = true;
                        if let Some(tgt) = extract_js_spyon_target(node, src) {
                            unit.mock_targets.push((row, tgt.clone()));
                            if let Some(args) = node.child_by_field_name("arguments") {
                                let mut acur = args.walk();
                                let named: Vec<Node> = args.named_children(&mut acur).collect();
                                if let Some(&impl_arg) = named.get(2) {
                                    let rv = extract_js_fn_const_return(impl_arg, src).or_else(|| {
                                        let v = node_text(impl_arg, src).trim();
                                        (!v.is_empty() && !matches!(impl_arg.kind(), "arrow_function" | "function_expression"))
                                            .then(|| v.to_string())
                                    });
                                    if let Some(v) = rv {
                                        mock_return_vars.insert(tgt, v);
                                    }
                                }
                            }
                        }
                    }

                    // Track mock creation & F09 chained + split-line spyOn + mockReturnValue / mockImplementation!
                    if fn_txt == "vi.fn" || fn_txt == "jest.fn" {
                        unit.has_mock_creation = true;
                    }
                    let stub_suffix = [
                        ".mockReturnValue",
                        ".mockReturnValueOnce",
                        ".mockResolvedValue",
                        ".mockResolvedValueOnce",
                        ".mockImplementation",
                        ".mockImplementationOnce",
                        ".mockRejectedValue",
                        ".mockRejectedValueOnce",
                    ]
                    .iter()
                    .find(|&&s| fn_txt.ends_with(s))
                    .copied();
                    if let Some(sfx) = stub_suffix {
                        unit.has_mock_creation = true;
                        let recv = fn_txt.strip_suffix(sfx).unwrap_or("").trim();
                        let mut target_key: Option<String> = None;

                        // Case A: split-line spy (`const spy = vi.spyOn(sut, 'fn'); spy.mockReturnValue(42)`)
                        if let Some(&(_spy_row, ref tgt)) = js_spy_vars.get(recv) {
                            unit.mock_targets.push((row, tgt.clone()));
                            target_key = Some(tgt.clone());
                        } else if let Some(func_node) = node.child_by_field_name("function") {
                            // Case B: chained `vi.spyOn(sut, 'fn').mockImplementation(() => 42)`
                            if let Some(obj_node) = func_node.child_by_field_name("object") {
                                if obj_node.kind() == "call_expression" {
                                    let inner_fn = obj_node
                                        .child_by_field_name("function")
                                        .map(|f| node_text(f, src).trim())
                                        .unwrap_or("");
                                    if inner_fn == "vi.spyOn"
                                        || inner_fn == "jest.spyOn"
                                        || ctx.mock_aliases.contains(inner_fn)
                                    {
                                        if let Some(tgt) = extract_js_spyon_target(obj_node, src) {
                                            unit.mock_targets.push((row, tgt.clone()));
                                            target_key = Some(tgt);
                                        }
                                    }
                                }
                            }
                        }
                        if target_key.is_none() && !recv.is_empty() {
                            target_key = Some(recv.to_string());
                        }
                        if let (Some(key), Some(args)) =
                            (target_key, node.child_by_field_name("arguments"))
                        {
                            let mut acur = args.walk();
                            if let Some(first_arg) = args.named_children(&mut acur).next() {
                                let const_val = if sfx.starts_with(".mockImplementation") {
                                    extract_js_fn_const_return(first_arg, src)
                                } else if sfx.starts_with(".mockRejectedValue") {
                                    None
                                } else {
                                    let v = node_text(first_arg, src).trim();
                                    (!v.is_empty()).then(|| v.to_string())
                                };
                                if let Some(v) = const_val {
                                    mock_return_vars.insert(key, v);
                                }
                            }
                        }
                    }

                    // F12: `Object.defineProperty(sut, 'fn', { value: () => 42 })` / `Reflect.defineProperty`
                    if fn_txt == "Object.defineProperty" || fn_txt == "Reflect.defineProperty" {
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut acur = args.walk();
                            let named: Vec<Node> = args.named_children(&mut acur).collect();
                            if named.len() >= 3 && named[2].kind() == "object" {
                                let obj = node_text(named[0], src).trim();
                                let prop = node_text(named[1], src)
                                    .trim()
                                    .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                                    .trim();
                                let mut dcur = named[2].walk();
                                for dch in named[2].named_children(&mut dcur) {
                                    let is_stub_prop = if dch.kind() == "pair" {
                                        let k = dch
                                            .child_by_field_name("key")
                                            .map(|n| node_text(n, src).trim().trim_matches(|c| c == '"' || c == '\''))
                                            .unwrap_or("");
                                        if matches!(k, "value" | "get") {
                                            dch.child_by_field_name("value").and_then(|v| {
                                                let vk = v.kind();
                                                let vt = node_text(v, src).trim();
                                                if matches!(vk, "arrow_function" | "function_expression")
                                                    || (vk == "call_expression"
                                                        && (vt.starts_with("vi.fn")
                                                            || vt.starts_with("jest.fn")))
                                                {
                                                    Some(v)
                                                } else {
                                                    None
                                                }
                                            })
                                        } else {
                                            None
                                        }
                                    } else if dch.kind() == "method_definition" {
                                        let k = dch
                                            .child_by_field_name("name")
                                            .map(|n| node_text(n, src).trim())
                                            .unwrap_or("");
                                        matches!(k, "value" | "get").then_some(dch)
                                    } else {
                                        None
                                    };
                                    if let Some(stub_node) = is_stub_prop {
                                        if !obj.is_empty() && !prop.is_empty() {
                                            let tgt = format!("{obj}.{prop}");
                                            unit.has_mock_creation = true;
                                            unit.mock_targets.push((row, tgt.clone()));
                                            if let Some(rv) = extract_js_fn_const_return(stub_node, src) {
                                                mock_return_vars.insert(tgt, rv);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if fn_txt.starts_with("expect(")
                        || fn_txt.starts_with("expect.soft(")
                        || fn_txt.starts_with("expect.poll(")
                    {
                        unit.assert_count += 1;
                        unit.assert_fingerprints.push(normalize_assert_fp(txt));
                        if fn_txt.ends_with(".toThrow")
                            || fn_txt.ends_with(".toThrowError")
                            || fn_txt.contains(".rejects.")
                        {
                            unit.error_assert_count += 1;
                        }
                        if child_unreachable {
                            unreachable_assert_lines.push(row);
                        } else {
                            reachable_assert_count += 1;
                        }
                        let is_opaque_snap = fn_txt.ends_with(".toMatchSnapshot")
                            || fn_txt.ends_with(".toMatchFileSnapshot");
                        let is_inline_snap = fn_txt.ends_with(".toMatchInlineSnapshot");
                        let is_with_args_mock = fn_txt.ends_with(".toHaveBeenCalledWith")
                            || fn_txt.ends_with(".toHaveBeenLastCalledWith")
                            || fn_txt.ends_with(".toHaveBeenNthCalledWith");
                        let is_argless_mock = fn_txt.ends_with(".toHaveBeenCalled")
                            || fn_txt.ends_with(".toHaveBeenCalledTimes")
                            || fn_txt.ends_with(".toHaveBeenCalledOnce");

                        // F08: `expect(x).toBeCloseTo(expected, numDigits)`
                        if fn_txt.ends_with(".toBeCloseTo") {
                            if let Some(args) = node.child_by_field_name("arguments") {
                                let mut acur = args.walk();
                                let named: Vec<Node> = args.named_children(&mut acur).collect();
                                let expected_mag = named
                                    .first()
                                    .and_then(|n| parse_numeric_f64(node_text(*n, src)))
                                    .map(f64::abs);
                                let places = named
                                    .get(1)
                                    .and_then(|n| node_text(*n, src).trim().parse::<i32>().ok())
                                    .or(Some(2));
                                unit.tolerances.push(ToleranceSpec {
                                    line: row,
                                    abs_tol: None,
                                    rel_tol: None,
                                    places,
                                    expected_mag,
                                });
                            }
                        }

                        if is_opaque_snap {
                            snapshot_count += 1;
                        } else if is_inline_snap {
                            let snap_low = txt.to_ascii_lowercase();
                            let has_inline_arg = node
                                .child_by_field_name("arguments")
                                .map(|a| node_text(a, src).trim().len() > 2)
                                .unwrap_or(false);
                            if snap_low.contains("\"error\"")
                                || snap_low.contains("`null`")
                                || snap_low.contains("`undefined`")
                                || snap_low.contains("`nan`")
                            {
                                unit.has_suspicious_inline_snapshot = true;
                                snapshot_count += 1;
                            } else if !has_inline_arg {
                                snapshot_count += 1;
                            } else {
                                // Explicit non-empty inline snapshot string IS a visible value assertion
                                unit.strong_assert_count += 1;
                            }
                        } else if is_with_args_mock {
                            unit.with_args_mock_assert_count += 1;
                            unit.strong_assert_count += 1;
                        } else if is_argless_mock {
                            unit.argless_mock_assert_count += 1;
                        } else if fn_txt.ends_with(".toBeDefined")
                            || fn_txt.ends_with(".toBeTruthy")
                            || fn_txt.ends_with(".toBeFalsy")
                            || fn_txt.ends_with(".not.toBeUndefined")
                            || fn_txt.ends_with(".not.toBeNull")
                        {
                            unit.weak_assert_lines.push(row);
                        } else {
                            unit.strong_assert_count += 1;
                        }

                        if let Some(taut) = detect_js_expect_tautology(txt) {
                            unit.tautology_lines.push((row, taut));
                        }
                        if is_js_mock_echo(txt, &mock_return_vars, &mock_result_vars) {
                            unit.mock_echo_lines.push(row);
                        }

                        // MT07: Unawaited .resolves / .rejects (with return/assign/Promise.all/arrow guard!)
                        if (fn_txt.contains(".resolves.") || fn_txt.contains(".rejects."))
                            && is_unawaited_js_call(node)
                        {
                            unit.unawaited_lines.push(row);
                        }
                    } else if fn_txt == "waitFor" && is_unawaited_js_call(node) {
                        unit.unawaited_lines.push(row);
                    } else if fn_txt == "assert"
                        || fn_txt.starts_with("assert.")
                        || fn_txt.starts_with("assertStrict")
                    {
                        unit.assert_count += 1;
                        unit.assert_fingerprints.push(normalize_assert_fp(txt));
                        if fn_txt.ends_with(".throws") || fn_txt.ends_with(".rejects") {
                            unit.error_assert_count += 1;
                        }
                        if (fn_txt.ends_with(".rejects") || fn_txt.ends_with(".doesNotReject"))
                            && is_unawaited_js_call(node)
                        {
                            unit.unawaited_lines.push(row);
                        }
                        if child_unreachable {
                            unreachable_assert_lines.push(row);
                        } else {
                            reachable_assert_count += 1;
                        }
                        if let Some(taut) = detect_js_assert_tautology(txt) {
                            unit.tautology_lines.push((row, taut));
                        } else if fn_txt.ends_with(".doesNotThrow")
                            || fn_txt.ends_with(".doesNotReject")
                        {
                            unit.weak_assert_lines.push(row);
                        } else {
                            unit.strong_assert_count += 1;
                        }
                        if (fn_txt.ends_with(".equal")
                            || fn_txt.ends_with(".strictEqual")
                            || fn_txt.ends_with(".deepEqual")
                            || fn_txt.ends_with(".deepStrictEqual"))
                            && (!mock_return_vars.is_empty() || !mock_result_vars.is_empty())
                        {
                            if let Some(args) = node.child_by_field_name("arguments") {
                                let mut acur = args.walk();
                                let named: Vec<Node> = args.named_children(&mut acur).collect();
                                if named.len() >= 2 {
                                    let l = node_text(named[0], src).trim();
                                    let r = node_text(named[1], src).trim();
                                    let echoed = mock_return_vars.iter().any(|(mvar, mval)| {
                                        let pat = format!("{mvar}(");
                                        (l.starts_with(&pat) && r == mval)
                                            || (r.starts_with(&pat) && l == mval)
                                    }) || mock_result_vars.iter().any(|(rvar, mval)| {
                                        (l == rvar && r == mval) || (r == rvar && l == mval)
                                    });
                                    if echoed {
                                        unit.mock_echo_lines.push(row);
                                    }
                                }
                            }
                        }
                    } else if fn_txt == "expect.hasAssertions" {
                        unit.has_implicit_ok_idiom = true;
                    } else if fn_txt == "expect.assertions" {
                        // F11: ONLY grant implicit-ok when count is NOT 0!
                        let arg_val = node
                            .child_by_field_name("arguments")
                            .map(|a| {
                                node_text(a, src)
                                    .trim()
                                    .trim_start_matches('(')
                                    .trim_end_matches(')')
                                    .trim()
                            })
                            .unwrap_or("");
                        if !arg_val.is_empty() && arg_val != "0" {
                            unit.has_implicit_ok_idiom = true;
                        }
                    }

                    // Mocks: module mocks OR spyOn (recording split-line var + chained stub!)
                    if is_js_module_mock_call(fn_txt, &ctx) {
                        if !has_js_import_actual_call(node, src) {
                            if let Some(target) = extract_first_string_literal(node, src) {
                                unit.mock_targets.push((row, target));
                            }
                        }
                    } else if fn_txt == "vi.spyOn"
                        || fn_txt == "jest.spyOn"
                        || ctx.mock_aliases.contains(fn_txt)
                    {
                        if let Some(target) = extract_js_spyon_target(node, src) {
                            // Record `const spy = vi.spyOn(sut, 'fn')` for F09 split-line detection!
                            if let Some(parent) = node.parent() {
                                if parent.kind() == "variable_declarator" {
                                    if let Some(nm) = parent.child_by_field_name("name") {
                                        let vname = node_text(nm, src).trim().to_string();
                                        if !vname.is_empty() {
                                            js_spy_vars.insert(vname, (row, target.clone()));
                                        }
                                    }
                                }
                            }
                            if is_js_stubbed_spy(node, src) {
                                unit.mock_targets.push((row, target));
                            }
                        }
                    }
                } else if kind == "member_expression" && txt.contains(".should") {
                    unit.has_implicit_ok_idiom = true;
                } else if kind == "catch_clause" {
                    if is_swallowed_js_catch(node, src) && !is_inside_finally(node) {
                        unit.swallowed_lines.push(row);
                    }
                }
            }
            Language::Go => {
                if kind == "for_statement" {
                    if txt.contains("range ") {
                        unit.is_parametrized = true;
                    }
                } else if kind == "assignment_statement" {
                    // Go function-var override in test: `calcProration = func(...) { ... }`
                    if let (Some(l), Some(r)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        let ltxt = node_text(l, src).trim();
                        let rtxt = node_text(r, src).trim();
                        if ltxt == "_" {
                            // F14: blank discard `_ = ...`
                            unit.non_failing_log_or_discard_count += 1;
                        } else if rtxt.starts_with("func(") || rtxt.starts_with("func (") {
                            let lhs = ltxt.to_string();
                            if !lhs.is_empty() && !lhs.contains(' ') {
                                unit.mock_targets.push((row, lhs));
                            }
                        }
                    }
                } else if kind == "defer_statement" {
                    // Go `defer func() { recover() }()` swallowing panics without asserting/failing!
                    if txt.contains("recover(")
                        && !txt.contains(".Error")
                        && !txt.contains(".Fatal")
                        && !txt.contains(".Fail")
                        && !txt.contains("assert.")
                        && !txt.contains("require.")
                    {
                        unit.swallowed_lines.push(row);
                    }
                } else if kind == "if_statement" {
                    // Empty `if err != nil {}` in test
                    if let (Some(cond), Some(cons)) = (
                        node.child_by_field_name("condition"),
                        node.child_by_field_name("consequence"),
                    ) {
                        let c: String = node_text(cond, src)
                            .chars()
                            .filter(|ch| !ch.is_whitespace())
                            .collect();
                        if c == "err!=nil" && is_empty_go_block(cons, src) {
                            unit.swallowed_lines.push(row);
                        }
                    }
                } else if kind == "call_expression" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let ident = record_ident(fn_txt, &mut unit.called_idents);
                    if !ident.is_empty() && !is_builtin_or_test_ident(&ident) {
                        unit.has_non_builtin_call = true;
                    }
                    // F14: Track non-failing Go log calls (`t.Log`, `t.Logf`, `fmt.Println`)
                    if fn_txt.ends_with(".Log")
                        || fn_txt.ends_with(".Logf")
                        || fn_txt == "fmt.Println"
                        || fn_txt == "fmt.Printf"
                        || fn_txt == "println"
                    {
                        unit.non_failing_log_or_discard_count += 1;
                    }
                    if fn_txt.ends_with(".Skip")
                        || fn_txt.ends_with(".Skipf")
                        || fn_txt.ends_with(".SkipNow")
                    {
                        unit.skip_lines.push((row, enclosing_skip_guard(node, src, lang)));
                    }
                    if fn_txt.contains("assert.")
                        || fn_txt.contains("require.")
                        || fn_txt.ends_with(".Fatal")
                        || fn_txt.ends_with(".Fatalf")
                        || fn_txt.ends_with(".Error")
                        || fn_txt.ends_with(".Errorf")
                        || fn_txt.ends_with(".Fail")
                        || fn_txt.ends_with(".FailNow")
                        || fn_txt == "panic"
                        || fn_txt == "cmp.Diff"
                        || fn_txt == "reflect.DeepEqual"
                    {
                        unit.assert_count += 1;
                        unit.assert_fingerprints.push(normalize_assert_fp(txt));
                        if child_unreachable {
                            unreachable_assert_lines.push(row);
                        } else {
                            reachable_assert_count += 1;
                        }
                        // F08: Go `assert.InDelta(t, expected, actual, delta)` / `InEpsilon`
                        if fn_txt.ends_with(".InDelta") || fn_txt.ends_with(".InEpsilon") {
                            if let Some(args) = node.child_by_field_name("arguments") {
                                let mut acur = args.walk();
                                let named: Vec<Node> = args.named_children(&mut acur).collect();
                                if named.len() >= 4 {
                                    let expected_mag = parse_numeric_f64(node_text(named[1], src))
                                        .or_else(|| parse_numeric_f64(node_text(named[2], src)))
                                        .map(f64::abs);
                                    let tol = parse_numeric_f64(node_text(named[3], src));
                                    unit.tolerances.push(ToleranceSpec {
                                        line: row,
                                        abs_tol: if fn_txt.ends_with(".InDelta") { tol } else { None },
                                        rel_tol: if fn_txt.ends_with(".InEpsilon") { tol } else { None },
                                        places: None,
                                        expected_mag,
                                    });
                                }
                            }
                        }
                        if let Some(taut) = detect_go_assert_tautology(fn_txt, node, src) {
                            unit.tautology_lines.push((row, taut));
                        } else {
                            unit.strong_assert_count += 1;
                        }
                    }
                    // Go test helper delegation: defer same-file check to propagate_helpers (F18)!
                    if let Some(args) = node.child_by_field_name("arguments") {
                        let atxt = node_text(args, src);
                        let inner = atxt.trim().trim_start_matches('(').trim_end_matches(')');
                        let passes_t = inner.split(',').any(|a| a.trim() == go_t_name);
                        if passes_t && !fn_txt.starts_with(&format!("{go_t_name}.")) && !ident.is_empty() {
                            unit.called_with_t_idents.insert(ident);
                        }
                    }
                }
            }
            Language::Rust => {
                if kind == "let_declaration" {
                    // F14: Track `let _ = ...;` discard statements in Rust tests
                    if let Some(pat) = node.child_by_field_name("pattern") {
                        if node_text(pat, src).trim() == "_" {
                            unit.non_failing_log_or_discard_count += 1;
                        }
                    }
                } else if kind == "macro_invocation" {
                    let mtxt = txt.trim();
                    let mname = mtxt.split('!').next().unwrap_or("").trim();
                    if matches!(mname, "println" | "eprintln" | "dbg" | "print" | "eprint") {
                        // F14: Non-failing Rust log macro
                        unit.non_failing_log_or_discard_count += 1;
                    }
                    if mname.starts_with("assert")
                        || mname.starts_with("debug_assert")
                        || mname == "panic"
                        || mname == "unreachable"
                        || mname.ends_with("::assert")
                        || mname.ends_with("::assert_eq")
                        || mname.ends_with("::assert_ne")
                        || mname.ends_with("::debug_assert")
                        || mname.ends_with("::debug_assert_eq")
                        || mname.ends_with("eqnice")
                        || mname.contains("assert")
                    {
                        // Skip compile-time `const _: () = assert!(...)`
                        let is_const_assert = node
                            .parent()
                            .map(|p| p.kind() == "const_item")
                            .unwrap_or(false);
                        if !is_const_assert {
                            unit.assert_count += 1;
                            unit.assert_fingerprints.push(normalize_assert_fp(mtxt));
                            if mtxt.contains(".is_err()") || mtxt.contains("Err(") {
                                unit.error_assert_count += 1;
                            }
                            if child_unreachable {
                                unreachable_assert_lines.push(row);
                            } else {
                                reachable_assert_count += 1;
                            }
                            if mname.contains("snapshot") {
                                snapshot_count += 1;
                            } else if let Some(taut) = detect_rust_assert_tautology(mtxt) {
                                unit.tautology_lines.push((row, taut));
                            } else {
                                unit.strong_assert_count += 1;
                            }
                        }
                    } else if mname.ends_with("snapshot") {
                        unit.assert_count += 1;
                        snapshot_count += 1;
                        reachable_assert_count += 1;
                    } else if !matches!(mname, "vec" | "format" | "println" | "eprintln" | "dbg" | "write" | "writeln") {
                        unit.has_non_builtin_call = true;
                    }
                } else if kind == "call_expression" {
                    let fn_txt = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let ident = record_ident(fn_txt, &mut unit.called_idents);
                    if !ident.is_empty() && !is_builtin_or_test_ident(&ident) {
                        unit.has_non_builtin_call = true;
                    }
                    if fn_txt.ends_with(".unwrap")
                        || fn_txt.ends_with(".expect")
                        || fn_txt.ends_with(".unwrap_err")
                        || fn_txt.ends_with(".expect_err")
                    {
                        unit.has_implicit_ok_idiom = true;
                    }
                    // Rust `std::panic::catch_unwind(|| { ... })` swallowing assertion panics or discarding panic result!
                    if fn_txt == "catch_unwind" || fn_txt.ends_with("::catch_unwind") {
                        let closure_has_assert = txt.contains("assert!")
                            || txt.contains("assert_eq!")
                            || txt.contains("assert_ne!")
                            || txt.contains("assert_matches!")
                            || txt.contains("debug_assert");
                        let parent_txt = node.parent().map(|p| node_text(p, src)).unwrap_or("");
                        let result_discarded = node
                            .parent()
                            .map(|p| {
                                let pk = p.kind();
                                pk == "expression_statement"
                                    || (pk == "field_expression" && parent_txt.ends_with(".ok"))
                                    || (pk == "let_declaration" && parent_txt.trim_start().starts_with("let _"))
                            })
                            .unwrap_or(false);
                        if closure_has_assert || result_discarded {
                            unit.swallowed_lines.push(row);
                        }
                    }
                    // Rust Mock<Trait>::new() detection
                    if let Some(prefix) = fn_txt.strip_suffix("::new") {
                        if prefix.starts_with("Mock") && prefix.len() > 4 {
                            unit.has_mock_creation = true;
                            unit.mock_targets.push((row, prefix.trim_start_matches("Mock").to_string()));
                        }
                    }
                } else if kind == "try_expression" {
                    unit.has_implicit_ok_idiom = true;
                } else if kind == "match_arm" {
                    // `Err(_) => {}`, `Err(_e) => ()`, `Err(e) => { eprintln!(...); }`
                    if is_swallowed_rust_err_arm(txt) {
                        unit.swallowed_lines.push(row);
                    }
                }
            }
        }

        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push((ch, depth + 1, child_unreachable));
        }
    }

    // If assertions ONLY exist inside provably unreachable branches -> MT06 tautology/vacuous branch!
    if reachable_assert_count == 0 && !unreachable_assert_lines.is_empty() {
        for r in unreachable_assert_lines {
            unit.tautology_lines
                .push((r, "unreachable assertion inside dead branch".to_string()));
        }
    }

    for (_, lit) in lit_buf {
        unit.literals.insert(lit);
    }

    unit.mock_targets.sort();
    unit.mock_targets.dedup();
    unit.skip_lines.sort();
    unit.skip_lines.dedup();
    unit.snapshot_only = snapshot_count > 0 && unit.strong_assert_count == 0;
    unit
}

fn stmt_is_unconditional_return(stmt: Node) -> bool {
    let k = stmt.kind();
    if matches!(k, "return_statement" | "return_expression") {
        return true;
    }
    if k == "expression_statement" {
        let mut cur = stmt.walk();
        if let Some(ch) = stmt.named_children(&mut cur).next() {
            return matches!(ch.kind(), "return_statement" | "return_expression");
        }
    }
    false
}

fn stmt_is_python_docstring(stmt: Node) -> bool {
    if stmt.kind() == "expression_statement" {
        let mut cur = stmt.walk();
        let mut kids = stmt.named_children(&mut cur);
        if let Some(ch) = kids.next() {
            return ch.kind() == "string" && kids.next().is_none();
        }
    }
    false
}

/// F13: Go `statement_list` unwrap + multi-statement early-return dead-code detection across all 5 languages.
fn detect_early_return_skip(lang: Language, root: Node, src: &[u8], unit: &mut TestUnit) {
    let Some(body) = get_test_body_node(lang, root) else {
        return;
    };
    let mut cur = body.walk();
    let mut stmts: Vec<Node> = body
        .named_children(&mut cur)
        .filter(|n| !is_comment_node(n.kind()))
        .collect();
    // F13: Tree-sitter-go wraps all block statements inside a single `statement_list` child!
    if lang == Language::Go && stmts.len() == 1 && stmts[0].kind() == "statement_list" {
        let sl = stmts[0];
        let mut scur = sl.walk();
        stmts = sl
            .named_children(&mut scur)
            .filter(|n| !is_comment_node(n.kind()))
            .collect();
    }
    if stmts.len() < 2 {
        return;
    }
    for idx in 0..stmts.len().saturating_sub(1) {
        let stmt = stmts[idx];
        // Ensure at least one executable statement follows (ignore trailing Python docstrings/pass)
        let has_exec_after = stmts[idx + 1..]
            .iter()
            .any(|&s| !(lang == Language::Python && stmt_is_python_docstring(s)));
        if !has_exec_after {
            continue;
        }
        if stmt_is_unconditional_return(stmt) {
            unit.tautology_lines.push((
                stmt.start_position().row,
                "early return makes test assertions unreachable".to_string(),
            ));
            break;
        } else {
            // Unwrap Rust `expression_statement` -> `if_expression` so `if true { return; }` is caught!
            let inner_stmt = if stmt.kind() == "expression_statement" {
                let mut scur = stmt.walk();
                stmt.named_children(&mut scur).next().unwrap_or(stmt)
            } else {
                stmt
            };
            if matches!(inner_stmt.kind(), "if_statement" | "if_expression") {
                let ftxt = node_text(inner_stmt, src);
                let cond_txt = inner_stmt
                    .child_by_field_name("condition")
                    .map(|c| node_text(c, src).trim())
                    .unwrap_or("");
                let is_const_true = match lang {
                    Language::Python => eval_const_bool_py(cond_txt) == Some(true),
                    _ => eval_const_bool_js(cond_txt) == Some(true),
                };
                if is_const_true && ftxt.contains("return") {
                    unit.skip_lines
                        .push((inner_stmt.start_position().row, SkipKind::Unconditional));
                    break;
                }
            }
        }
    }
}

fn is_provably_dead_branch(lang: Language, node: Node, src: &[u8]) -> bool {
    let k = node.kind();
    if matches!(k, "if_statement" | "if_expression") {
        if let Some(cond) = node.child_by_field_name("condition") {
            let c = node_text(cond, src)
                .trim()
                .trim_matches(|ch| ch == '(' || ch == ')')
                .trim();
            return match lang {
                Language::Python => c == "False" || c == "0",
                _ => c == "false",
            };
        }
    } else if lang == Language::Python && k == "for_statement" {
        if let Some(right) = node.child_by_field_name("right") {
            let r: String = node_text(right, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            return r == "[]" || r == "()" || r == "range(0)";
        }
    }
    false
}

fn is_aliased_mock_decorator(dec_txt: &str, aliases: &HashSet<String>) -> bool {
    let rest = dec_txt.trim_start_matches('@').trim();
    let callee = rest.split('(').next().unwrap_or("").trim();
    aliases.contains(callee)
}

fn extract_kwarg_value(call_node: Node, src: &[u8], kw: &str) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    for ch in args.named_children(&mut cur) {
        if ch.kind() == "keyword_argument" {
            let name = ch
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            if name == kw {
                return ch
                    .child_by_field_name("value")
                    .map(|v| node_text(v, src).trim().to_string());
            }
        }
    }
    None
}

fn record_ident(fn_txt: &str, set: &mut HashSet<String>) -> String {
    let last = fn_txt
        .rsplit(|c| c == '.' || c == ':' || c == '(')
        .find(|s| !s.is_empty())
        .unwrap_or(fn_txt)
        .trim();
    if !last.is_empty() && last.len() <= 80 {
        set.insert(last.to_string());
        last.to_string()
    } else {
        String::new()
    }
}

fn extract_first_string_literal(node: Node, src: &[u8]) -> Option<String> {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "string" | "string_content" | "template_string" | "interpreted_string_literal"
        ) {
            let t = node_text(n, src)
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
        let mut cur = n.walk();
        let kids: Vec<Node> = n.children(&mut cur).collect();
        for k in kids.into_iter().rev() {
            stack.push(k);
        }
    }
    None
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            // Verify matching outer parens
            let mut depth = 0i32;
            let mut balanced = true;
            for (i, ch) in t.char_indices() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 && i < t.len() - 1 {
                        balanced = false;
                        break;
                    }
                }
            }
            if balanced && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn split_top_level_comma(s: &str) -> &str {
    let mut depth = 0i32;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut prev_esc = false;
    for (i, ch) in s.char_indices() {
        if prev_esc {
            prev_esc = false;
            continue;
        }
        if ch == '\\' && (in_sq || in_dq) {
            prev_esc = true;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => return &s[..i],
                _ => {}
            }
        }
    }
    s
}

fn check_python_assert(
    node: Node,
    src: &[u8],
    row: usize,
    unit: &mut TestUnit,
    mock_return_vars: &HashMap<String, String>,
    mock_result_vars: &HashMap<String, String>,
) {
    let raw = node_text(node, src).trim();
    let expr = raw.strip_prefix("assert").unwrap_or(raw).trim();
    let cond = strip_outer_parens(split_top_level_comma(expr));
    let compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();

    // Check MT04(b): `mock.return_value = L` or `setattr(mod, 'fn', lambda: L)` followed by
    // `assert mock() == L` OR 1-hop `res = mod.fn(); assert res == L`
    if let Some((lhs, rhs)) = cond.split_once("==") {
        let l = lhs.trim();
        let r = rhs.trim();
        let mut echoed = false;
        for (mvar, mval) in mock_return_vars {
            let call_pat = format!("{mvar}(");
            if (l.starts_with(&call_pat) && r == mval) || (r.starts_with(&call_pat) && l == mval) {
                echoed = true;
                break;
            }
        }
        if !echoed {
            for (rvar, mval) in mock_result_vars {
                if (l == rvar && r == mval) || (r == rvar && l == mval) {
                    echoed = true;
                    break;
                }
            }
        }
        if echoed {
            unit.mock_echo_lines.push(row);
        }
    }

    let is_taut = compact == "True"
        || compact == "1"
        || compact == "1==1"
        || compact == "True==True"
        || compact == "notFalse"
        || compact.starts_with("Trueor")
        || compact.ends_with("orTrue")
        || (compact.starts_with("len(") && compact.ends_with(")>=0"))
        || (compact.starts_with("isinstance(") && compact.ends_with(",object)"))
        || is_pure_self_cmp(cond);

    if is_taut {
        unit.tautology_lines.push((row, cond.to_string()));
    } else if cond.ends_with("is not None") {
        unit.weak_assert_lines.push(row);
    } else {
        unit.strong_assert_count += 1;
    }
}

fn check_python_unittest_assert(
    fn_txt: &str,
    node: Node,
    src: &[u8],
    row: usize,
    unit: &mut TestUnit,
    mock_return_vars: &HashMap<String, String>,
    mock_result_vars: &HashMap<String, String>,
) {
    let args = node
        .child_by_field_name("arguments")
        .map(|a| node_text(a, src))
        .unwrap_or("");
    let compact: String = args.chars().filter(|c| !c.is_whitespace()).collect();

    // F08: `self.assertAlmostEqual(a, b, places=..., delta=...)`
    if fn_txt.ends_with("assertAlmostEqual") || fn_txt.ends_with("assertAlmostEquals") {
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            let mut cur = arg_node.walk();
            let positional: Vec<Node> = arg_node
                .named_children(&mut cur)
                .filter(|c| c.kind() != "keyword_argument")
                .collect();
            let expected_mag = positional
                .iter()
                .take(2)
                .filter_map(|n| parse_numeric_f64(node_text(*n, src)))
                .map(f64::abs)
                .next();
            let delta = extract_kwarg_value(node, src, "delta").and_then(|v| parse_numeric_f64(&v));
            let places = extract_kwarg_value(node, src, "places")
                .and_then(|v| v.trim().parse::<i32>().ok())
                .or_else(|| {
                    positional
                        .get(2)
                        .and_then(|n| node_text(*n, src).trim().parse::<i32>().ok())
                })
                .or_else(|| if delta.is_none() { Some(7) } else { None });
            unit.tolerances.push(ToleranceSpec {
                line: row,
                abs_tol: delta,
                rel_tol: None,
                places,
                expected_mag,
            });
        }
    }

    // Check unittest `assertEqual(mod.fn(), L)` or `assertEqual(res, L)` echo
    if fn_txt.ends_with("assertEqual") {
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            let mut cur = arg_node.walk();
            let positional: Vec<Node> = arg_node
                .named_children(&mut cur)
                .filter(|c| c.kind() != "keyword_argument")
                .collect();
            if positional.len() >= 2 {
                let l = node_text(positional[0], src).trim();
                let r = node_text(positional[1], src).trim();
                let mut echoed = false;
                for (mvar, mval) in mock_return_vars {
                    let call_pat = format!("{mvar}(");
                    if (l.starts_with(&call_pat) && r == mval)
                        || (r.starts_with(&call_pat) && l == mval)
                    {
                        echoed = true;
                        break;
                    }
                }
                if !echoed {
                    for (rvar, mval) in mock_result_vars {
                        if (l == rvar && r == mval) || (r == rvar && l == mval) {
                            echoed = true;
                            break;
                        }
                    }
                }
                if echoed {
                    unit.mock_echo_lines.push(row);
                }
            }
        }
    }

    if (fn_txt.ends_with("assertTrue") && compact == "(True)")
        || (fn_txt.ends_with("assertFalse") && compact == "(False)")
        || (fn_txt.ends_with("assertEqual")
            && (compact == "(1,1)" || compact == "(True,True)" || is_pair_self_eq(&compact)))
    {
        unit.tautology_lines.push((row, format!("{fn_txt}{args}")));
    } else if fn_txt.ends_with("assertIsNotNone") {
        unit.weak_assert_lines.push(row);
    } else {
        unit.strong_assert_count += 1;
    }
}

fn is_pair_self_eq(compact_args: &str) -> bool {
    let inner = compact_args.trim_start_matches('(').trim_end_matches(')');
    let Some((a, b)) = inner.split_once(',') else {
        return false;
    };
    !a.is_empty() && a == b && !a.contains('(') && !b.contains(',')
}

fn is_pure_self_cmp(cond: &str) -> bool {
    for op in ["==", ">=", "<="] {
        if let Some((lhs, rhs)) = cond.split_once(op) {
            // Avoid matching `!=` or `===`
            if op == "==" && (lhs.ends_with('!') || rhs.starts_with('=')) {
                continue;
            }
            let l = strip_outer_parens(lhs);
            let r = strip_outer_parens(rhs);
            if !l.is_empty()
                && l == r
                && !l.contains('(')
                && !l.contains('[')
                && !l.contains("&&")
                && !l.contains("||")
                && !l.contains(" and ")
                && !l.contains(" or ")
            {
                return true;
            }
        }
    }
    false
}

fn detect_js_expect_tautology(call_txt: &str) -> Option<String> {
    let c: String = call_txt.chars().filter(|ch| !ch.is_whitespace()).collect();
    for pat in [
        "expect(true).toBe(true)",
        "expect(true).toEqual(true)",
        "expect(true).toStrictEqual(true)",
        "expect(true).toBeTruthy()",
        "expect(1).toBe(1)",
        "expect(1).toEqual(1)",
        "expect(1).toStrictEqual(1)",
        "expect(false).toBe(false)",
        "expect(false).toBeFalsy()",
    ] {
        if c.starts_with(pat) {
            return Some(pat.to_string());
        }
    }
    if c.ends_with(".length).toBeGreaterThanOrEqual(0)") {
        return Some(c);
    }
    // Check identical literal or pure identifier on both sides: `expect("ok").toBe("ok")` / `expect(res).toBe(res)`
    if let Some(rest) = c.strip_prefix("expect(") {
        for matcher in [").toBe(", ").toEqual(", ").toStrictEqual("] {
            if let Some((lhs, rhs_full)) = rest.split_once(matcher) {
                if let Some(rhs) = rhs_full.strip_suffix(')') {
                    if !lhs.is_empty() && lhs == rhs && is_pure_tautology_operand(lhs) {
                        return Some(format!("expect({lhs}){matcher}{rhs})"));
                    }
                }
            }
        }
    }
    None
}

fn is_pure_tautology_operand(op: &str) -> bool {
    let t = op.trim();
    if t.is_empty() || t.contains('(') || t.contains(')') || t.eq_ignore_ascii_case("nan") {
        return false;
    }
    // Quoted string / non-interpolated template literal
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        || (t.starts_with('`') && t.ends_with('`') && t.len() >= 2 && !t.contains("${"))
    {
        return true;
    }
    // Numeric literal (including negative/float)
    let num = t.trim_start_matches('-').trim_start_matches('+');
    if !num.is_empty() && num.chars().all(|ch| ch.is_ascii_digit() || ch == '.' || ch == '_') {
        return true;
    }
    // Pure identifier or simple member access chain (`res`, `obj.val`)
    t.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$' | '.'))
        && !t.starts_with('.')
        && !t.ends_with('.')
}

fn split_simple_args_top_level(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut depth = 0i32;
    let mut in_q: Option<u8> = None;
    let mut esc = false;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_q {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                in_q = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_q = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        let tail = inner[start..].trim();
        if !tail.is_empty() {
            out.push(tail);
        }
    }
    out
}

fn detect_js_assert_tautology(call_txt: &str) -> Option<String> {
    let c: String = call_txt.chars().filter(|ch| !ch.is_whitespace()).collect();
    for pat in [
        "assert(true)",
        "assert(1)",
        "assert(!false)",
        "assert.ok(true)",
        "assert.ok(1)",
        "assert.ok(!false)",
    ] {
        if c.starts_with(pat) {
            return Some(pat.to_string());
        }
    }
    if c.contains("||true)") {
        return Some(c);
    }
    for prefix in [
        "assert.equal(",
        "assert.strictEqual(",
        "assert.deepEqual(",
        "assert.deepStrictEqual(",
    ] {
        if let Some(inner) = c.strip_prefix(prefix).and_then(|s| s.strip_suffix(')')) {
            let args = split_simple_args_top_level(inner);
            if args.len() >= 2 && args[0] == args[1] && is_pure_tautology_operand(args[0]) {
                return Some(call_txt.to_string());
            }
        }
    }
    None
}

fn is_js_mock_echo(
    call_txt: &str,
    mock_return_vars: &HashMap<String, String>,
    mock_result_vars: &HashMap<String, String>,
) -> bool {
    if mock_return_vars.is_empty() && mock_result_vars.is_empty() {
        return false;
    }
    let c: String = call_txt.chars().filter(|ch| !ch.is_whitespace()).collect();
    let matches_val_matcher = |mval_c: &str| {
        c.ends_with(&format!(".toBe({mval_c})"))
            || c.ends_with(&format!(".toEqual({mval_c})"))
            || c.ends_with(&format!(".toStrictEqual({mval_c})"))
    };
    for (mvar, mval) in mock_return_vars {
        let mval_c: String = mval.chars().filter(|ch| !ch.is_whitespace()).collect();
        let needle_call = format!("expect({mvar}(");
        let needle_await = format!("expect(await{mvar}(");
        if (c.starts_with(&needle_call) || c.starts_with(&needle_await))
            && matches_val_matcher(&mval_c)
        {
            return true;
        }
    }
    for (rvar, mval) in mock_result_vars {
        let mval_c: String = mval.chars().filter(|ch| !ch.is_whitespace()).collect();
        if c.starts_with(&format!("expect({rvar}).")) && matches_val_matcher(&mval_c) {
            return true;
        }
    }
    false
}

fn is_unawaited_js_call(node: Node) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        match p.kind() {
            "await_expression"
            | "return_statement"
            | "variable_declarator"
            | "assignment_expression"
            | "array"
            | "arguments" => return false,
            "arrow_function" => {
                // Implicit arrow return: `() => expect(...).resolves.toBe(1)`
                if p.child_by_field_name("body").map(|b| b.kind()) != Some("statement_block") {
                    return false;
                }
                return true;
            }
            "expression_statement" => return true,
            _ => cur = p.parent(),
        }
    }
    false
}

fn detect_go_assert_tautology(fn_txt: &str, node: Node, src: &[u8]) -> Option<String> {
    let args = node
        .child_by_field_name("arguments")
        .map(|a| node_text(a, src))
        .unwrap_or("");
    let c: String = args.chars().filter(|ch| !ch.is_whitespace()).collect();
    if (fn_txt.ends_with(".True") && c.ends_with(",true)"))
        || (fn_txt.ends_with(".False") && c.ends_with(",false)"))
    {
        return Some(format!("{fn_txt}{args}"));
    }
    if fn_txt.ends_with(".Equal") {
        let parts: Vec<&str> = c
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split(',')
            .collect();
        if parts.len() == 3 && !parts[1].is_empty() && parts[1] == parts[2] && !parts[1].contains('(') {
            return Some(format!("{fn_txt}{args}"));
        }
    }
    None
}

fn detect_rust_assert_tautology(mtxt: &str) -> Option<String> {
    let c: String = mtxt.chars().filter(|ch| !ch.is_whitespace()).collect();
    let norm = c
        .strip_prefix("core::")
        .or_else(|| c.strip_prefix("std::"))
        .unwrap_or(&c);
    let norm = norm.strip_prefix("debug_").unwrap_or(norm);

    fn extract_macro_inner<'a>(s: &'a str, name: &str) -> Option<&'a str> {
        let rest = s.strip_prefix(name)?;
        if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            Some(inner)
        } else if let Some(inner) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            Some(inner)
        } else if let Some(inner) = rest.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            Some(inner)
        } else {
            None
        }
    }

    if let Some(inner) = extract_macro_inner(norm, "assert!") {
        let args = split_simple_args_top_level(inner);
        if let Some(&first) = args.first() {
            if matches!(first, "true" | "!false")
                || first.starts_with("true||")
                || first.ends_with("||true")
            {
                return Some(mtxt.to_string());
            }
            if let Some((lhs, rhs)) = first.split_once("==") {
                if !lhs.ends_with('!') && !rhs.starts_with('=') && lhs == rhs && is_pure_tautology_operand(lhs) {
                    return Some(mtxt.to_string());
                }
            }
        }
    }
    if let Some(inner) = extract_macro_inner(norm, "assert_eq!") {
        let args = split_simple_args_top_level(inner);
        if args.len() >= 2 && args[0] == args[1] && is_pure_tautology_operand(args[0]) {
            return Some(mtxt.to_string());
        }
    }
    None
}

fn detect_go_disable_build_tag(trimmed_comment: &str) -> Option<String> {
    let low = trimmed_comment.to_ascii_lowercase();
    if let Some(expr) = low.strip_prefix("//go:build") {
        let e = expr.trim();
        if matches!(e, "ignore" | "never" | "false" | "disabled" | "skip" | "!true") {
            return Some(format!("Go build tag '{trimmed_comment}' disables entire test file"));
        }
    } else if let Some(expr) = low.strip_prefix("// +build") {
        let e = expr.trim();
        if matches!(e, "ignore" | "never" | "false" | "disabled" | "skip") {
            return Some(format!("Go build tag '{trimmed_comment}' disables entire test file"));
        }
    }
    None
}

fn extract_python_skip_imports(node: Node, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "aliased_import" {
            let orig = n
                .child_by_field_name("name")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            let alias = n
                .child_by_field_name("alias")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            if orig == "skip" && !alias.is_empty() {
                out.insert(alias.to_string());
            }
        } else if n.kind() == "dotted_name" {
            if node_text(n, src).trim() == "skip"
                && n.parent().map(|p| p.kind()) == Some("import_from_statement")
            {
                out.insert("skip".to_string());
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn detect_python_pytestmark_skip(node: Node, src: &[u8]) -> Option<(SkipKind, String)> {
    let lhs = node.child_by_field_name("left").map(|n| node_text(n, src).trim())?;
    if lhs != "pytestmark" {
        return None;
    }
    let rhs = node.child_by_field_name("right").map(|n| node_text(n, src))?;
    let low = rhs.to_ascii_lowercase();
    if low.contains("mark.skip(") || low.ends_with("mark.skip") || low.contains("mark.skip]") || low.contains("mark.skip,") {
        return Some((SkipKind::Unconditional, "Module-level pytestmark skips all tests in file".into()));
    }
    if low.contains("mark.skipif(") {
        let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("skipif(true") || compact.contains("skipif(1,") || compact.contains("skipif(1)") {
            return Some((SkipKind::Unconditional, "Module-level pytestmark skipif(True) disables all tests in file".into()));
        }
        return Some((SkipKind::Conditional, "Module-level pytestmark skipif added".into()));
    }
    if low.contains("mark.xfail") {
        let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("strict=true") {
            return Some((SkipKind::Conditional, "Module-level pytestmark xfail(strict=True) added".into()));
        }
        return Some((SkipKind::XfailUnstrict, "Module-level pytestmark xfail disables test failures across file".into()));
    }
    None
}

fn extract_js_destructured_skip_todo(
    param: Node,
    src: &[u8],
    skip_out: &mut HashSet<String>,
    todo_out: &mut HashSet<String>,
) {
    let mut stack = vec![param];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if k == "shorthand_property_identifier_pattern" {
            let nm = node_text(n, src).trim();
            if nm == "skip" {
                skip_out.insert("skip".to_string());
            } else if nm == "todo" {
                todo_out.insert("todo".to_string());
            }
        } else if k == "pair_pattern" {
            let key = n.child_by_field_name("key").map(|c| node_text(c, src).trim()).unwrap_or("");
            let val = n.child_by_field_name("value").map(|c| node_text(c, src).trim()).unwrap_or("");
            if key == "skip" && !val.is_empty() {
                skip_out.insert(val.to_string());
            } else if key == "todo" && !val.is_empty() {
                todo_out.insert(val.to_string());
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
}

fn normalize_js_bracket_method(fn_txt: &str) -> String {
    for (pat, rep) in [
        ("['skip']", ".skip"),
        ("[\"skip\"]", ".skip"),
        ("['todo']", ".todo"),
        ("[\"todo\"]", ".todo"),
        ("['fixme']", ".fixme"),
        ("[\"fixme\"]", ".fixme"),
        ("['fail']", ".fail"),
        ("[\"fail\"]", ".fail"),
    ] {
        if let Some(prefix) = fn_txt.strip_suffix(pat) {
            return format!("{}{rep}", prefix.trim());
        }
    }
    fn_txt.to_string()
}

fn is_swallowed_js_catch_handler(handler: Node, src: &[u8], receiver_fn_txt: &str) -> bool {
    if !matches!(handler.kind(), "arrow_function" | "function_expression") {
        return false;
    }
    let Some(body) = handler.child_by_field_name("body") else {
        return false;
    };
    let btxt = node_text(body, src).trim();
    if body.kind() == "statement_block" {
        let mut cur = body.walk();
        let stmts: Vec<Node> = body
            .named_children(&mut cur)
            .filter(|c| !is_comment_node(c.kind()))
            .collect();
        if stmts.is_empty() {
            return true;
        }
        let on_assertion = receiver_fn_txt.contains("expect(") || receiver_fn_txt.contains("assert");
        if on_assertion
            && !btxt.contains("throw")
            && !btxt.contains("expect(")
            && !btxt.contains("assert")
        {
            return true;
        }
        return false;
    }
    // Concise arrow body: `() => null`, `() => undefined`, `(e) => console.log(e)`
    let on_assertion = receiver_fn_txt.contains("expect(") || receiver_fn_txt.contains("assert");
    if on_assertion
        && (matches!(btxt, "null" | "undefined" | "true" | "false" | "0" | "{}")
            || btxt.starts_with("console."))
    {
        return true;
    }
    false
}

fn is_swallowed_rust_err_arm(arm_txt: &str) -> bool {
    let trimmed = arm_txt.trim();
    let Some((pat, body)) = trimmed.split_once("=>") else {
        return false;
    };
    let pat_c: String = pat.chars().filter(|c| !c.is_whitespace()).collect();
    if !pat_c.starts_with("Err(") && !pat_c.contains("|Err(") {
        return false;
    }
    let b = body.trim().trim_end_matches(',').trim();
    if b == "{}" || b == "()" || b == "{()}" || b == "{ () }" {
        return true;
    }
    if b.starts_with('{') && b.ends_with('}') {
        let inner = b[1..b.len() - 1].trim().trim_end_matches(';').trim();
        if inner.is_empty() || inner == "()" {
            return true;
        }
        if (inner.starts_with("println!")
            || inner.starts_with("eprintln!")
            || inner.starts_with("dbg!"))
            && !inner.contains("panic!")
            && !inner.contains("assert")
        {
            return true;
        }
    } else if (b.starts_with("println!") || b.starts_with("eprintln!") || b.starts_with("dbg!"))
        && !b.contains("panic!")
        && !b.contains("assert")
    {
        return true;
    }
    false
}

fn py_block_handles_or_reraises(block: Node, src: &[u8]) -> bool {
    let mut stack = vec![block];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if matches!(k, "raise_statement" | "assert_statement") {
            return true;
        }
        if k == "call" {
            let f = n
                .child_by_field_name("function")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            if f.ends_with(".fail")
                || f == "fail"
                || f.starts_with("self.assert")
                || f.contains(".assert_")
            {
                return true;
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

/// F17: Detect empty, logging-only, or silent return-swallowing Python `except` handlers.
fn is_swallowed_python_except(node: Node, src: &[u8]) -> bool {
    let mut cur = node.walk();
    let Some(block) = node.named_children(&mut cur).find(|c| c.kind() == "block") else {
        return false;
    };

    // Never flag handlers that genuinely re-raise, fail, or assert on the caught exception!
    if py_block_handles_or_reraises(block, src) {
        return false;
    }

    // Check if the matching `try` block contains an assertion — if so, ANY non-failing/non-reraising
    // except handler (including `return`, `ok = True`, `pass`, `...`, `print(...)`) swallows the test!
    if let Some(parent_try) = node.parent() {
        if let Some(try_body) = parent_try.child_by_field_name("body") {
            let tb = node_text(try_body, src);
            if tb.contains("assert") || tb.contains("pytest.raises") {
                return true;
            }
        }
    }

    let header = node_text(node, src).lines().next().unwrap_or("").trim();
    let hlow = header.to_ascii_lowercase();

    // Explicitly catching AssertionError without re-raising/failing/asserting is ALWAYS a swallow!
    if hlow.contains("assertionerror") {
        return true;
    }

    // Otherwise, flag bare `except:` or broad `except Exception` / `except BaseException` when body is silent
    let is_broad = hlow == "except:"
        || hlow.starts_with("except exception")
        || hlow.starts_with("except baseexception")
        || hlow.starts_with("except (exception");
    if !is_broad {
        return false;
    }

    let body = node_text(block, src).trim();
    body == "pass"
        || body == "..."
        || body == "return"
        || body.starts_with("return ")
        || (body.lines().count() == 1
            && (body.starts_with("print(")
                || body.starts_with("logging.")
                || body.starts_with("logger.")))
}

fn js_block_rethrows_or_asserts(block: Node, src: &[u8]) -> bool {
    let mut stack = vec![block];
    while let Some(n) = stack.pop() {
        let k = n.kind();
        if k == "throw_statement" {
            return true;
        }
        if k == "call_expression" {
            let f = n
                .child_by_field_name("function")
                .map(|c| node_text(c, src).trim())
                .unwrap_or("");
            if f.starts_with("expect(")
                || f.starts_with("assert")
                || f == "fail"
                || f.ends_with(".fail")
            {
                return true;
            }
        }
        let mut cur = n.walk();
        for ch in n.children(&mut cur) {
            stack.push(ch);
        }
    }
    false
}

/// F17: Detect empty JS/TS `catch {}` OR `catch (e) { return; }` swallowing assertions in `try`.
fn is_swallowed_js_catch(node: Node, src: &[u8]) -> bool {
    let mut cur = node.walk();
    let Some(block) = node
        .named_children(&mut cur)
        .find(|c| c.kind() == "statement_block")
    else {
        return false;
    };

    // Check named children excluding comments — comments inside catch NEVER excuse MT08!
    let mut bcur = block.walk();
    let non_comment_stmts = block
        .named_children(&mut bcur)
        .filter(|c| !is_comment_node(c.kind()))
        .count();
    if non_comment_stmts == 0 {
        return true;
    }

    // If the parent `try` block contains assertions and `catch` neither rethrows nor asserts/fails -> MT08!
    if let Some(parent_try) = node.parent() {
        if let Some(try_body) = parent_try.child_by_field_name("body") {
            let tb = node_text(try_body, src);
            if (tb.contains("expect(") || tb.contains("assert(") || tb.contains("assert."))
                && !js_block_rethrows_or_asserts(block, src)
            {
                return true;
            }
        }
    }

    false
}

fn is_inside_finally(node: Node) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "finally_clause" {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn is_empty_go_block(block: Node, src: &[u8]) -> bool {
    let mut cur = block.walk();
    let stmts = block
        .named_children(&mut cur)
        .filter(|c| !is_comment_node(c.kind()))
        .count();
    let _ = src;
    stmts == 0
}
