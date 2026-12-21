# `testtheater` — v0.1.0 Engineering Specification

- **Status:** Locked architectural spec (pre-scaffolding)
- **Project:** `testtheater`
- **License:** MIT
- **Author:** Ahmed El Sheikh
- **Positioning:** A fast, zero-execution Python CLI and GitHub Action that catches weak, brittle, and reward-hacked tests ("test theater") on git diffs — designed for both human CI gates and AI coding agents. Do **not** market or position as an "AI code detector"; it detects weak/cheating tests.

---

## 1. Environment, Packaging & Distribution

- **Development Environment:** Windows local machine using `uv` and Python 3.11–3.14.
- **CI Matrix:** Cross-OS verification on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- **Packaging:** Pure Python universal wheel (`py3-none-any.whl`), single flat package layout under `src/testtheater/`.
- **Distribution:** `uvx testtheater .`
- **Execution Model (v0.1.0):** Static AST analysis only. Zero execution of untrusted target repository code (no `import`, `eval`, `exec`, or test runner invocation against the scanned repo) → zero sandbox requirement in v0.1.0.

---

## 2. Scope Boundaries & Roadmap Gates

### Explicitly Deferred (Do NOT Implement in v0.1.0)
- **v0.1.5 / v0.2:**
  - Diff-scoped mutation testing (must be Windows-native via mutation-switching; **not** `mutmut` v3 `os.fork()`).
  - TypeScript support.
  - Thin `stdio` MCP server.
  - Opt-in container sandboxing (`--sandbox=container`).
  - Wedge #2: `bola-security` using 3-state A/B/C + tenant canaries + 3-phase `SETUP -> ATTACK -> VERIFY`.
- **v0.2 / v0.3 (profiling-gated only — if profiling proves >2–5s latency):**
  - Standalone Rust AST scanner (`maturin bindings = "bin"` sidecar wheel speaking the existing JSONL contract).

### Permanently Dropped from Core
- `highspy` MILP / `OR-Tools CP-SAT` solvers.
- Custom AI PR commenting bot.
- `reviewdog/action-setup@v1` (`CVE-2025-30154`).
- 4-pillar "all-in-one platform" launch framing.

### Validation Gate Before Phase 2
Before starting Phase 2 work:
- Dogfood on `ZeroToken` (`F:\New Ai Project`, 131 tests).
- Evaluate on 5–10 real public Python OSS repositories using a held-out eval set (`tests/eval_corpus/`).
- Targets:
  - **< 5% false-positive rate** on Tier-1 hard-fail rules.
  - **< 1s runtime** on typical PR diffs.
  - **>= 10 external users**.

---

## 3. Rule Specification

### Tier 1 — Hard-Fail Rules (CI Blockers, Exit Code `1`)

| ID | Slug | Detection Criteria | Exemptions / Notes |
| --- | --- | --- | --- |
| `TT001` | `tautological-assert` | `assert True`, `assert not False`, `assert x == x`, `assert cond or True` (with `BoolOp` constant folding), `assert (cond, "msg")` truthy tuple. | — |
| `TT002` | `unconditional-skip` | `@pytest.mark.skip` without condition, or top-level unconditional `pytest.skip()` in test body added in diff. | Exempt `@pytest.mark.skipif` and conditional `if ...: pytest.skip()`. |
| `TT003` | `loose-xfail` | `@pytest.mark.xfail` without `strict=True` added in diff. | Exempt `strict=True`. |
| `TT004` | `swallowed-exception` | `try ... except` block inside a test that swallows exceptions (`pass` / `return` / logging) without `raise`, `assert`, or `pytest.fail`. | — |
| `TT005` | `conditional-assert-only` | All assertions in the test are gated inside an `if` with no `else` or inside `except`. | Exempt non-empty `for` loops and `if/else` asserting in both branches. |
| `TT006` | `mock-return-echo` | Setting `mock.return_value = X`, invoking the mock directly, and asserting `== X` without calling any SUT or `assert_called_*`. | — |
| `TT007` | `empty-test-body` | `test_*` function body containing only `pass`, `...`, or a docstring. | — |
| `TT008` | `assert-inside-except-only` | Asserting inside `except` without `pytest.raises(...)` and without `pytest.fail(...)` at the end of `try`. | — |

### Tier 2 — Advisory Warnings (Non-blocking unless `--strict`)

| ID | Slug | Detection Criteria |
| --- | --- | --- |
| `TT101` | `no-assertion` | `test_*` with no `assert`, `pytest.raises`, or `assert_called_*`. |
| `TT102` | `sole-is-not-none` | Test whose only assertion is `assert x is not None`. |
| `TT103` | `over-mocked-test` | `>4` `patch`/`Mock` setups with only a single weak assertion. |
| `TT104` | `weak-type-only-assert` | Test asserting only `isinstance(x, ...)` with no value check. |

### Known Static-AST Limitations (v0.1.x)

Because v0.1.x performs zero-execution single-file AST analysis without interprocedural dataflow or runtime evaluation:
- **Runtime aliasing / value propagation:** `val = True; assert val` or `cond = get_always_true(); assert cond` is not flagged by `TT001` (bare variable truthiness is exempted to avoid false positives on real assertions like `assert result`).
- **Runtime-empty iterables:** `items = load_items(); for item in items: assert item > 0` cannot prove `items` is non-empty at runtime; only literal empty iterables (`[]`, `()`, `set()`, `{}`, `range(0)`) are flagged by `TT005`.
- **Interprocedural helper assertions:** tests that delegate all assertions to an imported/local helper function (e.g., `common_object_test(app)`) may emit Tier-2 `TT101`/`TT104` advisories.
- **Exception-capture hook pattern:** broad `try: client.get(...) except Exception: pass` followed by a post-`try` assertion on a hook-captured exception intentionally remains flagged by `TT004`; suppress with `# testtheater: ignore[TT004] -- <reason>`.
- **Aliased or dynamic `mock` / `skip` helpers:** custom wrapper factories returning mocks or conditionally bound aliases outside top-level imports are not tracked across modules.

---

## 4. Configuration (`pyproject.toml`)

Configured under `[tool.testtheater]`:

```toml
[tool.testtheater]
include = ["tests/**"]
exclude = []
strict = false
ignore = []
baseline = ""
```

Supported keys:
- `include`: glob patterns selecting files to scan.
- `exclude`: glob patterns excluded from scanning.
- `strict`: when `true`, Tier-2 advisory warnings promote to exit code `1`.
- `ignore`: list of rule IDs (e.g., `["TT101"]`) to ignore globally.
- `baseline`: path to baseline file for ignoring pre-existing findings.

---

## 5. Inline Suppression Syntax

Inline suppressions **require a reason**:

```python
# testtheater: ignore[TT101] -- <reason>
```

- Rule ID(s) appear inside brackets (`ignore[TT101]`).
- A non-empty reason after `--` is mandatory; comments without a reason must not silently bypass Tier-1/Tier-2 checks.

---

## 6. Git Diff Scoping

Invocation:

```text
testtheater check --diff origin/main...HEAD
```

- Uses `git diff --unified=0 --diff-filter=AMR -M <base>...HEAD`.
- Only added/modified/renamed files and relevant diff lines are scoped (including diff-addition semantics for `TT002` and `TT003`).
- Detects shallow clones (`fetch-depth: 1`) and emits a warning to `stderr` (never polluting `stdout`).

---

## 7. CLI Contract & Exit Codes

### Stream Separation
- **`stdout`:** machine-readable output only (`json`, `agent`, `sarif`, or formatted `text` report).
- **`stderr`:** logs, diagnostics, and warnings (e.g., shallow-clone warning, invalid suppression notices).

### Exit Codes
- `0` — clean, or Tier-2 advisory warnings only (when `--strict` is not set).
- `1` — one or more Tier-1 hard-fail findings (or Tier-2 warnings when `--strict` is set).
- `2` — CLI usage error or runtime error.

### Core Flags (v0.1.0 Contract)
- `--diff <base>...HEAD` — scope analysis to git diff against `<base>`.
- `--format {text,json,agent,sarif}` — select output format.
- `--strict` — fail with exit code `1` on Tier-2 advisory warnings.
- `--fields <list>` — project fields in `--format agent` output.
- `--limit <n>` — cap returned findings in `--format agent` output (paired with `next_cursor` pagination metadata).

*(Keep `SKILL.md` strictly synchronized with the implemented CLI flags; enforced by `tests/test_skill_drift.py`.)*

---

## 8. Output Formats & Prompt-Injection Sanitization

### Untrusted Snippet Sanitization (`src/testtheater/sanitize.py`)
Mandatory for all untrusted code snippets included in `--format agent` and `--format sarif`:
1. Strip ASCII/Unicode control characters.
2. Strip zero-width and bidirectional (bidi) Unicode characters.
3. Cap snippet length at **200 characters**.
4. Wrap in the `untrusted_snippet` field so downstream agents treat it strictly as untrusted data.

### Formats
1. **`--format text`**
   - Concise human-readable output with rule ID, severity tier, repo-relative POSIX path, line number, and message.
2. **`--format json`**
   - Canonical `Finding` schema conforming to JSON Schema Draft 2020-12 and compatible with JSONL streaming (future Rust sidecar boundary).
3. **`--format agent`**
   - Compact, token-budgeted JSON output tailored for AI coding agents.
   - Supports `--fields` and `--limit`.
   - Includes pagination metadata: `returned`, `truncated`, `next_cursor`.
   - Carries sanitized snippets wrapped in `untrusted_snippet`.
4. **`--format sarif`**
   - SARIF 2.1.0 conforming output.
   - Emits `partialFingerprints.primaryLocationLineHash` computed from non-semantic-whitespace-stripped line hashing plus `:1` / `:2` occurrence suffix for duplicate lines within the same file.
   - Uses repo-relative POSIX URIs (`/` separators across all OSes, including Windows).
   - Deterministic sorting of results.
   - Hard cap of **5,000 results**.
   - Sanitizes embedded snippets per the `sanitize.py` rules above.

---

## 9. GitHub Action Contract (`action.yml`)

- Trigger guidance: `pull_request` (**never** `pull_request_target`).
- Permissions: `permissions: contents: read`.
- Secrets: **zero secrets** required.
- Dependencies: **never** use `reviewdog/action-setup@v1` (`CVE-2025-30154`).

---

## 10. Drift Guardrail & Test Strategy

- `tests/eval_corpus/` — labeled corpus of weak/reward-hacked and clean Python tests (used to validate `< 5%` Tier-1 FPR).
- `tests/test_rules.py` — unit and edge-case tests for `TT001`–`TT008` and `TT101`–`TT104`, exemptions, inline suppressions, and diff-scoped rules.
- `tests/test_sarif_and_agent.py` — schema conformance, fingerprinting (`:1`/`:2` suffix), POSIX URIs, deterministic sorting, 5,000-result cap, prompt-injection sanitization (control/zero-width/bidi/200-char cap/`untrusted_snippet`), `--fields`/`--limit`/`returned`/`truncated`/`next_cursor`, and stdout/stderr separation.
- `tests/test_skill_drift.py` — CI check that MUST fail if `SKILL.md` mentions any CLI flag that does not exist in the CLI.

---

## 11. Planned Flat Repository Layout

```text
testtheater/
├── AGENTS.md
├── LICENSE
├── README.md
├── SKILL.md
├── action.yml
├── pyproject.toml
├── docs/
│   └── SPEC_v0.1.md
├── src/
│   └── testtheater/
│       ├── __init__.py
│       ├── cli.py
│       ├── models.py
│       ├── diff.py
│       ├── rules.py
│       ├── sanitize.py
│       └── reporters.py
└── tests/
    ├── eval_corpus/
    ├── test_rules.py
    ├── test_sarif_and_agent.py
    └── test_skill_drift.py
```
