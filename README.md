# testtheater

**A fast, zero-execution Python CLI and GitHub Action that catches weak, brittle, and reward-hacked tests ("test theater") on git diffs** — built for both human CI gates and AI coding agents.

- **Zero code execution:** pure static `ast.parse()` analysis (never imports, executes, or runs `pytest` on untrusted repository code).
- **Pure Python universal wheel:** `py3-none-any.whl`, Python `>=3.11` (tested 3.11–3.14), stdlib-only runtime.
- **Sub-second on typical PR diffs:** scans hundreds of tests in ~260–430 ms on Windows/macOS/Linux.
- **Built for CI and agents:** `text`, canonical `json`/`--jsonl`, token-budgeted `agent` JSON (prompt-injection sanitized), and OASIS `SARIF 2.1.0`.

> **Positioning:** `testtheater` detects weak or cheating tests — it is *not* an AI code detector.

---

## 30-Second Quickstart

```bash
# Scan the current repository
uvx testtheater check .

# Scan only tests added or modified in a PR diff
uvx testtheater check --diff origin/main...HEAD

# Compact, token-budgeted JSON for AI coding agents
uvx testtheater check --diff origin/main...HEAD --format agent --limit 20

# Promote Tier-2 advisory warnings to exit code 1
uvx testtheater check --strict
```

### Exit Codes & Stream Separation
- **`stdout`:** machine-readable report output only (`text`, `json`, `agent`, `sarif`).
- **`stderr`:** warnings and errors only (e.g., shallow-clone warnings, invalid suppression notices).
- **`0`:** clean, or Tier-2 advisory warnings only (without `--strict`).
- **`1`:** Tier-1 hard-fail findings (or Tier-2 warnings when `--strict` is set).
- **`2`:** usage or runtime error.

---

## Rules

### Tier 1 — Hard-Fail (Exit Code `1`)

| ID | Rule | What It Catches | Key Exemptions |
| --- | --- | --- | --- |
| `TT001` | `tautological-assert` | `assert True`, `assert not False`, `assert x == x`, `assert cond or True`, `assert (cond, "msg")` | Impure self-comparisons (`next(it) == next(it)`) |
| `TT002` | `unconditional-skip` | `@pytest.mark.skip` or top-level unconditional `pytest.skip()` (scoped to added lines with `--diff`) | `@pytest.mark.skipif(...)`, conditional `if ...: pytest.skip()` |
| `TT003` | `loose-xfail` | `@pytest.mark.xfail` without `strict=True` (scoped to added lines with `--diff`) | `@pytest.mark.xfail(strict=True)` |
| `TT004` | `swallowed-exception` | `try`/`except` swallowing exceptions (`pass`/`return`/logging) without `raise`, `assert`, or `pytest.fail` | `finally` cleanup, `try` ending in `pytest.fail()`, deliberate single `raise` in `try` |
| `TT005` | `conditional-assert-only` | All assertions gated inside `if` without `else` or inside `except` | Non-empty `for` loops, `if/else` asserting both branches, `if cond: pytest.fail(...)` guards, parametrized `if/else` with `pytest.raises(...)`, assertions already owned by `TT008` |
| `TT006` | `mock-return-echo` | Setting `mock.return_value = X`, invoking mock directly, asserting `== X` with no SUT call or `assert_called_*` | Any SUT call or `assert_called_*` verification |
| `TT007` | `empty-test-body` | `test_*` containing only `pass`, `...`, or a docstring | — |
| `TT008` | `assert-inside-except-only` | Asserting inside `except` without `pytest.raises(...)` or `pytest.fail(...)` at end of `try` | `except AssertionError:` fallback when `try` already asserts |

### Tier 2 — Advisory Warnings (Exit Code `0` unless `--strict`)

| ID | Rule | What It Catches |
| --- | --- | --- |
| `TT101` | `no-assertion` | `test_*` with no `assert`, `pytest.raises`, `assert_called_*`, or `self.assert*` |
| `TT102` | `sole-is-not-none` | Test whose only assertion is `assert x is not None` |
| `TT103` | `over-mocked-test` | `>4` `patch`/`Mock` setups with only a single weak assertion |
| `TT104` | `weak-type-only-assert` | Test asserting only `isinstance(...)` with no value check |

---

## Configuration & Inline Suppressions

Configure defaults in `pyproject.toml`:

```toml
[tool.testtheater]
include = ["tests/**"]
exclude = []
strict = false
ignore = []
baseline = ""
```

Inline suppressions **require a reason** after `--`:

```python
# testtheater: ignore[TT004] -- exception is captured by middleware hook and asserted below
```

Suppressed rules without `-- <reason>` are **not** ignored and emit a warning on `stderr`.

### Baselines

```bash
testtheater baseline tests --output .testtheater-baseline.json
testtheater check tests --baseline .testtheater-baseline.json
```

---

## GitHub Action (`pull_request` Only)

Use `on: [pull_request]` (never `pull_request_target`), minimal `permissions: contents: read`, `fetch-depth: 0` for clean PR diffs, and zero secrets:

```yaml
name: testtheater

on:
  pull_request:

permissions:
  contents: read

jobs:
  check-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - uses: ahmedantarAi/testtheater@5af3e196b0718c95ea018307efb94462dc5db011 # v0.1.0
        with:
          diff: origin/${{ github.base_ref }}...HEAD
          format: text
          sarif-file: testtheater.sarif
```

`action.yml` inputs: `path`, `diff`, `format`, `strict`, `sarif-file`. Output: `exit-code`.

---

## AI Agent Integration (`--format agent` + `SKILL.md`)

`testtheater` ships [SKILL.md](SKILL.md) (drift-tested by `tests/test_skill_drift.py`) and a compact `--format agent` contract:

- Supports `--fields`, `--limit`, and `--cursor` with `returned`, `total`, `truncated`, and `next_cursor`.
- **Prompt-injection sanitization:** every snippet emitted in `--format agent` and `--format sarif` strips ASCII/Unicode control, zero-width, bidi override, and tag characters, caps length at 200 characters, and wraps output in `untrusted_snippet`.
- **SARIF 2.1.0:** emits `partialFingerprints.primaryLocationLineHash` (non-semantic-whitespace-stripped SHA-256 + `:1`/`:2` occurrence suffix), repo-relative POSIX URIs, deterministic severity sorting, and a 5,000-result cap with `toolExecutionNotifications`.

---

## Real-World OSS Dogfooding

Scanned with `testtheater 0.1.0` (pure AST scan time, Windows local machine, no code executed):

| Repository | Commit | Files | `test_*` | Scan Time | Tier 1 | Tier 2 | Notes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `psf/requests` | `76dfda3dbb` | 14 | 347 | 259.9 ms | 4 | 15 | 4/4 true positives (`TT002`:1, `TT003`:1, `TT008`:2) |
| `pallets/flask` | `49943b5a94` | 40 | 372 | 374.6 ms | 0 | 20 | 0 Tier-1 false positives |
| `encode/httpx` | `e347fb5e93` | 36 | 539 | 427.9 ms | 2 | 3 | 2/2 true positives (`TT008`:2) |
| `tiangolo/fastapi` | `be154114d8` | 661 | 2,855 | 4,260.4 ms | 5 | 19 | 5 `TT004` in `tests/test_validation_error_context.py` (broad `except Exception: pass` with post-`try` hook assert — intentionally kept flagged; suppress with `# testtheater: ignore[TT004] -- <reason>`) |
| `jerry-git/pytest-split` | `19abca7cc3` | 5 | 37 | 41.1 ms | 0 | 0 | Clean |
| **Total** | — | **756** | **4,150** | **5.4 s** | **11** | **57** | 6/6 TP on `requests`/`httpx`; 0 FP on `flask`/`pytest-split` |

### Sample Real-World True Positives

1. **`psf/requests` @ `76dfda3dbbe3` — `tests/test_requests.py:2200` (`TT003` `loose-xfail`):**
   `@pytest.mark.xfail` on `TestRequests.test_response_iter_lines_reentrant` omits `strict=True`, allowing unexpected passes to slip silently.
2. **`psf/requests` @ `76dfda3dbbe3` — `tests/test_requests.py:2540` (`TT008` `assert-inside-except-only`):**
   `TestTimeout.test_stream_timeout` catches `requests.exceptions.Timeout` and asserts `"Read timed out" in e.args[0].args[0]` with no `pytest.fail(...)` at the end of `try` (passes silently if no timeout occurs).
3. **`encode/httpx` @ `e347fb5e93b9` — `tests/client/test_event_hooks.py:62` (`TT008` `assert-inside-except-only`):**
   `test_event_hooks_raising_exception` catches `httpx.HTTPStatusError` and asserts `exc.response.is_closed` with no `pytest.fail(...)` or `pytest.raises(...)`.

---

### Known Static-AST Limitations (v0.1.x)

- **Runtime aliasing:** `val = True; assert val` is not flagged by `TT001` (bare variable truthiness is allowed to avoid false positives on real assertions like `assert result`).
- **Runtime-empty iterables:** `for item in load_items(): assert item > 0` cannot prove `items` is non-empty statically; only literal empty iterables (`[]`, `()`, `set()`, `{}`, `range(0)`) trigger `TT005`.
- **Interprocedural helper assertions:** tests delegating all assertions to a helper function may emit Tier-2 `TT101`/`TT104` advisories.
- **Exception-capture hooks:** broad `try: client.get(...) except Exception: pass` with a post-`try` hook assertion remains flagged by `TT004`; use `# testtheater: ignore[TT004] -- <reason>`.

---

## License

MIT License — © 2026 Ahmed El Sheikh. See [LICENSE](LICENSE).
