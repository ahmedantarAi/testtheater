# AGENTS.md — `testtheater` Engineering Guardrails

Permanent instructions for every coding turn in `testtheater` (MIT License, Author: Ahmed El Sheikh).
Full v0.1.0 specification: [docs/SPEC_v0.1.md](docs/SPEC_v0.1.md).

## Identity & Positioning
- **`testtheater`** is a fast, zero-execution Python CLI and GitHub Action that catches weak, brittle, and reward-hacked tests ("test theater") on git diffs — built for both human CI gates and AI coding agents.
- **Do NOT** market or describe it as an "AI code detector"; it detects weak/cheating tests.

## Locked Stack & Scope (v0.1.0)
- **Language & Packaging:** Pure Python `>=3.11` (target Python 3.11–3.14), universal wheel (`py3-none-any.whl`), single flat package under `src/testtheater/`, distributed via `uvx testtheater .`.
- **Environment:** Local dev on Windows (`uv`, Python 3.11–3.14); cross-OS CI on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- **Zero Execution:** Static AST analysis only in v0.1.0. **Never** execute, import, `eval`, or run `pytest`/subprocesses against untrusted target repository code (zero sandbox requirement in v0.1.0).
- **Do NOT add deferred features in v0.1.0:**
  - *Deferred to v0.1.5 / v0.2:* diff-scoped mutation testing (must be Windows-native mutation-switching, **not** `mutmut` v3 `os.fork()`), TypeScript support, thin `stdio` MCP server, opt-in `--sandbox=container`, and Wedge #2 (`bola-security`: 3-state A/B/C + tenant canaries + `SETUP -> ATTACK -> VERIFY`).
  - *Deferred to v0.2 / v0.3 (only if profiling proves >2–5s latency):* standalone Rust AST scanner (`maturin bindings = "bin"` sidecar wheel over the existing JSONL contract).
- **Do NOT re-introduce permanently dropped items:** `highspy` MILP / `OR-Tools CP-SAT` solvers, custom AI PR commenting bot, `reviewdog/action-setup@v1` (`CVE-2025-30154`), or 4-pillar "all-in-one platform" launch framing.

## CLI & Output Contracts
- **Strict stream separation:** `stdout` = machine-readable output only; `stderr` = logs, diagnostics, and warnings (including shallow-clone warnings).
- **Semantic exit codes:**
  - `0` — clean, or Tier-2 advisory warnings only (without `--strict`).
  - `1` — Tier-1 hard-fail findings (or Tier-2 warnings when `--strict` is enabled).
  - `2` — usage or runtime error.
- **Prompt-injection sanitization (mandatory):** Every untrusted code snippet emitted in `--format agent` and `--format sarif` MUST be sanitized by stripping control characters and zero-width/bidi Unicode characters, capping length at 200 chars, and wrapping in `untrusted_snippet`.
- **SARIF 2.1.0 requirements:**
  - Emit `partialFingerprints.primaryLocationLineHash` using non-semantic-whitespace-stripped hashing + `:1` / `:2` occurrence suffix.
  - Use repo-relative POSIX URIs (`/` separators even on Windows).
  - Sort results deterministically.
  - Cap output at 5,000 results.

## Security, Action & Drift Guardrails
- **GitHub Action (`action.yml`):** MUST use `pull_request` (**never** `pull_request_target`), `permissions: contents: read`, and zero secrets. Never depend on `reviewdog/action-setup@v1`.
- **Skill/CLI drift CI gate:** `tests/test_skill_drift.py` MUST fail if `SKILL.md` mentions any CLI flag that does not exist in the CLI.
- **Validation gate before Phase 2:** Dogfood on `ZeroToken` (`F:\New Ai Project`, 131 tests) + 5–10 real public Python OSS repos using a held-out eval set. Target `< 5%` false-positive rate on Tier-1 hard-fail rules, `< 1s` runtime on typical PR diffs, and `>= 10` external users before starting Phase 2.

## Planned Flat Layout
- `src/testtheater/{__init__.py, cli.py, models.py, diff.py, rules.py, sanitize.py, reporters.py}`
- `tests/{eval_corpus/, test_rules.py, test_sarif_and_agent.py, test_skill_drift.py}`
- `SKILL.md`, `action.yml`, `README.md`, `LICENSE`, `AGENTS.md`, `docs/SPEC_v0.1.md`, `pyproject.toml`
