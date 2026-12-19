"""CI drift guard: fail if SKILL.md references any CLI flag that does not exist."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from testtheater.cli import build_parser

_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])(--[a-z][a-z0-9-]*)")


def _collect_parser_flags(parser: argparse.ArgumentParser) -> set[str]:
    flags: set[str] = set()
    for action in parser._actions:
        for opt in action.option_strings:
            if opt.startswith("--"):
                flags.add(opt)
        if isinstance(action, argparse._SubParsersAction):
            for subparser in action.choices.values():
                flags.update(_collect_parser_flags(subparser))
    return flags


def test_skill_md_flags_match_cli_parser() -> None:
    skill_path = Path(__file__).resolve().parent.parent / "SKILL.md"
    assert skill_path.is_file(), "SKILL.md must exist at repository root."

    content = skill_path.read_text(encoding="utf-8")
    # Strip fenced markdown comments or inline suppression lines (`-- reason` is not a --flag).
    mentioned_flags = set(_FLAG_RE.findall(content))
    valid_flags = _collect_parser_flags(build_parser())

    unknown = sorted(mentioned_flags - valid_flags)
    assert not unknown, f"SKILL.md mentions non-existent CLI flag(s): {unknown}"
    # Sanity check that SKILL.md documents the core agent workflow flags.
    assert {"--diff", "--format", "--limit", "--fields"}.issubset(mentioned_flags)
