"""No two test files define a test class with the same name."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def test_no_two_test_files_define_the_same_test_class_name():
    seen: dict[str, list[str]] = defaultdict(list)
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
                seen[node.name].append(str(path.relative_to(TESTS)))
    duplicates = {name: files for name, files in seen.items() if len(files) > 1}
    assert not duplicates, f"test class names defined more than once: {duplicates}"
