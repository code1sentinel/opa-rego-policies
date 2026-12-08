#!/usr/bin/env python3
"""Fail if a complete 0-arity allow/deny/compliant rule can be non-boolean.

Conftest-style `deny contains msg` rules are incremental sets of findings, not
complete decision rules; those are skipped. A complete `deny := "message"` is
the case this check exists to catch.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

DECISION_NAMES = frozenset({"allow", "deny", "compliant"})
ROOT = Path(__file__).resolve().parents[1]
TESTDATA = ROOT / "scripts" / "testdata"


def opa_json(args: list[str], stdin: str | None = None) -> object:
    proc = subprocess.run(
        ["opa", *args],
        check=False,
        capture_output=True,
        text=True,
        input=stdin,
        cwd=ROOT,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"opa {' '.join(args)} failed ({proc.returncode})")
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def package_ref(ast: dict) -> str:
    return ".".join(part["value"] for part in ast["package"]["path"])


def is_complete_decision(head: dict) -> bool:
    if head.get("name") not in DECISION_NAMES:
        return False
    if head.get("args"):
        return False
    if "key" in head:
        return False
    return True


def production_rego_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*.rego"):
        if path.name.endswith("_test.rego"):
            continue
        if TESTDATA in path.parents or path.parent == TESTDATA:
            continue
        files.append(path)
    return sorted(files)


def decision_rules(rego_files: list[Path]) -> list[str]:
    found: set[str] = set()
    for path in rego_files:
        ast = opa_json(
            ["parse", "--format", "json", "--json-include", "-comments", str(path)]
        )
        pkg = package_ref(ast)
        for rule in ast.get("rules") or []:
            head = rule.get("head") or {}
            if is_complete_decision(head):
                found.add(f"{pkg}.{head['name']}")
    return sorted(found)


def eval_type(query_ref: str, data_paths: list[Path], input_doc: str) -> str | None:
    args = ["eval", "--format", "json", "--stdin-input"]
    for path in data_paths:
        args.extend(["-d", str(path)])
    result = opa_json([*args, f"type_name({query_ref})"], stdin=input_doc)
    rows = result.get("result") or []
    if not rows:
        return None
    expressions = rows[0].get("expressions") or []
    if not expressions:
        return None
    value = expressions[0].get("value")
    return value if isinstance(value, str) else None


def representative_inputs() -> list[tuple[str, str]]:
    inputs: list[tuple[str, str]] = [("empty object", "{}")]
    for name in ("input.json", "iam_config.json"):
        for path in sorted(ROOT.rglob(name)):
            inputs.append((str(path.relative_to(ROOT)), path.read_text()))
    return inputs


def check(rego_files: list[Path]) -> int:
    if not rego_files:
        print("boolean decision contract: no rego files", file=sys.stderr)
        return 1

    rules = decision_rules(rego_files)
    if not rules:
        print("boolean decision contract: no complete allow/deny/compliant rules")
        return 0

    failures: list[str] = []
    for ref in rules:
        for label, doc in representative_inputs():
            got = eval_type(ref, rego_files, doc)
            if got == "boolean":
                continue
            if got is None:
                failures.append(f"{ref} is undefined on {label}, want boolean")
            else:
                failures.append(f"{ref} evaluated to {got} on {label}, want boolean")
            break

    if failures:
        for line in failures:
            print(f"boolean decision contract: {line}", file=sys.stderr)
        return 1

    print(f"boolean decision contract: {', '.join(rules)} always boolean")
    return 0


def main() -> int:
    if len(sys.argv) > 1:
        files = [Path(arg).resolve() for arg in sys.argv[1:]]
    else:
        files = production_rego_files()
    return check(files)


if __name__ == "__main__":
    raise SystemExit(main())
