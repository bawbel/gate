"""Manifest dataclasses and loader.

Validates YAML manifests against the capability-manifest/v1 JSON Schema and
builds typed, immutable dataclasses for the policy engine to consume.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from bawbel_gate._const import APPROVAL_CHANNELS_RESERVED
from bawbel_gate._schemas import schema_capability_manifest
from bawbel_gate._types import Effect


@dataclass(frozen=True)
class Condition:
    """A single predicate on one argument path (dotted notation)."""
    arg_path: str
    pattern: str | None = None
    equals: Any = None
    one_of: list | None = None
    max_bytes: int | None = None

    def matches(self, args: dict[str, Any]) -> bool:
        value = _dotpath_get(args, self.arg_path)
        if value is None:
            return False
        if self.pattern is not None:
            return fnmatch.fnmatch(str(value), self.pattern)
        if self.equals is not None:
            return value == self.equals
        if self.one_of is not None:
            return value in self.one_of
        if self.max_bytes is not None:
            return len(str(value).encode("utf-8")) <= self.max_bytes
        return True


@dataclass(frozen=True)
class ToolGrant:
    name: str
    effect: Effect
    conditions: list[Condition] = field(default_factory=list)

    def conditions_ok(self, args: dict[str, Any]) -> bool:
        return all(c.matches(args) for c in self.conditions)


@dataclass(frozen=True)
class TaintRule:
    actions: list[dict[str, Any]]          # [{tool|tools_with, effect}]
    tainted_by_any: list[str] = field(default_factory=list)
    tainted_by_all: list[str] = field(default_factory=list)

    def matches_session(self, tainted_by: set[str]) -> bool:
        if self.tainted_by_any and not any(
            _class_matches(t, tainted_by) for t in self.tainted_by_any
        ):
            return False
        if self.tainted_by_all and not all(
            _class_matches(t, tainted_by) for t in self.tainted_by_all
        ):
            return False
        return True

    def effect_for(self, tool: str, trifecta: dict[str, bool]) -> Effect | None:
        """Return the most restrictive effect from matching actions, or None."""
        from bawbel_gate.policy.engine import lattice_min
        result: Effect | None = None
        for action in self.actions:
            if "tool" in action and action["tool"] != tool:
                continue
            if "tools_with" in action:
                cap = action["tools_with"]
                if not trifecta.get(cap, False):
                    continue
            eff = action["effect"]
            result = eff if result is None else lattice_min(result, eff)
        return result


@dataclass(frozen=True)
class ArgumentGuard:
    applies_to: str
    outbound_secret_scan: bool = True
    max_outbound_bytes: int | None = None

    def applies(self, tool: str) -> bool:
        return self.applies_to == "*" or fnmatch.fnmatch(tool, self.applies_to)


@dataclass(frozen=True)
class IntegrityWatch:
    kind: str
    on_drift: str
    url_pattern: str | None = None
    snapshot_at: str | None = None
    diff: str | None = None


@dataclass(frozen=True)
class Manifest:
    server: str
    provenance_class: str
    instruction_authority: str
    trifecta: dict[str, bool]
    grants: list[ToolGrant]
    taint_rules: list[TaintRule] = field(default_factory=list)
    argument_guards: list[ArgumentGuard] = field(default_factory=list)
    integrity_watch: list[IntegrityWatch] = field(default_factory=list)
    manifest_sha256: str | None = None
    tool_schema_integrity: str | None = None
    # Names of the environment variables the gate passes to this server (DESIGN.md 3.4).
    environment_allow: tuple[str, ...] = ()
    # Whether the manifest has an `environment` member at all, `allow: []` included. DESIGN.md
    # 3.4 point 8: a manifest without one gets a stderr line when its server fails the handshake.
    environment_declared: bool = False

    def match_grant(self, tool: str) -> ToolGrant | None:
        """Exact name match beats wildcard; two exact matches = validation error."""
        exact = [g for g in self.grants if g.name == tool]
        if exact:
            return exact[0]
        wildcard = [g for g in self.grants if g.name == "*"]
        return wildcard[0] if wildcard else None

    def guard_violation(self, tool: str, args: dict[str, Any]) -> str | None:
        """Return violation reason string or None. Scans all args of matching guards."""
        for guard in self.argument_guards:
            if not guard.applies(tool):
                continue
            for val in _all_string_values(args):
                if guard.max_outbound_bytes and len(val.encode("utf-8")) > guard.max_outbound_bytes:
                    return "byte_cap"
                if guard.outbound_secret_scan and _secret_scan(val):
                    return "secret_scan"
        return None


class ManifestError(ValueError):
    """Raised when a manifest fails schema or semantic validation."""


def load_manifest(path: Path, server_name: str) -> Manifest:
    """Load and validate a capability manifest YAML file."""
    raw_text = read_manifest_text(path)
    raw = parse_manifest_text(raw_text, path)
    check_manifest(raw, path)
    return _build(raw, server_name, raw_text)


def check_manifest(raw: dict, path: Path) -> None:
    """The checks that `load_manifest` makes on a parsed manifest, before it builds one.

    `learn synthesize` makes them before it writes a draft (DESIGN.md 7.5), so that a draft it
    wrote loads. Raises ManifestError. The message holds no value from the manifest (3.4).
    """
    _validate_schema(raw, path)
    _validate_semantics(raw, path)


# ---------------------------------------------------------------------------
# What a manifest load error says (DESIGN.md 3.4 point 2 and 4)
#
# A manifest that wrongly holds a credential must not print it. The YAML parser and the schema
# validator both repeat what they were given, so no message below is taken from either. It is
# built from the file, a path made of names the schema declares, and what the schema expects. A
# member name that the manifest chose is shown as <name>.
# ---------------------------------------------------------------------------

def read_manifest_text(path: Path) -> str:
    """The text of a manifest file. A file that is not UTF-8 is a ManifestError without a byte."""
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ManifestError(f"{path}: not valid UTF-8 text") from None


def parse_manifest_text(text: str, path: Path) -> dict:
    """The mapping a manifest file holds, or a ManifestError that holds nothing from the file."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ManifestError(f"{path}: {yaml_problem(exc)}") from None
    if not isinstance(raw, dict):
        raise ManifestError(f"{path}: must be a YAML mapping")
    return raw


def yaml_problem(exc: yaml.YAMLError) -> str:
    """Where a YAML syntax error is, and its kind. The parser's own text holds the source."""
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    if mark is not None:
        where = f" at line {mark.line + 1}, column {mark.column + 1}"
    else:
        position = getattr(exc, "position", None)
        where = f" at character {position}" if isinstance(position, int) else ""
    return f"not valid YAML ({type(exc).__name__}){where}"


def schema_problems(raw: Any) -> list[str]:
    """One message for each distinct schema error in `raw`, in path order. Holds no value."""
    validator = jsonschema.Draft202012Validator(schema_capability_manifest())
    errors = sorted(validator.iter_errors(raw), key=lambda e: str(e.path))
    messages: list[str] = []
    for error in errors:
        message = _schema_error_message(error, raw)
        if message not in messages:
            messages.append(message)
    return messages


def _validate_schema(raw: dict, path: Path) -> None:
    messages = schema_problems(raw)
    if messages:
        raise ManifestError(f"{path}: schema validation failed: {'; '.join(messages[:3])}")


# DESIGN.md 3.4 point 2: an error in the `environment` member names the field and the expected
# type, and nothing from the manifest.
_ENVIRONMENT_ERROR = "environment: expected an object whose only member is allow"
_ENVIRONMENT_ALLOW_ERROR = "environment.allow: expected a list of unique variable names"


def _schema_error_message(error: jsonschema.ValidationError, raw: Any) -> str:
    path = list(error.absolute_path)
    if path[:2] == ["environment", "allow"]:
        return _ENVIRONMENT_ALLOW_ERROR
    if path[:1] == ["environment"]:
        return _ENVIRONMENT_ERROR
    return f"{_field_path(path, raw)}: {_expected(error)}"


@lru_cache(maxsize=1)
def _declared_names() -> frozenset[str]:
    """Every member name that the schema declares, at any depth."""
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            declared = node.get("properties")
            if isinstance(declared, dict):
                names.update(declared)
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(schema_capability_manifest())
    return frozenset(names)


def _field_path(path: list, raw: Any) -> str:
    """The JSON path of a field. A name that the schema does not declare is shown as <name>."""
    declared = _declared_names()
    shown = "$"
    node: Any = raw
    for part in path:
        if isinstance(node, list) and type(part) is int:
            shown += f"[{part}]"
        elif isinstance(node, dict) and isinstance(part, str) and part in declared:
            shown += f".{part}"
        else:
            shown += ".<name>"
        try:
            node = node[part]
        except (KeyError, IndexError, TypeError):
            node = None
    return shown


def _json_type(value: Any) -> str:
    """The JSON type name of a value, and nothing of the value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _expected(error: jsonschema.ValidationError) -> str:
    """What the schema expects at the field, taken from the schema and never from the manifest."""
    # The validator types these attributes as `Any | Unset`; they are always set on an error.
    rule: Any = error.validator_value
    kind: Any = error.validator
    instance: Any = error.instance
    schema: Any = error.schema
    if kind == "type":
        wanted = " or ".join(rule if isinstance(rule, list) else [rule])
        return f"expected {wanted}, found {_json_type(instance)}"
    if kind == "enum":
        return "expected one of " + ", ".join(json.dumps(item) for item in rule)
    if kind == "const":
        return f"expected {json.dumps(rule)}"
    if kind == "pattern":
        if "propertyNames" in error.absolute_schema_path:
            return f"expected member names that match the pattern {rule}"
        return f"expected a string that matches the pattern {rule}"
    if kind == "required":
        present = instance if isinstance(instance, dict) else {}
        return "; ".join(f"'{name}' is a required property" for name in rule if name not in present)
    if kind == "additionalProperties":
        allowed = sorted(schema.get("properties", {}))
        extra = [k for k in instance if k not in allowed]
        return f"{len(extra)} member(s) not allowed here; allowed members: {', '.join(allowed)}"
    if kind in ("minItems", "minProperties", "minLength"):
        unit = {"minItems": "item", "minProperties": "member", "minLength": "character"}[kind]
        return f"expected at least {rule} {unit}(s)"
    if kind in ("maxItems", "maxProperties", "maxLength"):
        unit = {"maxItems": "item", "maxProperties": "member", "maxLength": "character"}[kind]
        return f"expected at most {rule} {unit}(s)"
    if kind == "uniqueItems":
        return "expected items that are all different"
    if kind in ("minimum", "maximum"):
        return f"expected a number {'at least' if kind == 'minimum' else 'at most'} {rule}"
    if kind == "oneOf":
        forms = [" and ".join(alt["required"]) for alt in rule if alt.get("required")]
        if len(forms) == len(rule):
            return "expected exactly one of the members " + ", ".join(forms)
        return "expected exactly one of the forms the schema allows"
    if kind == "anyOf":
        return "expected one of the forms the schema allows"
    return f"does not satisfy the schema rule {kind}"


def _validate_semantics(raw: dict, path: Path) -> None:
    tools = raw.get("grants", {}).get("tools", [])
    names = [g["name"] for g in tools if g["name"] != "*"]
    if len(names) != len(set(names)):
        raise ManifestError(f"{path}: duplicate exact grant names (F811 analog)")
    channel = raw.get("approval", {}).get("channel")
    if channel in APPROVAL_CHANNELS_RESERVED:
        raise ManifestError(
            f"{path}: approval.channel {channel!r} is not implemented; approvals use the terminal"
        )


def _build(raw: dict, server_name: str, raw_text: str) -> Manifest:
    from bawbel_gate.audit.canonical import canonical_bytes
    import hashlib
    sha = "sha256:" + hashlib.sha256(canonical_bytes(raw)).hexdigest()

    trifecta = raw.get("trifecta", {})
    grants_raw = raw.get("grants", {}).get("tools", [])
    guards_raw = raw.get("grants", {}).get("argument_guards", [])
    taint_raw = raw.get("taint_rules", [])
    watch_raw = raw.get("integrity_watch", [])

    return Manifest(
        server=server_name,
        provenance_class=raw["provenance_class"],
        instruction_authority=raw["instruction_authority"],
        trifecta=trifecta,
        grants=[_build_grant(g) for g in grants_raw],
        taint_rules=[_build_taint_rule(r) for r in taint_raw],
        argument_guards=[_build_guard(g) for g in guards_raw],
        integrity_watch=[_build_watch(w) for w in watch_raw],
        manifest_sha256=sha,
        tool_schema_integrity=(raw.get("subject") or {}).get("tool_schema_integrity"),
        environment_allow=tuple(raw.get("environment", {}).get("allow", [])),
        environment_declared="environment" in raw,
    )


def _build_grant(raw: dict) -> ToolGrant:
    conditions = []
    for arg_path, pred in (raw.get("conditions") or {}).items():
        conditions.append(Condition(
            arg_path=arg_path.removeprefix("args."),
            pattern=pred.get("pattern"),
            equals=pred.get("equals"),
            one_of=pred.get("one_of"),
            max_bytes=pred.get("max_bytes"),
        ))
    return ToolGrant(name=raw["name"], effect=raw["effect"], conditions=conditions)


def _build_taint_rule(raw: dict) -> TaintRule:
    when = raw.get("when", {})
    return TaintRule(
        tainted_by_any=when.get("tainted_by_any", []),
        tainted_by_all=when.get("tainted_by_all", []),
        actions=raw.get("then", []),
    )


def _build_guard(raw: dict) -> ArgumentGuard:
    return ArgumentGuard(
        applies_to=raw["applies_to"],
        outbound_secret_scan=raw.get("outbound_secret_scan", True),
        max_outbound_bytes=raw.get("max_outbound_bytes"),
    )


def _build_watch(raw: dict) -> IntegrityWatch:
    return IntegrityWatch(
        kind=raw["kind"],
        on_drift=raw["on_drift"],
        url_pattern=raw.get("url_pattern"),
        snapshot_at=raw.get("snapshot_at"),
        diff=raw.get("diff"),
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _dotpath_get(obj: dict, path: str) -> Any:
    """Resolve 'a.b.c' in a nested dict. Returns None if any segment missing."""
    parts = path.split(".")
    cur: Any = obj
    for part in parts:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _all_string_values(obj: Any) -> list[str]:
    """Flatten all string values from a nested dict/list."""
    results = []
    if isinstance(obj, str):
        results.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            results.extend(_all_string_values(v))
    elif isinstance(obj, list):
        for item in obj:
            results.extend(_all_string_values(item))
    return results


# Secret detection patterns (see DESIGN.md 5.3)
_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),           # AWS access key
    re.compile(r"glpat-[0-9a-zA-Z\-_]{20,}"),  # GitLab PAT
    re.compile(r"hvs\.[0-9A-Za-z]{24,}"),       # Vault token
    re.compile(r"-----BEGIN [A-Z]+ PRIVATE KEY-----"),  # PEM block
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
]
_ENTROPY_WINDOW = 24
_ENTROPY_THRESHOLD = 4.2


def _secret_scan(value: str) -> bool:
    """Return True if value looks like a secret."""
    for pat in _SECRET_PATTERNS:
        if pat.search(value):
            return True
    if len(value) >= _ENTROPY_WINDOW and _shannon_entropy(value) >= _ENTROPY_THRESHOLD:
        return True
    return False


def _shannon_entropy(s: str) -> float:
    import math
    from collections import Counter
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _class_matches(pattern: str, tainted_by: set[str]) -> bool:
    """Match a taint pattern (may end in *) against the session taint set."""
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return any(cls.startswith(prefix) for cls in tainted_by)
    return pattern in tainted_by
