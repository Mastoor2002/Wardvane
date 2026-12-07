"""
Run a Sigma rule against one event, in memory.

pySigma parses the rule and expands every modifier (contains, endswith, all,
windash, ...) into a condition tree of AND / OR / NOT and field = value
leaves; this module walks that tree against a JSON event.  No SIEM needed, so
the eval and CI can ask the question the verifier gate cannot: does the rule
actually fire on the event it was written for, and does it stay quiet on
other events?

Field names.  Sigma rules use the Sysmon / Windows names (CommandLine, Image,
ParentImage).  A rule field matches an event field when, after lowercasing
and dropping "_", "-" and ".", it equals the event field's full path or its
last segment (CommandLine ~ command_line, data.win.eventdata.commandLine),
or through FIELD_ALIASES for the fields the Wardvane sample alerts name
differently.  This is what a pySigma processing pipeline does for a real
SIEM; the table is small and explicit so a rule that only "fires" because of
a loose mapping is easy to spot.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

# Sigma field -> event fields that carry the same thing in the Wardvane sample schema.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "image": ("process_path", "process_name", "process"),
    "parentimage": ("parent_process_path", "parent_process", "parent_image"),
    "originalfilename": ("process_name",),
    "user": ("user", "username", "account"),
    "targetusername": ("target_user", "user"),
    "computer": ("computer", "hostname", "host"),
    "workstationname": ("workstation", "computer"),
    "sourceip": ("src_ip",),
    "ipaddress": ("src_ip",),
    "destinationip": ("dst_ip",),
    "destinationport": ("dst_port",),
    "sourceport": ("src_port",),
    "destinationhostname": ("dst_host", "domain", "url"),
    "targetfilename": ("file_path", "target_filename", "file_name"),
    "targetobject": ("registry_key", "target_object"),
    "eventid": ("event_id",),
    "hashes": ("hash_sha256", "hash_md5", "hash_sha1", "hashes"),
}


def _norm(name: str) -> str:
    return re.sub(r"[_\-.\s]", "", name).lower()


def _flatten(obj: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    else:
        yield prefix, obj


@dataclass
class _Event:
    by_name: dict[str, list[Any]]
    values: list[Any]

    @classmethod
    def build(cls, event: dict) -> "_Event":
        by_name: dict[str, list[Any]] = {}
        values: list[Any] = []
        for path, value in _flatten(event):
            leaves = value if isinstance(value, list) else [value]
            values.extend(leaves)
            for key in {_norm(path), _norm(path.split(".")[-1])}:
                by_name.setdefault(key, []).extend(leaves)
        return cls(by_name, values)

    def lookup(self, sigma_field: str) -> list[Any] | None:
        key = _norm(sigma_field)
        if key in self.by_name:
            return self.by_name[key]
        for alias in FIELD_ALIASES.get(key, ()):
            if _norm(alias) in self.by_name:
                return self.by_name[_norm(alias)]
        return None


def _string_regex(s: SigmaString) -> re.Pattern:
    parts = []
    for p in s.s:
        if p == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(re.escape(str(p)))
    flags = re.DOTALL if isinstance(s, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(parts), flags)


def _value_matches(expected: Any, actual: Any, event: _Event) -> bool:
    if actual is None:
        return isinstance(expected, SigmaNull)
    if isinstance(expected, SigmaNull):
        return actual in (None, "")
    if isinstance(expected, SigmaString):
        return _string_regex(expected).fullmatch(str(actual)) is not None
    if isinstance(expected, SigmaNumber):
        try:
            return float(actual) == float(expected.number)
        except (TypeError, ValueError):
            return str(actual) == str(expected.number)
    if isinstance(expected, SigmaBool):
        return str(actual).lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for f in getattr(expected, "flags", ()) or ():
            flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}.get(
                getattr(f, "name", str(f))[:1].lower(), 0)
        return re.search(str(expected.regexp), str(actual), flags) is not None
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected.network), strict=False)
        except ValueError:
            return False
    if isinstance(expected, SigmaCompareExpression):
        try:
            a, n = float(actual), float(expected.number.number)
        except (TypeError, ValueError):
            return False
        op = expected.op.name
        return {"LT": a < n, "LTE": a <= n, "GT": a > n, "GTE": a >= n}.get(op, False)
    if isinstance(expected, SigmaExpansion):
        return any(_value_matches(v, actual, event) for v in expected.values)
    raise NotImplementedError(f"Sigma value type {type(expected).__name__}")


@dataclass
class MatchResult:
    fired: bool
    unmapped_fields: list[str] = field(default_factory=list)
    error: str | None = None


def _eval(node: Any, event: _Event, unmapped: set[str]) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval(a, event, unmapped) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, event, unmapped) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event, unmapped)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        actual = event.lookup(node.field)
        if isinstance(node.value, SigmaExists):
            return (actual is not None) == node.value.exists
        if actual is None:
            unmapped.add(node.field)
            return isinstance(node.value, SigmaNull)
        if isinstance(node.value, SigmaFieldReference):
            other = event.lookup(node.value.field) or []
            return any(a == b for a in actual for b in other)
        return any(_value_matches(node.value, a, event) for a in actual)
    if isinstance(node, ConditionValueExpression):  # keyword: search every value
        return any(_value_matches(node.value, v, event) for v in event.values if v is not None)
    raise NotImplementedError(f"Sigma condition node {type(node).__name__}")


def parse_rule(rule_yaml: str) -> SigmaRule:
    return SigmaRule.from_yaml(rule_yaml)


def rule_fires(rule: SigmaRule | str, event: dict) -> MatchResult:
    """Does the rule fire on this event?  Any of the rule's conditions counts."""
    try:
        if isinstance(rule, str):
            rule = parse_rule(rule)
        ev = _Event.build(event)
        unmapped: set[str] = set()
        fired = any(_eval(cond.parsed, ev, unmapped) for cond in rule.detection.parsed_condition)
        return MatchResult(fired=fired, unmapped_fields=sorted(unmapped))
    except NotImplementedError as exc:
        return MatchResult(fired=False, error=str(exc))
    except Exception as exc:  # malformed rule: report, never crash the caller
        return MatchResult(fired=False, error=f"{type(exc).__name__}: {exc}")
