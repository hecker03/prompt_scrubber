"""Scope-aware policy engine (DESIGN v0.3, sections 3.2-3.4).

Precedence (first match wins):
scope always_remove > locked floor > scope keep/pseudonymize > user override > profile > default
Overlaps: higher precedence, then longest span, then earlier rule (order).
"""
import ipaddress
from dataclasses import dataclass, field

RANK = {"off": 0, "keep": 0, "highlight": 1, "ask": 2,
        "auto": 3, "pseudonymize": 3, "remove": 4}
LEVELS = ("scope_remove", "locked", "scope", "override", "profile", "default")
MATCH_KEYS = ("category", "term", "value", "cidr")
SCOPE_SECTIONS = ("always_remove", "keep", "pseudonymize")


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    group: str
    tier: str
    value: str
    start: int
    end: int
    locked: bool = False
    order: int = 0
    replacement: str = ""


def validate_scope(scope):
    errors = []
    if scope.get("version") != 1:
        errors.append("version must be 1")
    for k in set(scope) - {"version", "name", *SCOPE_SECTIONS}:
        errors.append(f"unknown section: {k}")
    for sec in SCOPE_SECTIONS:
        for i, e in enumerate(scope.get(sec, [])):
            tag = f"{sec}[{i}]"
            if not any(k in e for k in MATCH_KEYS):
                errors.append(f"{tag}: no matcher")
                continue
            for k in set(e) - set(MATCH_KEYS):
                errors.append(f"{tag}: unknown key {k}")
            if "cidr" in e:
                try:
                    ipaddress.ip_network(e["cidr"], strict=False)
                except ValueError:
                    errors.append(f"{tag}: bad cidr")
    return errors


def _match(entry, f):
    if "category" in entry and entry["category"] != f.category:
        return False
    for k in ("term", "value"):
        if k in entry and entry[k].lower() != f.value.lower():
            return False
    if "cidr" in entry:
        try:
            if ipaddress.ip_address(f.value) not in ipaddress.ip_network(entry["cidr"], strict=False):
                return False
        except ValueError:
            return False
    return any(k in entry for k in MATCH_KEYS)


def decide(f, scope, profile, overrides=None, default="ask"):
    """Return (action, level) for one finding."""
    overrides = overrides or {}
    if any(_match(e, f) for e in scope.get("always_remove", [])):
        return "remove", "scope_remove"

    hits = [(a, e) for a in ("keep", "pseudonymize")
            for e in scope.get(a, []) if _match(e, f)]
    if hits:  # more specific entry wins; tie -> stricter action
        action = max(hits, key=lambda h: (len(h[1]), RANK[h[0]]))[0]
        level = "scope"
    elif f.rule in overrides:
        action, level = overrides[f.rule], "override"
    elif f.group in profile:
        action, level = profile[f.group], "profile"
    else:
        action, level = default, "default"

    if f.locked:
        if RANK[action] < RANK["ask"]:
            action = "ask"  # floor: locked rules never below ask
        level = "locked"
    return action, level


def resolve(findings, scope, profile, overrides=None, default="ask"):
    """Decide all findings, drop overlaps. Returns [(finding, action, level)] sorted by start."""
    decided = [(f, *decide(f, scope, profile, overrides, default)) for f in findings]
    decided.sort(key=lambda d: (LEVELS.index(d[2]), -(d[0].end - d[0].start), d[0].order))
    taken, out = [], []
    for f, action, level in decided:
        if any(f.start < e and s < f.end for s, e in taken):
            continue
        taken.append((f.start, f.end))
        out.append((f, action, level))
    return sorted(out, key=lambda d: d[0].start)


@dataclass
class Policy:
    """Everything process() needs besides the text. Detector options live here too."""
    profile: dict = field(default_factory=dict)      # group -> action
    overrides: dict = field(default_factory=dict)    # rule id -> action
    scope: dict = field(default_factory=lambda: {"version": 1})
    default: str = "ask"                              # action for groups the profile omits
    terms: tuple = ()
    ips: bool = False
    disabled: tuple = ()
