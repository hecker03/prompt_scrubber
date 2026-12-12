import json, pathlib
from agent.policy import Finding, decide, resolve, validate_scope

SCOPE = json.loads((pathlib.Path(__file__).resolve().parent.parent / "agent" / "scope.example.json").read_text())
PROFILE = {"secrets": "auto", "contact": "ask", "network": "ask"}


def F(rule="r", category="ip", group="network", tier="low", value="192.168.56.10",
      start=0, end=5, locked=False, order=0):
    return Finding(rule, category, group, tier, value, start, end, locked, order)


def test_scope_file_valid():
    assert validate_scope(SCOPE) == []

def test_validate_catches_errors():
    bad = {"version": 2, "keep": [{}, {"cidr": "x"}, {"category": "ip", "foo": 1}], "zzz": []}
    assert len(validate_scope(bad)) == 5

# precedence
def test_01_always_remove_beats_scope_keep():
    s = {"version": 1, "always_remove": [{"term": "x"}], "keep": [{"term": "x"}]}
    assert decide(F(value="x", category="name"), s, PROFILE) == ("remove", "scope_remove")

def test_02_always_remove_beats_locked():
    f = F(category="private_key", group="secrets", tier="high", locked=True, value="K")
    assert decide(f, SCOPE, PROFILE) == ("remove", "scope_remove")

def test_03_locked_beats_scope_keep_floor_ask():
    s = {"version": 1, "keep": [{"category": "token"}]}
    f = F(category="token", group="secrets", tier="high", locked=True, value="t")
    assert decide(f, s, PROFILE) == ("ask", "locked")

def test_04_locked_override_off_floors_to_ask():
    f = F(rule="aws", category="aws_key", group="secrets", tier="high", locked=True, value="A")
    assert decide(f, {"version": 1}, PROFILE, {"aws": "off"}) == ("ask", "locked")

def test_05_locked_floor_only_raises():
    f = F(rule="aws", category="aws_key", group="secrets", tier="high", locked=True, value="A")
    assert decide(f, {"version": 1}, PROFILE)[0] == "auto"

def test_06_scope_keep_beats_override():
    assert decide(F(rule="ip"), SCOPE, PROFILE, {"ip": "auto"}) == ("keep", "scope")

def test_07_override_beats_profile():
    f = F(rule="email", category="email", group="contact", value="a@b.c")
    assert decide(f, {"version": 1}, PROFILE, {"email": "auto"}) == ("auto", "override")

def test_08_profile_beats_default():
    f = F(rule="email", category="email", group="contact", value="a@b.c")
    assert decide(f, {"version": 1}, PROFILE) == ("ask", "profile")

def test_09_default_when_nothing_matches():
    f = F(group="paths", category="path", value="/x")
    assert decide(f, {"version": 1}, PROFILE, default="highlight") == ("highlight", "default")

def test_10_cidr_miss_falls_through():
    f = F(value="10.0.0.5")
    assert decide(f, SCOPE, PROFILE) == ("ask", "profile")

def test_11_specific_keep_beats_generic_pseudonymize():
    f = F(category="domain", group="network", value="dvwa.lab")
    assert decide(f, SCOPE, PROFILE) == ("keep", "scope")   # {category,value} beats {category}

def test_12_generic_pseudonymize_for_other_domain():
    f = F(category="domain", group="network", value="client.com")
    assert decide(f, SCOPE, PROFILE) == ("pseudonymize", "scope")

def test_13_tie_picks_stricter():
    s = {"version": 1, "keep": [{"term": "Acme Corp"}], "pseudonymize": [{"term": "acme corp"}]}
    assert decide(F(category="name", value="Acme Corp"), s, PROFILE)[0] == "pseudonymize"

def test_14_term_case_insensitive():
    assert decide(F(category="name", value="ACME CORP"), SCOPE, PROFILE)[0] == "pseudonymize"

# overlaps
def test_15_overlap_higher_precedence_wins():
    a = F(rule="a", value="Acme Corp", category="name", start=0, end=9)       # scope level
    b = F(rule="b", value="Acme", category="word", group="x", start=0, end=4)  # default
    out = resolve([b, a], SCOPE, PROFILE)
    assert [d[0].rule for d in out] == ["a"]

def test_16_overlap_same_level_longest_wins():
    a = F(rule="a", group="contact", category="email", value="a@b.c", start=0, end=5)
    b = F(rule="b", group="contact", category="email", value="a@b.com", start=0, end=7)
    out = resolve([a, b], {"version": 1}, PROFILE)
    assert [d[0].rule for d in out] == ["b"]

def test_17_overlap_tie_earlier_rule_wins():
    a = F(rule="a", group="contact", category="email", value="x", start=0, end=5, order=1)
    b = F(rule="b", group="contact", category="email", value="y", start=2, end=7, order=0)
    out = resolve([a, b], {"version": 1}, PROFILE)
    assert [d[0].rule for d in out] == ["b"]

def test_18_nonoverlapping_both_kept_sorted():
    a = F(rule="a", start=10, end=12, value="x")
    b = F(rule="b", start=0, end=3, value="y")
    assert [d[0].rule for d in resolve([a, b], {"version": 1}, PROFILE)] == ["b", "a"]
