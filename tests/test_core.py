"""Run: python tests/test_core.py   (uses tests/cases.json, shared with the JS test)"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
sys.path.insert(0, str(ROOT / 'tools'))
from agent.scrubber_core import load_rules, redact  # noqa: E402
from tools.build_rules import render  # noqa: E402

rules = load_rules()
cases = json.loads((Path(__file__).parent / 'cases.json').read_text(encoding='utf-8'))
for c in cases:
    out, _ = redact(c['in'], rules, c.get('terms', []), c.get('ips', False), c.get('disabled', []))
    assert out == c['out'], f"PY: {c['in']!r} -> {out!r} (expected {c['out']!r})"
assert (ROOT / 'rules.js').read_text(encoding='utf-8') == render(), 'rules.js is stale: run python tools/build_rules.py'
GROUPS = {'secrets', 'identity', 'paths', 'vcs', 'contact', 'id-numbers', 'network'}
TIERS = {'high', 'medium', 'low'}
for r in json.loads((ROOT / 'rules.json').read_text(encoding='utf-8'))['rules']:
    assert r.get('category'), f"{r['id']}: missing category"
    assert r.get('group') in GROUPS, f"{r['id']}: bad group"
    assert r.get('tier') in TIERS, f"{r['id']}: bad tier"
    assert r.get('locked') == (r['tier'] == 'high'), f"{r['id']}: locked must equal (tier == high)"
print(f'PY: {len(cases)} cases passed, rules.js in sync, rule metadata ok')
