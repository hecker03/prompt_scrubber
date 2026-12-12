import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from agent.policy import resolve  # noqa: E402
from agent.scrubber_core import apply_resolved, detect, load_rules, redact  # noqa: E402

RULES = load_rules()
CASES = json.loads((Path(__file__).parent / 'cases.json').read_text(encoding='utf-8'))


def run(text, terms=(), ips=False, disabled=()):
    f = detect(text, RULES, terms, ips, disabled)
    return f, apply_resolved(text, resolve(f, {}, {}, default='auto'))


def test_detect_matches_redact_on_all_cases():
    for c in CASES:
        args = (c.get('terms', []), c.get('ips', False), c.get('disabled', []))
        _, out = run(c['in'], *args)
        assert out == redact(c['in'], RULES, *args)[0] == c['out'], c['in']


def test_spans_and_value_consistent():
    for c in CASES:
        for f in detect(c['in'], RULES, c.get('terms', []), c.get('ips', False), c.get('disabled', [])):
            assert c['in'][f.start:f.end] == f.value and f.start < f.end


def test_detect_does_not_change_text():
    t = 'ssh bob@10.0.0.5'
    detect(t, RULES)
    assert t == 'ssh bob@10.0.0.5'


def test_metadata_on_findings():
    f = detect('key AKIAIOSFODNN7EXAMPLE', RULES)
    aws = [x for x in f if x.rule == 'aws'][0]
    assert (aws.category, aws.group, aws.tier, aws.locked) == ('aws_key', 'secrets', 'high', True)
    assert aws.replacement == '[AWS_KEY]'


def test_partial_rule_keeps_template():
    f = detect('git clone https://alice:pw@host/x', RULES)
    u = [x for x in f if x.rule == 'urlcred'][0]
    assert u.replacement == 'https://[CRED]@' and u.value == 'https://alice:pw@'
    f = detect('ssh bob@10.0.0.5', RULES)
    assert [x for x in f if x.rule == 'userip'][0].replacement == 'user@10.0.0.5'


def test_terms_come_after_rules_and_use_name_category():
    f = detect('hi Alice', RULES, ['alice'])
    t = [x for x in f if x.rule == 'term'][0]
    assert t.category == 'name' and t.order >= len(RULES) and t.replacement == '[NAME]'


def test_longer_term_wins_overlap_regardless_of_term_order():
    _, out = run('Hello Alice Doe', terms=['alice', 'Alice Doe'])
    assert out == 'Hello [NAME]'


def test_ip_rule_only_when_enabled():
    assert not [x for x in detect('ping 192.168.1.5', RULES) if x.rule == 'ip']
    f = [x for x in detect('ping 192.168.1.5', RULES, ips=True) if x.rule == 'ip']
    assert f and f[0].category == 'ip' and f[0].group == 'network'


def test_disabled_rule_skipped():
    assert not [x for x in detect('a@b.com', RULES, disabled=['email']) if x.rule == 'email']
