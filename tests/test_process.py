import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from agent.policy import Policy  # noqa: E402
from agent.scrubber_core import Session, process  # noqa: E402

CASES = json.loads((Path(__file__).parent / 'cases.json').read_text(encoding='utf-8'))
AWS = 'AKIAIOSFODNN7EXAMPLE'
MIN = {'secrets': 'auto', 'contact': 'ask', 'id-numbers': 'ask'}
SCOPE = json.loads((ROOT / 'agent' / 'scope.example.json').read_text(encoding='utf-8'))


def test_v12_behaviour_with_default_auto():
    for c in CASES:
        p = Policy(default='auto', terms=tuple(c.get('terms', [])), ips=c.get('ips', False),
                   disabled=tuple(c.get('disabled', [])))
        assert process(c['in'], p, mode='apply').scrubbed_text == c['out'], c['in']


def test_auto_applied_ask_left_then_accepted():
    t = f'key {AWS} mail bob@example.com'
    r = process(t, Policy(profile=MIN), mode='apply')
    assert AWS not in r.scrubbed_text and 'bob@example.com' in r.scrubbed_text
    ask = [f for f in r.findings if f['action'] == 'ask']
    assert len(ask) == 1 and not ask[0]['applied']
    r2 = process(t, Policy(profile=MIN), mode='apply', accept=[ask[0]['id']])
    assert 'bob@example.com' not in r2.scrubbed_text and '[EMAIL]' in r2.scrubbed_text


def test_preview_changes_nothing():
    t = f'key {AWS}'
    r = process(t, Policy(profile=MIN), mode='preview')
    assert r.scrubbed_text == t and r.findings[0]['action'] == 'auto' and not r.findings[0]['applied']


def test_findings_never_contain_raw_values():
    t = f'key {AWS} mail bob@example.com'
    r = process(t, Policy(profile=MIN), mode='apply')
    blob = json.dumps(r.findings)
    assert AWS not in blob and 'bob@example.com' not in blob


def test_scope_keep_and_pseudonymize_with_session():
    p = Policy(profile={'network': 'auto'}, scope=SCOPE, ips=True, terms=('Acme Corp', 'Beta Inc'), default='off')
    s = Session()
    r = process('ping 192.168.56.10 and 8.8.8.8. Acme Corp, acme corp, Beta Inc', p, s, mode='apply')
    assert '192.168.56.10' in r.scrubbed_text and '[IP]' in r.scrubbed_text
    assert r.scrubbed_text.count('[NAME_1]') == 2   # Acme Corp (scope pseudonymize), case-insensitive
    assert 'Beta Inc' in r.scrubbed_text            # default off
    assert s.reverse['[NAME_1]'] == 'Acme Corp'


def test_always_remove_not_stored():
    key = '-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----'
    s = Session()
    r = process(f'x {key}', Policy(scope=SCOPE), s, mode='apply')
    assert r.scrubbed_text == 'x [REMOVED]' and not s.reverse and not s.forward


def test_locked_floor_ask_even_if_off():
    r = process(f'k {AWS}', Policy(overrides={'aws': 'off'}), mode='apply')
    f = r.findings[0]
    assert f['action'] == 'ask' and f['level'] == 'locked' and AWS in r.scrubbed_text


def test_partial_rule_keeps_own_template_under_pseudonymize():
    scope = {'version': 1, 'pseudonymize': [{'category': 'url_credential'}]}
    r = process('https://alice:pw@host/x', Policy(scope=scope), mode='apply')
    assert r.scrubbed_text == 'https://[CRED]@host/x'


def test_highlight_reported_off_not_reported():
    p = Policy(profile={'contact': 'highlight', 'id-numbers': 'off'})
    r = process('bob@example.com PAN ABCDE1234F', p, mode='apply')
    assert [f['rule'] for f in r.findings] == ['email'] and not r.findings[0]['applied']
    assert 'bob@example.com' in r.scrubbed_text


def test_invalid_scope_and_mode_rejected():
    with pytest.raises(ValueError):
        process('x', Policy(scope={'version': 9}))
    with pytest.raises(ValueError):
        process('x', Policy(), mode='nope')


def test_rehydrate_restores_pseudonyms_only():
    scope = {'version': 1, 'pseudonymize': [{'category': 'ip'}, {'category': 'name'}]}
    p = Policy(scope=scope, overrides={'term': 'pseudonymize'}, terms=('Acme Corp',),
               ips=True, default='off')
    s = Session()
    text = 'ping 8.8.8.8 re: Acme Corp'
    out = process(text, p, s, mode='apply').scrubbed_text
    assert out == 'ping [IP_1] re: [NAME_1]'
    reply = f'Checked {out} and also mention [NOT_OURS] and [IP_1] again.'
    assert s.rehydrate(reply) == 'Checked ping 8.8.8.8 re: Acme Corp and also mention [NOT_OURS] and 8.8.8.8 again.'


def test_rehydrate_no_session_activity_is_noop():
    s = Session()
    assert s.rehydrate('nothing to restore here') == 'nothing to restore here'


def test_rehydrate_never_restores_removed_values():
    key = '-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----'
    s = Session()
    process(f'x {key}', Policy(scope=SCOPE), s, mode='apply')
    assert s.rehydrate('text with [REMOVED] in it') == 'text with [REMOVED] in it'
