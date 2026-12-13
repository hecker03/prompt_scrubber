import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from agent.profiles import PROFILES, build_policy, load_policy, load_profile_cfg, load_user_rules, validate_user_rules  # noqa: E402
from agent.scrubber_core import load_rules, process  # noqa: E402

AWS = 'AKIAIOSFODNN7EXAMPLE'
SCOPE = ROOT / 'agent' / 'scope.example.json'
SHIPPED = load_rules()
IDS = {r['id'] for r in SHIPPED}


def run(text, profile, **kw):
    return process(text, build_policy(profile, **kw), mode='apply')


def by_rule(r):
    return {f['rule']: f for f in r.findings}


def test_all_profiles_cover_every_group_and_build():
    for name, p in PROFILES.items():
        assert set(p['actions']) == {'secrets', 'identity', 'paths', 'vcs', 'contact', 'id-numbers', 'network'}, name
        build_policy(name)


def test_minimal_secret_auto_email_ask_identity_off():
    t = f'{AWS} bob@example.com /home/alice/x'
    r = run(t, 'minimal')
    f = by_rule(r)
    assert f['aws']['action'] == 'auto' and f['email']['action'] == 'ask' and 'homelinux' not in f
    assert AWS not in r.scrubbed_text and 'bob@example.com' in r.scrubbed_text


def test_developer_ignores_id_numbers():
    assert 'pan' not in by_rule(run('PAN ABCDE1234F', 'developer'))
    assert by_rule(run('PAN ABCDE1234F', 'minimal'))['pan']['action'] == 'ask'


def test_student_highlights_paths_without_changing():
    r = run('cd /home/alice/proj', 'student')
    assert by_rule(r)['homelinux']['action'] == 'highlight' and r.scrubbed_text == 'cd /home/alice/proj'


def test_pentester_uses_scope_and_detects_ips():
    scope = json.loads(SCOPE.read_text(encoding='utf-8'))
    r = process('scan 192.168.56.10 and 8.8.8.8', build_policy('pentester', scope=scope), mode='apply')
    ips = [f for f in r.findings if f['rule'] == 'ip']
    assert len(ips) == 1 and ips[0]['action'] == 'ask' and '192.168.56.10' in r.scrubbed_text


def test_sector_auto_redacts_contact_and_ids():
    r = run('bob@example.com PAN ABCDE1234F', 'sector')
    assert r.scrubbed_text == '[EMAIL] PAN [PAN]'


def test_own_terms_always_auto_even_under_minimal():
    r = process('hi Alice', build_policy('minimal', terms=['alice']), mode='apply')
    assert r.scrubbed_text == 'hi [NAME]'


def test_user_can_override_term_and_rule():
    p = build_policy('minimal', overrides={'term': 'ask', 'email': 'auto'}, terms=['alice'])
    r = process('Alice bob@example.com', p, mode='apply')
    assert r.scrubbed_text == 'Alice [EMAIL]'


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        build_policy('nope')


def write(tmp_path, name, data):
    (tmp_path / name).write_text(data if isinstance(data, str) else json.dumps(data), encoding='utf-8')


def test_profile_cfg_validation(tmp_path):
    f = tmp_path / 'profile.json'
    assert load_profile_cfg(f, IDS) == {'profile': 'minimal', 'overrides': {}}   # missing file
    f.write_text(json.dumps({'profile': 'student', 'overrides': {'email': 'auto'}}))
    assert load_profile_cfg(f, IDS)['profile'] == 'student'
    for bad in ({'profile': 'x'}, {'overrides': {'nope': 'auto'}}, {'overrides': {'email': 'remove'}}, {'zzz': 1}):
        f.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_profile_cfg(f, IDS)
    f.write_text('{bad')
    with pytest.raises(ValueError):
        load_profile_cfg(f, IDS)


GOOD = {'id': 'emp-id', 'group': 'id-numbers', 'tier': 'medium', 'pattern': r'\bEMP-\d{5}\b', 'replace': '[EMP_ID]'}


def test_user_rules_valid_compile_and_detect(tmp_path):
    write(tmp_path, 'user_rules.json', {'version': 1, 'rules': [GOOD]})
    custom = load_user_rules(tmp_path / 'user_rules.json', IDS)
    assert custom[0]['category'] == 'emp-id' and custom[0]['locked'] is False
    p = build_policy('sector')
    r = process('id EMP-12345', p, rules=SHIPPED + custom, mode='apply')
    assert r.scrubbed_text == 'id [EMP_ID]'


@pytest.mark.parametrize('patch,frag', [
    ({'id': 'email'}, 'collides'),
    ({'id': 'BAD ID'}, 'id must match'),
    ({'group': 'x'}, 'group'),
    ({'tier': 'x'}, 'tier'),
    ({'pattern': '('}, 'bad pattern'),
    ({'pattern': 'a*'}, 'empty'),
    ({'pattern': 'a' * 301}, 'max'),
    ({'replace': '$2'}, 'missing group'),
])
def test_user_rule_rejections(patch, frag):
    errs = validate_user_rules([{**GOOD, **patch}], IDS)
    assert any(frag in e for e in errs), errs


def test_duplicate_user_rule_ids():
    assert any('duplicate' in e for e in validate_user_rules([GOOD, GOOD], IDS))


def test_high_tier_user_rule_is_locked(tmp_path):
    write(tmp_path, 'user_rules.json', {'rules': [{**GOOD, 'tier': 'high', 'group': 'secrets'}]})
    assert load_user_rules(tmp_path / 'user_rules.json', IDS)[0]['locked'] is True


def test_load_policy_end_to_end(tmp_path):
    write(tmp_path, 'config.json', {'terms': ['alice'], 'auto_learn': False, 'ips': False, 'disabled': ['phone']})
    write(tmp_path, 'profile.json', {'profile': 'minimal', 'overrides': {'email': 'auto'}})
    write(tmp_path, 'user_rules.json', {'rules': [GOOD]})
    policy, rules = load_policy(tmp_path, scope_path=SCOPE)
    t = 'alice bob@example.com EMP-12345 call 9876543210'
    out = process(t, policy, rules=rules, mode='apply').scrubbed_text
    assert out == '[NAME] [EMAIL] EMP-12345 call 9876543210'   # emp-id (id-numbers) asks under minimal; phone disabled
