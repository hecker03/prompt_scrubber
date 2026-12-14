"""Step 10: scrubber_agent.py wired to the new policy engine (not the old redact())."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from decision_log import DecisionLog  # noqa: E402
from scrubber_agent import build, scrub  # noqa: E402
from scrubber_core import Session  # noqa: E402

AWS = 'AKIAIOSFODNN7EXAMPLE'


def cfg_dir(tmp_path, **files):
    import json
    for name, data in files.items():
        (tmp_path / name).write_text(json.dumps(data), encoding='utf-8')
    return tmp_path


def test_default_profile_minimal_auto_secrets_ask_contact(tmp_path, monkeypatch):
    monkeypatch.setattr('profiles.CONFIG_PATH', tmp_path / 'config.json')
    policy, rules = build(None, None)
    out, n, pending = scrub(f'{AWS} bob@example.com', policy, rules, Session(), DecisionLog(tmp_path / 'd.log'))
    assert AWS not in out and n == 1 and pending == 1 and 'bob@example.com' in out


def test_cli_profile_overrides_profile_json(tmp_path, monkeypatch):
    monkeypatch.setattr('profiles.CONFIG_PATH', tmp_path / 'config.json')
    cfg_dir(tmp_path, **{'profile.json': {'profile': 'minimal', 'overrides': {}}})
    policy, rules = build('sector', None)
    out, n, pending = scrub('PAN ABCDE1234F', policy, rules, Session(), DecisionLog(tmp_path / 'd.log'))
    assert out == 'PAN [PAN]' and n == 1 and pending == 0


def test_scope_path_applies(tmp_path, monkeypatch):
    monkeypatch.setattr('profiles.CONFIG_PATH', tmp_path / 'config.json')
    scope = tmp_path / 'scope.json'
    scope.write_text((ROOT / 'agent' / 'scope.example.json').read_text(encoding='utf-8'), encoding='utf-8')
    policy, rules = build('pentester', str(scope))
    out, n, pending = scrub('scan 192.168.56.10', policy, rules, Session(), DecisionLog(tmp_path / 'd.log'))
    assert '192.168.56.10' in out   # in-scope host is kept, not redacted


def test_each_scrub_call_logs_decisions(tmp_path, monkeypatch):
    monkeypatch.setattr('profiles.CONFIG_PATH', tmp_path / 'config.json')
    policy, rules = build(None, None)
    log = DecisionLog(tmp_path / 'd.log')
    scrub(f'{AWS} bob@example.com', policy, rules, Session(), log)
    entries = log.read()
    assert {e['rule']: e['choice'] for e in entries} == {'aws': 'accepted', 'email': 'skipped'}


def test_invalid_cli_profile_rejected(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setattr('profiles.CONFIG_PATH', tmp_path / 'config.json')
    with pytest.raises(SystemExit):
        build('nope', None)
