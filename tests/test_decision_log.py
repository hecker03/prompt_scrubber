import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from decision_log import DecisionLog  # noqa: E402
from policy import Policy  # noqa: E402
from scrubber_core import process  # noqa: E402

AWS = 'AKIAIOSFODNN7EXAMPLE'
MIN = {'secrets': 'auto', 'contact': 'ask'}


def test_log_appends_and_reads(tmp_path):
    log = DecisionLog(tmp_path / 'd.log')
    log.log('aws', 'high', 'auto', 'accepted')
    log.log('email', 'medium', 'ask', 'skipped', ms_to_decide=1200, site_category='chat_app')
    entries = log.read()
    assert len(entries) == 2
    assert entries[1]['rule'] == 'email' and entries[1]['site_category'] == 'chat_app'
    assert 'ts' in entries[0] and entries[0]['choice'] == 'accepted'


def test_no_text_field_exists_anywhere():
    log = DecisionLog.__init__
    assert 'value' not in log.__code__.co_varnames and 'text' not in log.__code__.co_varnames


def test_invalid_choice_rejected(tmp_path):
    log = DecisionLog(tmp_path / 'd.log')
    with pytest.raises(ValueError):
        log.log('aws', 'high', 'auto', 'maybe')


def test_clear_deletes_the_file(tmp_path):
    log = DecisionLog(tmp_path / 'd.log')
    log.log('aws', 'high', 'auto', 'accepted')
    assert log.path.exists()
    log.clear()
    assert not log.path.exists() and log.read() == []


def test_size_cap_drops_oldest_first(tmp_path):
    log = DecisionLog(tmp_path / 'd.log', max_bytes=400)
    for i in range(50):
        log.log('email', 'medium', 'ask', 'skipped', site_category=f'site-{i}')
    assert log.path.stat().st_size <= 400
    entries = log.read()
    assert entries[-1]['site_category'] == 'site-49'   # newest survives
    assert entries[0]['site_category'] != 'site-0'      # oldest was trimmed


def test_log_result_skips_unactioned_and_logs_the_rest(tmp_path):
    log = DecisionLog(tmp_path / 'd.log')
    p = Policy(profile=MIN)
    r = process(f'{AWS} bob@example.com', p, mode='apply')
    log.log_result(r, site_category='test')
    entries = log.read()
    assert {e['rule']: e['choice'] for e in entries} == {'aws': 'accepted', 'email': 'skipped'}


def test_log_result_contains_no_raw_values(tmp_path):
    log = DecisionLog(tmp_path / 'd.log')
    p = Policy(profile=MIN)
    r = process(f'{AWS} bob@example.com', p, mode='apply')
    log.log_result(r)
    raw = log.path.read_text(encoding='utf-8')
    assert AWS not in raw and 'bob@example.com' not in raw
