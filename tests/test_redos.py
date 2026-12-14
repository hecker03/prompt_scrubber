"""ReDoS protection (design 7): validate_user_rules rejects catastrophic patterns;
detect() bounds a custom rule's runtime even if a bad pattern slips through."""
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'agent'))
from profiles import validate_user_rules  # noqa: E402
from scrubber_core import compile_rule, detect, load_rules  # noqa: E402

SHIPPED = load_rules()
IDS = {r['id'] for r in SHIPPED}
EVIL = {'id': 'evil', 'group': 'identity', 'tier': 'low', 'pattern': r'^(a|a)*$', 'replace': '[X]'}
FINE = {'id': 'emp-id', 'group': 'id-numbers', 'tier': 'medium', 'pattern': r'\bEMP-\d{5}\b', 'replace': '[EMP_ID]'}


@pytest.mark.parametrize('pattern', [
    r'^(a|a)*$',
    r'(a|aa)+b',
])
def test_catastrophic_patterns_rejected(pattern):
    errs = validate_user_rules([{**EVIL, 'pattern': pattern}], IDS)
    assert any('too slow' in e for e in errs), errs


def test_benign_pattern_passes():
    assert validate_user_rules([FINE], IDS) == []


def test_runtime_timeout_bounds_a_bad_pattern_even_if_unvalidated():
    # Simulates a pattern that slipped past validation: detect() must not hang.
    bad_rule = compile_rule(EVIL, untrusted=True)
    text = 'a' * 60 + '!'
    start = time.monotonic()
    found = detect(text, [bad_rule])
    elapsed = time.monotonic() - start
    assert elapsed < 2.0, f'took {elapsed:.2f}s; timeout did not bound the match attempt'
    assert found == []  # no full match on this input, and no hang either


def test_shipped_rules_are_not_timeout_wrapped():
    # Shipped rules are trusted and compiled with plain re (no per-match timeout overhead).
    import re
    assert isinstance(SHIPPED[0]['re'], re.Pattern)
