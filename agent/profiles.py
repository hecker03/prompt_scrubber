"""Profiles and config loaders (DESIGN v0.3 sections 3.3, 3.4, 7).

Files in ~/.prompt-scrubber/: config.json (terms, ips, disabled, auto_learn),
profile.json (chosen profile + per-rule overrides), user_rules.json (custom rules).
"""
import json
import re
from pathlib import Path

import regex as _safe_re

from policy import Policy, validate_scope
from scrubber_core import CONFIG_PATH, compile_rule, learn_terms, load_config, load_rules

VALIDATE_TIMEOUT = 0.5   # seconds allowed per adversarial probe at save time
_REDOS_PROBES = ('a' * 40 + '!', '(' * 20 + ')' * 20 + '!', 'a' * 5000, '<' * 2000 + '>' * 2000)

GROUPS = {'secrets', 'identity', 'paths', 'vcs', 'contact', 'id-numbers', 'network'}
TIERS = {'high', 'medium', 'low'}
USER_ACTIONS = {'auto', 'ask', 'highlight', 'off'}
MAX_PATTERN, MAX_REPLACE, MAX_RULES = 300, 100, 100


def _p(secrets='auto', contact='ask', ids='ask', identity='off', paths='off', vcs='off', network='off'):
    return {'secrets': secrets, 'contact': contact, 'id-numbers': ids,
            'identity': identity, 'paths': paths, 'vcs': vcs, 'network': network}


PROFILES = {
    'minimal': {'actions': _p(), 'ips': False, 'default': 'ask'},
    'developer': {'actions': _p(ids='off'), 'ips': False, 'default': 'ask'},
    'student': {'actions': _p(identity='highlight', paths='highlight', vcs='highlight'),
                'ips': False, 'default': 'ask'},
    # scope-driven: scope keep / pseudonymize / always_remove decide; unscoped items ask
    'pentester': {'actions': _p(identity='ask', paths='ask', vcs='ask', network='ask'),
                  'ips': True, 'default': 'ask'},
    'sector': {'actions': _p(contact='auto', ids='auto', identity='highlight', paths='highlight', vcs='highlight'),
               'ips': False, 'default': 'ask'},
}


def build_policy(profile='minimal', overrides=None, scope=None, terms=(), disabled=(), ips=False):
    if profile not in PROFILES:
        raise ValueError(f'unknown profile: {profile}')
    p = PROFILES[profile]
    # Terms the user listed (or auto-learned) are an explicit request: auto unless overridden.
    ov = {'term': 'auto', **(overrides or {})}
    return Policy(profile=dict(p['actions']), overrides=ov, scope=scope or {'version': 1},
                  default=p['default'], terms=tuple(terms), ips=bool(ips or p['ips']),
                  disabled=tuple(disabled))


def load_profile_cfg(path, rule_ids):
    """profile.json -> {'profile': str, 'overrides': {rule_id: action}}; missing file -> minimal."""
    path = Path(path)
    if not path.exists():
        return {'profile': 'minimal', 'overrides': {}}
    try:
        cfg = json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as e:
        raise ValueError(f'profile.json: invalid JSON ({e})')
    errors = []
    name = cfg.get('profile', 'minimal')
    if name not in PROFILES:
        errors.append(f'unknown profile: {name}')
    ov = cfg.get('overrides', {})
    for rid, action in ov.items():
        if rid != 'term' and rid not in rule_ids:
            errors.append(f'overrides: unknown rule {rid}')
        if action not in USER_ACTIONS:
            errors.append(f'overrides.{rid}: action must be one of {sorted(USER_ACTIONS)}')
    for k in set(cfg) - {'profile', 'overrides'}:
        errors.append(f'unknown key: {k}')
    if errors:
        raise ValueError('profile.json: ' + '; '.join(errors))
    return {'profile': name, 'overrides': dict(ov)}


def validate_user_rules(raw, shipped_ids):
    """Structural checks before saving custom rules. (Timeout/ReDoS testing is added in step 6.)"""
    errors, seen = [], set()
    if len(raw) > MAX_RULES:
        errors.append(f'too many rules (max {MAX_RULES})')
    for i, r in enumerate(raw):
        tag = f'rules[{i}]'
        rid = r.get('id', '')
        if not re.fullmatch(r'[a-z0-9_-]{1,40}', str(rid)):
            errors.append(f'{tag}: id must match [a-z0-9_-]{{1,40}}')
        elif rid in shipped_ids or rid == 'term':
            errors.append(f'{tag}: id {rid} collides with a shipped rule')
        elif rid in seen:
            errors.append(f'{tag}: duplicate id {rid}')
        seen.add(rid)
        if r.get('group') not in GROUPS:
            errors.append(f'{tag}: group must be one of {sorted(GROUPS)}')
        if r.get('tier') not in TIERS:
            errors.append(f'{tag}: tier must be one of {sorted(TIERS)}')
        pat, rep = r.get('pattern'), r.get('replace')
        if not isinstance(pat, str) or not pat or len(pat) > MAX_PATTERN:
            errors.append(f'{tag}: pattern required, max {MAX_PATTERN} chars')
            continue
        if not isinstance(rep, str) or len(rep) > MAX_REPLACE:
            errors.append(f'{tag}: replace required, max {MAX_REPLACE} chars')
            continue
        try:
            rx = re.compile(pat, re.ASCII | (re.I if 'i' in r.get('flags', '') else 0))
        except re.error as e:
            errors.append(f'{tag}: bad pattern ({e})')
            continue
        if rx.search(''):
            errors.append(f'{tag}: pattern matches empty text')
        if any(int(n) > rx.groups for n in re.findall(r'\$(\d)', rep)):
            errors.append(f'{tag}: replace refers to a missing group')
            continue
        # ReDoS probe: run the pattern (timeout-capable engine) against adversarial inputs.
        # A pattern that can't finish any of these quickly is rejected outright, not just
        # throttled, because a slow validation probe implies a slow production pattern too.
        safe_flags = _safe_re.ASCII | (_safe_re.I if 'i' in r.get('flags', '') else 0)
        try:
            safe_rx = _safe_re.compile(pat, safe_flags)
        except _safe_re.error as e:
            errors.append(f'{tag}: bad pattern for safe engine ({e})')
            continue
        for probe in _REDOS_PROBES:
            try:
                safe_rx.search(probe, timeout=VALIDATE_TIMEOUT)
            except TimeoutError:
                errors.append(f'{tag}: pattern too slow (possible ReDoS) on a {len(probe)}-char test input')
                break
    return errors


def load_user_rules(path, shipped_ids):
    path = Path(path)
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding='utf-8')).get('rules', [])
    except json.JSONDecodeError as e:
        raise ValueError(f'user_rules.json: invalid JSON ({e})')
    errors = validate_user_rules(raw, shipped_ids)
    if errors:
        raise ValueError('user_rules.json: ' + '; '.join(errors))
    out = []
    for r in raw:
        r = dict(r)
        r.setdefault('category', r['id'])
        r['locked'] = r['tier'] == 'high'
        out.append(compile_rule(r, untrusted=True))
    return out


def load_policy(config_dir=None, scope_path=None, shipped=None):
    """Read all user files and return (policy, rules); pass rules=rules to process()."""
    d = Path(config_dir) if config_dir else CONFIG_PATH.parent
    shipped = shipped or load_rules()
    custom = load_user_rules(d / 'user_rules.json', {r['id'] for r in shipped})
    rules = shipped + custom
    pcfg = load_profile_cfg(d / 'profile.json', {r['id'] for r in rules})
    cfg = load_config(d / 'config.json')
    scope = {'version': 1}
    if scope_path:
        scope = json.loads(Path(scope_path).read_text(encoding='utf-8'))
        errs = validate_scope(scope)
        if errs:
            raise ValueError('scope: ' + '; '.join(errs))
    terms = list(cfg.get('terms', []))
    if cfg.get('auto_learn', True):
        terms += learn_terms()
    policy = build_policy(pcfg['profile'], pcfg['overrides'], scope, terms,
                          cfg.get('disabled', []), cfg.get('ips', False))
    return policy, rules
