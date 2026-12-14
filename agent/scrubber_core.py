"""Core redaction logic shared with the browser extension via ../rules.json."""
import copy
import getpass
import json
import os
import re
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

import regex as _safe_re  # timeout-capable engine, used only for user-supplied patterns

from policy import Finding, resolve, validate_scope

RUNTIME_TIMEOUT = 0.05  # seconds per match attempt on a custom rule, at detection time

RULES_PATH = Path(__file__).resolve().parent.parent / 'rules.json'
CONFIG_PATH = Path.home() / '.prompt-scrubber' / 'config.json'
DEFAULT_CONFIG = {
    'terms': [], 'ips': False, 'disabled': [], 'auto_learn': True,
    'hotkey': '<ctrl>+<alt>+s', 'pause_hotkey': '<ctrl>+<alt>+p',
}
# Words too generic to treat as "your name" when auto-learning.
IGNORE = {'user', 'root', 'admin', 'administrator', 'guest', 'default', 'ubuntu',
          'test', 'none', 'system', 'localhost', 'home', 'pi', 'kali'}


def _conv(rep):
    """JS-style $1 -> Python \\g<1>."""
    return re.sub(r'\$(\d)', r'\\g<\1>', rep)


class _TimeoutPattern:
    """finditer() that gives up on one match attempt after RUNTIME_TIMEOUT instead of hanging.
    Used only for custom (user-supplied) rules; shipped rules use plain re (trusted, fixed)."""

    def __init__(self, pattern, flags, timeout=RUNTIME_TIMEOUT):
        self._rx = _safe_re.compile(pattern, flags)
        self._timeout = timeout

    def finditer(self, text):
        pos, n = 0, len(text)
        while pos <= n:
            try:
                m = self._rx.search(text, pos, timeout=self._timeout)
            except TimeoutError:
                return  # pattern too slow on this input; skip the rest rather than hang
            if m is None:
                return
            yield m
            pos = m.end() + 1 if m.end() == m.start() else m.end()


def compile_rule(r, untrusted=False):
    """rules.json / user_rules.json entry -> compiled rule dict.
    untrusted=True (custom rules only) compiles with a per-match timeout (see _TimeoutPattern)."""
    flags = re.ASCII | (re.I if 'i' in r.get('flags', '') else 0)
    rep = _conv(r['replace'])
    compiled = _TimeoutPattern(r['pattern'], flags) if untrusted else re.compile(r['pattern'], flags)
    return {'id': r['id'], 're': compiled, 'rep': rep,
            'default': r.get('default', True),
            'category': r.get('category', r['id']), 'group': r.get('group', 'identity'),
            'tier': r.get('tier', 'low'), 'locked': r.get('locked', False),
            'partial': '\\g<' in rep}


def load_rules(path=RULES_PATH):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    return [compile_rule(r) for r in data['rules']]


def redact(text, rules, terms=(), ips=False, disabled=()):
    """Return (redacted_text, number_of_replacements)."""
    n = 0
    active = [(r['re'], r['rep']) for r in rules
              if r['id'] not in disabled and (r['default'] or (r['id'] == 'ip' and ips))]
    for t in terms:
        t = t.strip()
        if t:
            active.append((re.compile(r'(?<!\w)' + re.escape(t) + r'(?!\w)', re.I | re.ASCII), '[NAME]'))
    for rx, rep in active:
        text, k = rx.subn(rep, text)
        n += k
    return text, n


def detect(text, rules, terms=(), ips=False, disabled=()):
    """Find sensitive spans without changing the text. Returns [Finding], possibly overlapping.
    A finding covers the full regex match; `replacement` is that rule's expanded template.
    Own terms come after shipped rules (order), as category 'name'."""
    found = []
    for order, r in enumerate(rules):
        if r['id'] in disabled or not (r['default'] or (r['id'] == 'ip' and ips)):
            continue
        for m in r['re'].finditer(text):
            if m.end() == m.start():
                continue
            found.append(Finding(rule=r['id'], category=r['category'], group=r['group'],
                                 tier=r['tier'], value=m.group(0), start=m.start(), end=m.end(),
                                 locked=r['locked'], order=order, replacement=m.expand(r['rep'])))
    base = len(rules)
    for i, t in enumerate(x.strip() for x in terms):
        if not t:
            continue
        rx = re.compile(r'(?<!\w)' + re.escape(t) + r'(?!\w)', re.I | re.ASCII)
        for m in rx.finditer(text):
            found.append(Finding(rule='term', category='name', group='identity', tier='low',
                                 value=m.group(0), start=m.start(), end=m.end(),
                                 locked=False, order=base + i, replacement='[NAME]'))
    return found


def apply_resolved(text, resolved, actions=('auto', 'remove', 'pseudonymize')):
    """Replace spans of resolved findings [(finding, action, level)] whose action is in `actions`."""
    for f, action, _ in sorted(resolved, key=lambda d: d[0].start, reverse=True):
        if action in actions:
            text = text[:f.start] + f.replacement + text[f.end:]
    return text


class Session:
    """Memory-only vault for pseudonyms: same value -> same placeholder within a session."""

    def __init__(self):
        self.forward, self.reverse, self.counts = {}, {}, {}

    def placeholder(self, category, value):
        key = (category, value.lower())
        if key not in self.forward:
            n = self.counts[category] = self.counts.get(category, 0) + 1
            ph = f'[{category.upper()}_{n}]'
            self.forward[key], self.reverse[ph] = ph, value
        return self.forward[key]

    def rehydrate(self, text):
        """Restore pseudonyms in LLM output. Opt-in, local only (DESIGN 8).
        Unknown placeholders (not from this session) are left untouched."""
        if not self.reverse:
            return text
        pat = re.compile('|'.join(re.escape(ph) for ph in self.reverse))
        return pat.sub(lambda m: self.reverse[m.group(0)], text)


@dataclass
class Result:
    scrubbed_text: str
    findings: list  # dicts: id, rule, category, group, tier, action, level, start, end, placeholder, applied (never the raw value)


_RULES = None


def process(text, policy, session=None, mode='preview', accept=(), rules=None):
    """detect -> policy -> act.
    mode 'preview': text unchanged, findings show what would happen.
    mode 'apply': auto / remove / pseudonymize are applied; 'ask' findings only if their id is in `accept`.
    highlight findings are reported, never changed; off and keep findings are not reported."""
    global _RULES
    if mode not in ('preview', 'apply'):
        raise ValueError("mode must be 'preview' or 'apply'")
    errs = validate_scope(policy.scope)
    if errs:
        raise ValueError('; '.join(errs))
    if rules is None:
        _RULES = _RULES or load_rules()
        rules = _RULES
    by_id = {r['id']: r for r in rules}
    session = session if session is not None else Session()
    if mode == 'preview':
        session = copy.deepcopy(session)
    accept = set(accept)

    found = detect(text, rules, policy.terms, policy.ips, policy.disabled)
    resolved = resolve(found, policy.scope, policy.profile, policy.overrides, policy.default)
    report, edits = [], []
    for f, action, level in resolved:
        if action in ('off', 'keep'):
            continue
        fid = len(report)
        partial = by_id.get(f.rule, {}).get('partial', False)
        if partial or action in ('auto', 'ask', 'highlight'):
            ph = f.replacement          # partial rules always use their own template
        elif action == 'remove':
            ph = '[REMOVED]'            # value is never stored
        else:
            ph = session.placeholder(f.category, f.value)
        apply_it = mode == 'apply' and (action in ('auto', 'remove', 'pseudonymize')
                                        or (action == 'ask' and fid in accept))
        if apply_it:
            edits.append((f.start, f.end, ph))
        report.append({'id': fid, 'rule': f.rule, 'category': f.category, 'group': f.group,
                       'tier': f.tier, 'action': action, 'level': level,
                       'start': f.start, 'end': f.end, 'placeholder': ph, 'applied': apply_it})
    for start, end, ph in reversed(edits):
        text = text[:start] + ph + text[end:]
    return Result(text, report)


def _git(key):
    try:
        out = subprocess.run(['git', 'config', '--global', key], capture_output=True, text=True, timeout=3)
        return out.stdout.strip()
    except Exception:
        return ''


def learn_terms():
    """OS username, hostname, home folder and git identity, so bare names get redacted too."""
    raw = set()
    for v in (getpass.getuser(), socket.gethostname(), Path.home().name,
              os.environ.get('USERNAME'), os.environ.get('COMPUTERNAME'), os.environ.get('USERDOMAIN')):
        if v:
            raw.add(v)
            raw.add(v.split('.')[0])
    name = _git('user.name')
    if name:
        raw.add(name)
        raw.update(w for w in re.split(r'\s+', name) if w)
    email = _git('user.email')
    if email and '@' in email:
        raw.add(email.split('@')[0])
    return sorted(t for t in raw if len(t) >= 3 and t.lower() not in IGNORE)


def load_config(path=CONFIG_PATH):
    cfg = dict(DEFAULT_CONFIG)
    p = Path(path)
    if p.exists():
        cfg.update(json.loads(p.read_text(encoding='utf-8')))
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(DEFAULT_CONFIG, indent=2), encoding='utf-8')
    return cfg
