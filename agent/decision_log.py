"""Local decision log (DESIGN v0.3 section 5, v0.4 section 13.5).

Records what the policy offered and what happened to it -- never the text itself.
JSON Lines file, size-capped (oldest entries dropped first), user-deletable.
"""
import json
import time
from pathlib import Path

from scrubber_core import CONFIG_PATH

LOG_PATH = CONFIG_PATH.parent / 'decisions.log'
MAX_BYTES = 512 * 1024          # cap; see _trim()
CHOICES = {'accepted', 'skipped', 'undone'}


class DecisionLog:
    """append-only JSONL log. No `value`/text field exists anywhere in this class,
    so there is no field to accidentally populate with sensitive content."""

    def __init__(self, path=LOG_PATH, max_bytes=MAX_BYTES):
        self.path = Path(path)
        self.max_bytes = max_bytes

    def log(self, rule, tier, action_offered, choice, ms_to_decide=None, site_category=None):
        if choice not in CHOICES:
            raise ValueError(f'choice must be one of {sorted(CHOICES)}')
        entry = {'ts': time.time(), 'rule': rule, 'tier': tier, 'action_offered': action_offered,
                  'choice': choice, 'ms_to_decide': ms_to_decide, 'site_category': site_category}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry) + '\n')
        self._trim()

    def log_result(self, result, site_category=None, ms_to_decide=None):
        """Log every reported finding from a process() Result in one call.
        'ask' not yet accepted -> skipped; everything else that was applied -> accepted;
        a highlighted/kept finding that was never acted on is not a decision, so it is not logged."""
        for f in result.findings:
            if f['action'] in ('highlight', 'keep', 'off'):
                continue
            choice = 'accepted' if f['applied'] else 'skipped'
            self.log(f['rule'], f['tier'], f['action'], choice, ms_to_decide, site_category)

    def read(self, limit=None):
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding='utf-8').splitlines()
        if limit:
            lines = lines[-limit:]
        return [json.loads(line) for line in lines if line]

    def clear(self):
        if self.path.exists():
            self.path.unlink()

    def _trim(self):
        """Keep the log under max_bytes by dropping the oldest whole lines."""
        if not self.path.exists() or self.path.stat().st_size <= self.max_bytes:
            return
        lines = self.path.read_text(encoding='utf-8').splitlines()
        while lines and sum(len(x) + 1 for x in lines) > self.max_bytes:
            lines.pop(0)
        self.path.write_text('\n'.join(lines) + ('\n' if lines else ''), encoding='utf-8')
