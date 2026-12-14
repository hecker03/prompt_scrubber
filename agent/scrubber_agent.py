#!/usr/bin/env python3
"""Prompt Scrubber desktop agent: scrubs clipboard text system-wide
(terminals, VS Code, desktop AI apps, any browser).

  python scrubber_agent.py               hotkey mode: copy text, press Ctrl+Alt+S, paste
  python scrubber_agent.py --watch       auto mode: scrub everything you copy (Ctrl+Alt+P pauses)
  python scrubber_agent.py --stdin       filter: Get-Clipboard | python scrubber_agent.py --stdin
  python scrubber_agent.py --text "..."  scrub one string
  python scrubber_agent.py --show-terms  list the names auto-learned from this machine
  python scrubber_agent.py --profile pentester --scope engagement.json   use a profile/scope

Uses the scope-aware policy engine (policy.py / profiles.py / scrubber_core.process):
'auto' and 'remove' items are redacted; 'ask' items are left as-is (no UI channel here
to ask interactively yet) but still logged, so you see what needed a decision via
--show-pending. Pseudonyms are consistent and restorable for the life of one run
(--watch/hotkey mode keeps one Session; --stdin and --text each start a fresh one).
"""
import argparse
import sys
import time

from decision_log import DecisionLog
from profiles import PROFILES, load_policy
from scrubber_core import Session, process


def notify(msg):
    print(msg, flush=True)
    try:
        from plyer import notification
        notification.notify(title='Prompt Scrubber', message=msg, timeout=2)
    except Exception:
        pass


def build(profile, scope_path):
    """(Policy, rules), reading profile.json/config.json/user_rules.json as usual.
    --profile on the command line overrides whichever profile.json chose."""
    policy, rules = load_policy(scope_path=scope_path)
    if profile:
        if profile not in PROFILES:
            raise SystemExit(f'--profile must be one of {sorted(PROFILES)}')
        p = PROFILES[profile]
        policy.profile, policy.default = dict(p['actions']), p['default']
        policy.ips = policy.ips or p['ips']
    return policy, rules


def scrub(text, policy, rules, session, log, site_category='clipboard'):
    r = process(text, policy, session, mode='apply', rules=rules)
    log.log_result(r, site_category=site_category)
    n_applied = sum(1 for f in r.findings if f['applied'])
    n_pending = sum(1 for f in r.findings if f['action'] == 'ask' and not f['applied'])
    return r.scrubbed_text, n_applied, n_pending


def run_agent(policy, rules, watch):
    import pyperclip
    from pynput import keyboard

    session, log = Session(), DecisionLog()
    state = {'paused': False, 'last': None}

    def scrub_now():
        text = pyperclip.paste()
        if not text:
            return
        out, n, pending = scrub(text, policy, rules, session, log)
        if n or pending:
            pyperclip.copy(out)
            state['last'] = out
            msg = f'Scrubbed {n} item(s).'
            if pending:
                msg += f' {pending} left for you to review (run --show-pending).'
            notify(msg + ' Paste now.')
        else:
            notify('Nothing to scrub.')

    def toggle():
        state['paused'] = not state['paused']
        notify('Auto-scrub paused.' if state['paused'] else 'Auto-scrub resumed.')

    cfg = {'hotkey': '<ctrl>+<alt>+s', 'pause_hotkey': '<ctrl>+<alt>+p'}
    hk = keyboard.GlobalHotKeys({cfg['hotkey']: scrub_now, cfg['pause_hotkey']: toggle})
    hk.start()
    notify(f"Running ({'watch' if watch else 'hotkey'} mode). Scrub: {cfg['hotkey']}  Pause: {cfg['pause_hotkey']}")
    try:
        if watch:
            prev = pyperclip.paste()
            while True:
                time.sleep(0.4)
                cur = pyperclip.paste()
                if cur and cur != prev and cur != state['last'] and not state['paused']:
                    out, n, pending = scrub(cur, policy, rules, session, log)
                    if n:
                        pyperclip.copy(out)
                        state['last'] = out
                        msg = f'Scrubbed {n} item(s).'
                        if pending:
                            msg += f' {pending} left for you to review.'
                        notify(msg)
                        cur = out
                prev = cur
        else:
            hk.join()
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser(description='Prompt Scrubber desktop agent')
    ap.add_argument('--watch', action='store_true', help='auto-scrub every copy')
    ap.add_argument('--stdin', action='store_true', help='read stdin, print scrubbed text')
    ap.add_argument('--text', help='scrub this string and print it')
    ap.add_argument('--show-terms', action='store_true', help='print auto-learned terms')
    ap.add_argument('--show-pending', action='store_true', help="show recent 'ask' items from the decision log")
    ap.add_argument('--clear-log', action='store_true', help='delete the local decision log')
    ap.add_argument('--profile', help='minimal|developer|student|pentester|sector (default: profile.json, else minimal)')
    ap.add_argument('--scope', help='path to a scope.json for this run (pentester engagements)')
    args = ap.parse_args()

    if args.clear_log:
        DecisionLog().clear()
        print('decision log cleared')
        return
    if args.show_pending:
        rows = [e for e in DecisionLog().read(limit=200) if e['choice'] == 'skipped']
        print('\n'.join(f"{e['rule']} ({e['tier']}) — offered '{e['action_offered']}'" for e in rows)
              or 'nothing pending')
        return

    policy, rules = build(args.profile, args.scope)
    if args.show_terms:
        print('\n'.join(policy.terms))
        return
    if args.stdin or args.text is not None:
        text = sys.stdin.read() if args.stdin else args.text
        out, n, pending = scrub(text, policy, rules, Session(), DecisionLog())
        sys.stdout.write(out)
        print(f'\n[scrubbed {n} item(s); {pending} pending review]', file=sys.stderr)
        return
    run_agent(policy, rules, args.watch)


if __name__ == '__main__':
    main()
