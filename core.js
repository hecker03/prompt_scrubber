// JS port of agent/scrubber_core.py's detect()/apply_resolved() — produces Findings from
// rules.js, without changing the text (mirrors the Python detect()+apply_resolved() split).
'use strict';

function expand(rep, match) {
  // JS-style $1, $2 ... from a RegExp exec() match array (mirrors Python's \g<n> expansion).
  return rep.replace(/\$(\d)/g, (_, n) => match[Number(n)] ?? '');
}

function* iterMatches(rx, text) {
  const g = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : rx.flags + 'g');
  let m;
  while ((m = g.exec(text)) !== null) {
    yield m;
    if (m[0].length === 0) g.lastIndex += 1; // guard against zero-length infinite loop
  }
}

function detect(text, rules, terms, ips, disabled) {
  terms = terms || []; disabled = disabled || [];
  const found = [];
  rules.forEach((r, order) => {
    if (disabled.includes(r.id)) return;
    if (r.default === false && !(r.id === 'ip' && ips)) return;
    const rx = new RegExp(r.pattern, r.flags || '');
    for (const m of iterMatches(rx, text)) {
      if (m[0].length === 0) continue;
      found.push({
        rule: r.id, category: r.category, group: r.group, tier: r.tier,
        value: m[0], start: m.index, end: m.index + m[0].length,
        locked: !!r.locked, order, replacement: expand(r.replace, m),
      });
    }
  });
  const base = rules.length;
  terms.forEach((t, i) => {
    t = (t || '').trim();
    if (!t) return;
    const rx = new RegExp(`(?<![\\w])${t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w])`, 'gi');
    for (const m of iterMatches(rx, text)) {
      found.push({
        rule: 'term', category: 'name', group: 'identity', tier: 'low',
        value: m[0], start: m.index, end: m.index + m[0].length,
        locked: false, order: base + i, replacement: '[NAME]',
      });
    }
  });
  return found;
}

function applyResolved(text, resolved, actions) {
  actions = actions || ['auto', 'remove', 'pseudonymize'];
  const edits = resolved.filter((d) => actions.includes(d.action)).sort((a, b) => b.f.start - a.f.start);
  for (const { f, placeholder } of edits.map((d) => ({ f: d.f, placeholder: d.placeholder ?? d.f.replacement }))) {
    text = text.slice(0, f.start) + placeholder + text.slice(f.end);
  }
  return text;
}

class Session {
  // Memory-only vault for pseudonyms: same value -> same placeholder within a session.
  constructor() { this.forward = new Map(); this.reverse = new Map(); this.counts = {}; }

  placeholder(category, value) {
    const key = `${category}:${value.toLowerCase()}`;
    if (!this.forward.has(key)) {
      this.counts[category] = (this.counts[category] || 0) + 1;
      const ph = `[${category.toUpperCase()}_${this.counts[category]}]`;
      this.forward.set(key, ph);
      this.reverse.set(ph, value);
    }
    return this.forward.get(key);
  }

  rehydrate(text) {
    if (this.reverse.size === 0) return text;
    for (const [ph, value] of this.reverse) {
      text = text.split(ph).join(value);
    }
    return text;
  }
}

// Resolve the policy engine: a bare global in the browser (policy.js loads first,
// same content-script execution context, same pattern rules.js/content.js already use),
// or require() when core.js is loaded standalone under Node (tests, tools).
const _Policy = (typeof PolicyJS !== 'undefined') ? PolicyJS : require('./policy.js');

function process(text, policy, session, mode, accept) {
  // detect -> policy.resolve -> act. Mirrors agent/scrubber_core.py's process().
  if (mode !== 'preview' && mode !== 'apply') throw new Error("mode must be 'preview' or 'apply'");
  const errs = _Policy.validateScope(policy.scope || { version: 1 });
  if (errs.length) throw new Error(errs.join('; '));
  session = session || new Session();
  accept = new Set(accept || []);

  const found = detect(text, policy.rules, policy.terms, policy.ips, policy.disabled);
  const resolved = _Policy.resolve(found, policy.scope || { version: 1 }, policy.profile || {},
    policy.overrides || {}, policy.default || 'ask');

  const report = []; const edits = [];
  resolved.forEach(({ f, action, level }) => {
    if (action === 'off' || action === 'keep') return;
    const byId = policy.rulesById || {};
    const partial = (byId[f.rule] || {}).partial;
    let ph;
    if (partial || ['auto', 'ask', 'highlight'].includes(action)) ph = f.replacement;
    else if (action === 'remove') ph = '[REMOVED]';
    else ph = session.placeholder(f.category, f.value);

    const id = report.length;
    const applyIt = mode === 'apply' && (['auto', 'remove', 'pseudonymize'].includes(action)
      || (action === 'ask' && accept.has(id)));
    if (applyIt) edits.push({ start: f.start, end: f.end, ph });
    report.push({ id, rule: f.rule, category: f.category, group: f.group, tier: f.tier,
      action, level, start: f.start, end: f.end, placeholder: ph, applied: applyIt });
  });
  edits.sort((a, b) => b.start - a.start);
  for (const e of edits) text = text.slice(0, e.start) + e.ph + text.slice(e.end);
  return { scrubbedText: text, findings: report };
}

const CoreJS = { detect, applyResolved, expand, Session, process };
if (typeof module !== 'undefined') module.exports = CoreJS;
