// JS port of agent/policy.py — scope-aware precedence engine (DESIGN v0.3, 3.2-3.4).
// Keep in sync with policy.py by hand; tests/test_policy_js.js checks both against shared cases.
'use strict';

const RANK = { off: 0, keep: 0, highlight: 1, ask: 2, auto: 3, pseudonymize: 3, remove: 4 };
const LEVELS = ['scope_remove', 'locked', 'scope', 'override', 'profile', 'default'];
const MATCH_KEYS = ['category', 'term', 'value', 'cidr'];
const SCOPE_SECTIONS = ['always_remove', 'keep', 'pseudonymize'];

function ipToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function inCidr(ip, cidr) {
  const [base, bitsStr] = cidr.split('/');
  const baseInt = ipToInt(base);
  const ipInt = ipToInt(ip);
  const bits = Number(bitsStr);
  if (baseInt === null || ipInt === null || Number.isNaN(bits)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (baseInt & mask) === (ipInt & mask);
}

function validateScope(scope) {
  const errors = [];
  if (scope.version !== 1) errors.push('version must be 1');
  for (const k of Object.keys(scope)) {
    if (!['version', 'name', ...SCOPE_SECTIONS].includes(k)) errors.push(`unknown section: ${k}`);
  }
  for (const sec of SCOPE_SECTIONS) {
    (scope[sec] || []).forEach((e, i) => {
      const tag = `${sec}[${i}]`;
      if (!MATCH_KEYS.some((k) => k in e)) { errors.push(`${tag}: no matcher`); return; }
      for (const k of Object.keys(e)) {
        if (!MATCH_KEYS.includes(k)) errors.push(`${tag}: unknown key ${k}`);
      }
      if ('cidr' in e && ipToInt(e.cidr.split('/')[0]) === null) errors.push(`${tag}: bad cidr`);
    });
  }
  return errors;
}

function matches(entry, f) {
  if ('category' in entry && entry.category !== f.category) return false;
  for (const k of ['term', 'value']) {
    if (k in entry && entry[k].toLowerCase() !== f.value.toLowerCase()) return false;
  }
  if ('cidr' in entry && !inCidr(f.value, entry.cidr)) return false;
  return MATCH_KEYS.some((k) => k in entry);
}

function decide(f, scope, profile, overrides, defaultAction) {
  overrides = overrides || {};
  defaultAction = defaultAction || 'ask';
  if ((scope.always_remove || []).some((e) => matches(e, f))) return ['remove', 'scope_remove'];

  const hits = [];
  for (const action of ['keep', 'pseudonymize']) {
    for (const e of scope[action] || []) if (matches(e, f)) hits.push([action, e]);
  }
  let action, level;
  if (hits.length) {
    hits.sort((a, b) => (Object.keys(a[1]).length - Object.keys(b[1]).length) || (RANK[a[0]] - RANK[b[0]]));
    action = hits[hits.length - 1][0];
    level = 'scope';
  } else if (f.rule in overrides) {
    action = overrides[f.rule]; level = 'override';
  } else if (f.group in profile) {
    action = profile[f.group]; level = 'profile';
  } else {
    action = defaultAction; level = 'default';
  }

  if (f.locked) {
    if (RANK[action] < RANK.ask) action = 'ask';
    level = 'locked';
  }
  return [action, level];
}

function resolve(findings, scope, profile, overrides, defaultAction) {
  const decided = findings.map((f) => {
    const [action, level] = decide(f, scope, profile, overrides, defaultAction);
    return { f, action, level };
  });
  decided.sort((a, b) => (LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level))
    || ((b.f.end - b.f.start) - (a.f.end - a.f.start))
    || (a.f.order - b.f.order));
  const taken = [];
  const out = [];
  for (const d of decided) {
    if (taken.some(([s, e]) => d.f.start < e && s < d.f.end)) continue;
    taken.push([d.f.start, d.f.end]);
    out.push(d);
  }
  return out.sort((a, b) => a.f.start - b.f.start);
}

const PolicyJS = { RANK, LEVELS, validateScope, decide, resolve };
if (typeof module !== 'undefined') module.exports = PolicyJS;
