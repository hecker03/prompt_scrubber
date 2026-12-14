// Parity tests for policy.js against agent/policy.py's precedence rules (not all 20 cases;
// enough to catch a regression in the port: precedence order, locked floor, overlaps, cidr).
const assert = require('assert');
const path = require('path');
const Policy = require(path.join('..', 'policy.js'));

const SCOPE = JSON.parse(require('fs').readFileSync(
  path.join(__dirname, '..', 'agent', 'scope.example.json'), 'utf8'));
const PROFILE = { secrets: 'auto', contact: 'ask', network: 'ask' };

function F(o) {
  return { rule: 'r', category: 'ip', group: 'network', tier: 'low', value: '192.168.56.10',
    start: 0, end: 5, locked: false, order: 0, replacement: '', ...o };
}

let n = 0;
function check(name, cond) { n++; assert.ok(cond, name); }

check('scope valid', Policy.validateScope(SCOPE).length === 0);

check('always_remove beats scope keep', (() => {
  const s = { version: 1, always_remove: [{ term: 'x' }], keep: [{ term: 'x' }] };
  const [a, l] = Policy.decide(F({ value: 'x', category: 'name' }), s, PROFILE);
  return a === 'remove' && l === 'scope_remove';
})());

check('locked floors ask even if override off', (() => {
  const f = F({ rule: 'aws', category: 'aws_key', group: 'secrets', tier: 'high', locked: true, value: 'A' });
  const [a, l] = Policy.decide(f, { version: 1 }, PROFILE, { aws: 'off' });
  return a === 'ask' && l === 'locked';
})());

check('scope keep beats override', (() => {
  const [a, l] = Policy.decide(F({ rule: 'ip' }), SCOPE, PROFILE, { ip: 'auto' });
  return a === 'keep' && l === 'scope';
})());

check('cidr miss falls through to profile', (() => {
  const [a] = Policy.decide(F({ value: '10.0.0.5' }), SCOPE, PROFILE);
  return a === 'ask';
})());

check('cidr hit keeps', (() => {
  const [a] = Policy.decide(F({ value: '192.168.56.10' }), SCOPE, PROFILE);
  return a === 'keep';
})());

check('term case-insensitive pseudonymize', (() => {
  const [a] = Policy.decide(F({ category: 'name', value: 'ACME CORP' }), SCOPE, PROFILE);
  return a === 'pseudonymize';
})());

check('overlap: higher precedence wins', (() => {
  const a = F({ rule: 'a', value: 'Acme Corp', category: 'name', start: 0, end: 9 });
  const b = F({ rule: 'b', value: 'Acme', category: 'word', group: 'x', start: 0, end: 4 });
  const out = Policy.resolve([b, a], SCOPE, PROFILE);
  return out.length === 1 && out[0].f.rule === 'a';
})());

check('overlap: same level, longest wins', (() => {
  const a = F({ rule: 'a', group: 'contact', category: 'email', value: 'x', start: 0, end: 5 });
  const b = F({ rule: 'b', group: 'contact', category: 'email', value: 'y', start: 0, end: 7 });
  const out = Policy.resolve([a, b], { version: 1 }, PROFILE);
  return out.length === 1 && out[0].f.rule === 'b';
})());

check('overlap: tie, earlier order wins', (() => {
  const a = F({ rule: 'a', group: 'contact', category: 'email', value: 'x', start: 0, end: 5, order: 1 });
  const b = F({ rule: 'b', group: 'contact', category: 'email', value: 'y', start: 2, end: 7, order: 0 });
  const out = Policy.resolve([a, b], { version: 1 }, PROFILE);
  return out.length === 1 && out[0].f.rule === 'b';
})());

console.log(`policy.js: ${n} parity checks passed`);
