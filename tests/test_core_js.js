// Parity tests for core.js (detect/process/Session) against scrubber_core.py's behaviour.
// Also re-runs the shared cases.json through process() to prove it matches redact().
const assert = require('assert');
const path = require('path');
const fs = require('fs');
const Core = require(path.join('..', 'core.js'));
const RULES = require(path.join('..', 'rules.js')).rules;
const RULES_BY_ID = Object.fromEntries(RULES.map((r) => [r.id, r]));
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'cases.json'), 'utf8'));

function policyFor(c) {
  return {
    rules: RULES, rulesById: RULES_BY_ID, profile: {}, overrides: {},
    scope: { version: 1 }, default: 'auto',
    terms: c.terms || [], ips: !!c.ips, disabled: c.disabled || [],
  };
}

let n = 0;
for (const c of cases) {
  const out = Core.process(c.in, policyFor(c), new Core.Session(), 'apply', []).scrubbedText;
  assert.strictEqual(out, c.out, `case: ${JSON.stringify(c.in)}`);
  n++;
}

// detect() does not mutate the text
{
  const t = 'ssh bob@10.0.0.5';
  Core.detect(t, RULES, [], false, []);
  assert.strictEqual(t, 'ssh bob@10.0.0.5');
  n++;
}

// metadata carried through
{
  const f = Core.detect('key AKIAIOSFODNN7EXAMPLE', RULES, [], false, []);
  const aws = f.find((x) => x.rule === 'aws');
  assert.deepStrictEqual([aws.category, aws.group, aws.tier, aws.locked],
    ['aws_key', 'secrets', 'high', true]);
  n++;
}

// Session pseudonyms + rehydrate round-trip
{
  const policy = {
    rules: RULES, rulesById: RULES_BY_ID,
    profile: { network: 'auto' }, overrides: {},
    scope: { version: 1, pseudonymize: [{ category: 'ip' }] },
    default: 'off', terms: [], ips: true, disabled: [],
  };
  policy.profile = {}; // force scope-driven pseudonymize for ip
  const s = new Core.Session();
  const r = Core.process('ping 8.8.8.8', policy, s, 'apply', []);
  assert.strictEqual(r.scrubbedText, 'ping [IP_1]');
  const reply = `Noted ${r.scrubbedText} ok`;
  assert.strictEqual(s.rehydrate(reply), 'Noted ping 8.8.8.8 ok');
  n++;
}

// preview changes nothing
{
  const policy = { rules: RULES, rulesById: RULES_BY_ID, profile: { secrets: 'auto' },
    overrides: {}, scope: { version: 1 }, default: 'ask', terms: [], ips: false, disabled: [] };
  const t = 'key AKIAIOSFODNN7EXAMPLE';
  const r = Core.process(t, policy, new Core.Session(), 'preview', []);
  assert.strictEqual(r.scrubbedText, t);
  assert.strictEqual(r.findings[0].action, 'auto');
  assert.strictEqual(r.findings[0].applied, false);
  n++;
}

console.log(`core.js: ${n} parity checks passed (incl. ${cases.length} shared cases)`);
