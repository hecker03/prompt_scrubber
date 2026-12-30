// Redacts sensitive text on paste into any text box, using the scope-aware policy engine
// (policy.js/core.js/profiles.js/rules.js, loaded before this file — see manifest.json).
// 'auto'/'remove'/'pseudonymize' findings are redacted immediately; 'ask' findings are left
// in place and offered via a small chip (Redact / Keep), matching DESIGN v0.3 section 4.
// Nothing is sent anywhere; everything here runs locally in the page.

// Global in the browser (rules.js loads first, same content-script execution context);
// require() when content.js is loaded standalone under Node (tests).
const _RULES = (typeof RULES_JSON !== 'undefined' ? RULES_JSON : require('./rules.js')).rules;

let cfg = { profile: 'minimal', ips: false, terms: [], disabled: [], overrides: {}, scope: { version: 1 } };
chrome.storage.local.get('scrub').then((r) => { if (r.scrub) cfg = { ...cfg, ...r.scrub }; });
chrome.storage.onChanged.addListener((c) => { if (c.scrub) cfg = { ...cfg, ...c.scrub.newValue }; });

const pageSession = new Session();

function buildPolicy() {
  const base = PROFILES[cfg.profile] || PROFILES.minimal;
  return {
    rules: _RULES, rulesById: Object.fromEntries(_RULES.map((r) => [r.id, r])),
    profile: { ...base.actions }, overrides: cfg.overrides || {},
    scope: cfg.scope || { version: 1 }, default: base.default,
    terms: cfg.terms || [], ips: cfg.ips || base.ips, disabled: cfg.disabled || [],
  };
}

// --- local decision log: rule/tier/action/choice only, never the matched text ---
const MAX_LOG_ENTRIES = 300;
function logDecisions(findings, decisionFor) {
  // decisionFor(finding) -> 'accepted' | 'skipped'. Logs rule/tier/action/choice only;
  // the matched text is never part of a Finding passed in here (see core.js).
  if (!findings.length) return;
  chrome.storage.local.get('decisions').then(({ decisions }) => {
    const log = decisions || [];
    const now = Date.now();
    for (const f of findings) {
      log.push({ ts: now, rule: f.rule, tier: f.tier, action_offered: f.action,
        choice: decisionFor(f), site_category: location.hostname });
    }
    chrome.storage.local.set({ decisions: log.slice(-MAX_LOG_ENTRIES) });
  });
}

function isEditable(el) {
  if (!el || !el.tagName) return false;
  if (el.tagName === 'TEXTAREA') return true;
  if (el.tagName === 'INPUT') return !['password', 'checkbox', 'radio', 'file', 'button', 'submit'].includes(el.type);
  return !!el.isContentEditable;
}

// Replaces [start, end) with text. For textarea/input this is exact (selectionStart/End).
// For contenteditable we fall back to the element's current selection (best effort; a
// precise saved Range would be needed for a fully general fix -- out of scope for now).
function insert(el, text, range) {
  if (el.setRangeText && typeof range?.start === 'number') {
    el.setRangeText(text, range.start, range.end, 'end');
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return;
  }
  if (document.execCommand('insertText', false, text)) return;
  if (el.setRangeText) {
    el.setRangeText(text, el.selectionStart, el.selectionEnd, 'end');
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }
}

// Turns a list of findings into "2 email, 1 phone" instead of a bare count,
// so the person knows WHAT is about to be redacted, not just how many things.
const CATEGORY_LABELS = {
  aws_key: 'AWS key', github_token: 'GitHub token', slack_token: 'Slack token',
  google_key: 'Google key', jwt: 'JWT', bearer_token: 'bearer token',
  url_credential: 'URL credential', secret: 'secret', private_key: 'private key',
  email: 'email', phone: 'phone number', pan: 'PAN', aadhaar: 'Aadhaar',
  name: 'name', username: 'username', shell_prompt: 'shell prompt',
  home_path: 'path', github_user: 'GitHub username', domain: 'domain', ip: 'IP address',
};
function describe(findings) {
  const counts = {};
  for (const f of findings) counts[f.category] = (counts[f.category] || 0) + 1;
  return Object.entries(counts)
    .map(([c, n]) => `${n} ${CATEGORY_LABELS[c] || c}${n > 1 ? 's' : ''}`)
    .join(', ');
}

function toast(msg) {
  const t = document.createElement('div');
  t.textContent = msg;
  t.style.cssText = 'position:fixed;bottom:16px;right:16px;z-index:2147483647;background:#222;'
    + 'color:#fff;padding:8px 12px;border-radius:6px;font:13px system-ui';
  (document.body || document.documentElement).appendChild(t);
  setTimeout(() => t.remove(), 2000);
}

// Chip: "<n> found: Redact / Keep" for the 'ask' findings left in the pasted text.
// Buttons re-run process() with those finding ids accepted (Redact) or just log them (Keep).
function showChip(el, originalResult, askFindings) {
  const chip = document.createElement('div');
  chip.style.cssText = 'position:fixed;bottom:48px;right:16px;z-index:2147483647;background:#222;'
    + 'color:#fff;padding:8px 12px;border-radius:6px;font:13px system-ui;display:flex;gap:8px;align-items:center';
  const label = document.createElement('span');
  label.textContent = `${describe(askFindings)} found`;
  const redactBtn = document.createElement('button');
  redactBtn.textContent = 'Redact';
  const keepBtn = document.createElement('button');
  keepBtn.textContent = 'Keep';
  for (const b of [redactBtn, keepBtn]) b.style.cssText = 'cursor:pointer;border:0;border-radius:4px;padding:2px 8px';
  chip.append(label, redactBtn, keepBtn);
  document.body.appendChild(chip);

  const timer = setTimeout(() => finish(new Set()), 60000); // auto-dismiss after 60s (DESIGN 4)
  function finish(acceptedIds) {
    clearTimeout(timer);
    chip.remove();
    logDecisions(askFindings, (f) => (acceptedIds.has(f.id) ? 'accepted' : 'skipped'));
    if (acceptedIds.size) {
      const policy = buildPolicy();
      const redone = process(originalResult.sourceText, policy, pageSession, 'apply', [...acceptedIds]);
      insert(el, redone.scrubbedText, originalResult.insertRange);
      toast(`Redacted ${acceptedIds.size} more item(s).`);
    }
  }
  redactBtn.onclick = () => finish(new Set(askFindings.map((f) => f.id)));
  keepBtn.onclick = () => finish(new Set());
}

document.addEventListener('paste', (e) => {
  const el = e.composedPath()[0];
  if (!isEditable(el)) return;
  const text = e.clipboardData && e.clipboardData.getData('text/plain');
  if (!text) return;

  const policy = buildPolicy();
  const result = process(text, policy, pageSession, 'apply', []);
  const applied = result.findings.filter((f) => f.applied).length;
  const askFindings = result.findings.filter((f) => f.action === 'ask' && !f.applied);

  if (applied === 0 && askFindings.length === 0) return; // nothing found: let the paste through untouched

  e.preventDefault();
  e.stopImmediatePropagation();
  // Remember exactly where the (partially) scrubbed text landed, so a later "Redact" click
  // on the chip can replace precisely that span instead of inserting at wherever the
  // cursor has since moved to (that mismatch was the double-text bug).
  const insertStart = el.selectionStart ?? 0;
  insert(el, result.scrubbedText);
  result.sourceText = text; // kept only in memory, for the chip's "Redact" re-run
  result.insertRange = { start: insertStart, end: insertStart + result.scrubbedText.length };
  if (applied) toast(`Scrubbed: ${describe(result.findings.filter((f) => f.applied))}`);
  logDecisions(result.findings.filter((f) => f.action !== 'ask' && f.action !== 'highlight'
    && f.action !== 'off' && f.action !== 'keep'), () => 'accepted');
  if (askFindings.length) showChip(el, result, askFindings);
}, true);

if (typeof module !== 'undefined') module.exports = { buildPolicy };