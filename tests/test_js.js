// Integration test for the extension's content.js, wired to the new engine
// (rules.js + policy.js + core.js + profiles.js). Mocks the DOM/chrome APIs
// a content script needs, then drives it through a real 'paste' event.
'use strict';
const assert = require('assert');
const path = require('path');

const storage = { scrub: undefined, decisions: [] };
const changeListeners = [];
global.chrome = {
  storage: {
    local: {
      get: (key) => Promise.resolve({ [key]: storage[key] }),
      set: (obj) => {
        const changes = {};
        for (const [k, v] of Object.entries(obj)) changes[k] = { newValue: v, oldValue: storage[k] };
        Object.assign(storage, obj);
        for (const l of changeListeners) l(changes);
        return Promise.resolve();
      },
    },
    onChanged: { addListener: (l) => changeListeners.push(l) },
  },
};
global.location = { hostname: 'test.local' };

const listeners = {};
const fakeEl = {
  tagName: 'TEXTAREA', isContentEditable: false, type: 'textarea',
  value: '', selectionStart: 0, selectionEnd: 0,
  setRangeText(text, start, end) {
    const s = typeof start === 'number' ? start : this.selectionStart;
    const e = typeof end === 'number' ? end : this.selectionEnd;
    this.value = this.value.slice(0, s) + text + this.value.slice(e);
    this.selectionStart = this.selectionEnd = s + text.length;
  },
  dispatchEvent() {},
};

let buttons = []; // 'button' elements created since the last reset, in creation order
global.document = {
  addEventListener(type, handler, _capture) { listeners[type] = handler; },
  execCommand(cmd, _b, text) {
    if (cmd !== 'insertText') return false;
    const s = fakeEl.selectionStart, e = fakeEl.selectionEnd;
    fakeEl.setRangeText(text, s, e);
    return true;
  },
  createElement(tag) {
    const el = { style: {}, append() {}, remove() {}, appendChild() {}, set textContent(_v) {} };
    if (tag === 'button') buttons.push(el);
    return el;
  },
  body: { appendChild() {} }, documentElement: { appendChild() {} },
};

// Load the engine globals the extension depends on, in manifest order, then content.js.
global.RULES_JSON = require(path.join('..', 'rules.js'));
global.PolicyJS = require(path.join('..', 'policy.js'));
Object.assign(global, require(path.join('..', 'core.js'))); // Session, process onto global
global.PROFILES = require(path.join('..', 'profiles.js')).PROFILES;
require(path.join('..', 'content.js'));

function tick() { return new Promise((r) => setTimeout(r, 0)); }

async function paste(text, composedPath = [fakeEl]) {
  fakeEl.value = '';
  fakeEl.selectionStart = fakeEl.selectionEnd = 0; // fresh cursor position for each simulated paste
  const e = {
    composedPath: () => composedPath,
    clipboardData: { getData: () => text },
    preventDefault() { this.defaultPrevented = true; },
    stopImmediatePropagation() {},
    defaultPrevented: false,
  };
  listeners.paste(e);
  await tick(); // flush the chrome.storage.local promise chain inside logDecisions()
  return e;
}

const AWS = 'AKIAIOSFODNN7EXAMPLE';

(async () => {
  // 1. minimal profile (default): secrets auto-redacted immediately, email left for the chip.
  await chrome.storage.local.set({ scrub: { profile: 'minimal', terms: [], ips: false, disabled: [], overrides: {} } });
  let e = await paste(`${AWS} mail bob@example.com`);
  assert.ok(e.defaultPrevented, 'paste should be intercepted when something is found');
  assert.ok(!fakeEl.value.includes(AWS), 'aws key redacted immediately');
  assert.ok(fakeEl.value.includes('bob@example.com'), 'email left for the chip (ask tier)');
  console.log('content.js: 1/5 auto-redact + chip-pending OK');

  // 2. clicking Redact on the chip must REPLACE the originally-inserted span, not append
  // at the (now-moved) cursor. This is the exact bug report: double text after Redact.
  buttons = [];
  e = await paste(`${AWS} mail bob@example.com`);
  fakeEl.selectionStart = fakeEl.selectionEnd = fakeEl.value.length; // cursor drifts to the end, as it does for real
  assert.strictEqual(buttons.length, 2, 'chip should create a Redact and a Keep button');
  buttons[0].onclick(); // Redact
  await tick(); // let the Redact handler's chrome.storage.local write settle before test 3 resets it
  assert.strictEqual(fakeEl.value, '[AWS_KEY] mail [EMAIL]',
    `expected exactly one redacted copy, got: ${JSON.stringify(fakeEl.value)}`);
  console.log('content.js: 2/5 Redact replaces the original span (no duplicate text) OK');

  // 3. nothing found: paste passes through untouched, and nothing extra is logged
  const countBefore = storage.decisions.length; // keep test 1/2's entries for test 4 to check
  e = await paste('nothing sensitive here');
  assert.ok(!e.defaultPrevented, 'an unremarkable paste should not be intercepted');
  assert.strictEqual(storage.decisions.length, countBefore, 'no-match paste logs nothing');
  console.log('content.js: 3/5 pass-through OK');

  // 4. decision log recorded the auto-redacted AWS key as accepted, with no raw text
  const blob = JSON.stringify(storage.decisions);
  assert.ok(!blob.includes(AWS), 'decision log never contains the matched value');
  assert.ok(storage.decisions.some((d) => d.rule === 'aws' && d.choice === 'accepted'));
  console.log('content.js: 4/5 decision log OK (no raw values)');

  // 5. a different profile (developer) changes behaviour without touching content.js
  await chrome.storage.local.set({ scrub: { profile: 'developer', terms: [], ips: false, disabled: [], overrides: {} } });
  e = await paste('PAN ABCDE1234F');
  assert.ok(!e.defaultPrevented, 'developer profile ignores id-numbers, so nothing is found');
  console.log('content.js: 5/5 profile switch OK');

  console.log('content.js: all checks passed');
})();