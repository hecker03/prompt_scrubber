// Quick-access popup (toolbar icon). Full config (terms/overrides/scope) stays on the
// options page -- this is for the one thing people change often: which profile is active.
const DEF = { profile: 'minimal', enabled: true, ips: false, terms: [], disabled: [], overrides: {} };

async function load() {
  const { scrub, decisions } = await chrome.storage.local.get(['scrub', 'decisions']);
  const cfg = scrub || DEF;
  document.getElementById('profile').value = cfg.profile || 'minimal';
  document.getElementById('enabled').checked = cfg.enabled !== false;
  const bits = [];
  if (cfg.terms && cfg.terms.length) bits.push(`${cfg.terms.length} term(s)`);
  if (cfg.scope && (cfg.scope.keep || cfg.scope.pseudonymize || cfg.scope.always_remove)) bits.push('a scope file');
  document.getElementById('summary').textContent = bits.length ? `Using ${bits.join(' and ')}.` : 'No custom terms or scope set.';
  document.getElementById('logcount').textContent = `${(decisions || []).length} decisions logged locally.`;
}
load();

async function save(patch) {
  const { scrub } = await chrome.storage.local.get('scrub');
  await chrome.storage.local.set({ scrub: { ...DEF, ...(scrub || {}), ...patch } });
}

document.getElementById('profile').onchange = (e) => save({ profile: e.target.value });
document.getElementById('enabled').onchange = (e) => save({ enabled: e.target.checked });
document.getElementById('more').onclick = () => chrome.runtime.openOptionsPage();
