const DEF = { profile: 'minimal', enabled: true, ips: false, terms: [], disabled: [], overrides: {} };

function refreshLogCount() {
  chrome.storage.local.get('decisions').then(({ decisions }) => {
    const log = decisions || [];
    document.getElementById('logcount').textContent = `${log.length} entries logged locally (no text, ever).`;
    const rows = document.getElementById('logrows');
    rows.innerHTML = '';
    for (const e of log.slice().reverse().slice(0, 100)) {  // newest first, cap the render
      const tr = document.createElement('tr');
      const when = new Date(e.ts).toLocaleString();
      tr.innerHTML = `<td>${when}</td><td>${e.rule}</td><td>${e.tier}</td>`
        + `<td>${e.action_offered}</td><td>${e.choice}</td><td>${e.site_category || ''}</td>`;
      rows.appendChild(tr);
    }
  });
}

chrome.storage.local.get('scrub').then(({ scrub }) => {
  const cfg = scrub || DEF;
  document.getElementById('profile').value = cfg.profile || 'minimal';
  document.getElementById('c').value = JSON.stringify(cfg, null, 2);
});
refreshLogCount();

document.getElementById('s').onclick = async () => {
  const m = document.getElementById('m');
  try {
    const cfg = JSON.parse(document.getElementById('c').value);
    cfg.profile = document.getElementById('profile').value;
    await chrome.storage.local.set({ scrub: cfg });
    m.textContent = 'Saved';
  } catch (e) { m.textContent = 'Invalid JSON: ' + e.message; }
};

document.getElementById('profile').onchange = () => {
  try {
    const cfg = JSON.parse(document.getElementById('c').value);
    cfg.profile = document.getElementById('profile').value;
    document.getElementById('c').value = JSON.stringify(cfg, null, 2);
  } catch (e) { /* leave the textarea as the user has it */ }
};

document.getElementById('clearlog').onclick = async () => {
  await chrome.storage.local.set({ decisions: [] });
  refreshLogCount();
};
