// JS port of agent/profiles.py's PROFILES table (minimal subset needed by the extension:
// the group-action table + ips default; profile.json/user_rules.json loaders stay Python-only).
'use strict';

function p(secrets, contact, ids, identity, paths, vcs, network) {
  return { secrets, contact, 'id-numbers': ids, identity, paths, vcs, network };
}

const PROFILES = {
  minimal:   { actions: p('auto', 'ask',  'ask',  'off',       'off',       'off',       'off'), ips: false, default: 'ask' },
  developer: { actions: p('auto', 'ask',  'off',  'off',       'off',       'off',       'off'), ips: false, default: 'ask' },
  student:   { actions: p('auto', 'ask',  'ask',  'highlight', 'highlight', 'highlight', 'off'), ips: false, default: 'ask' },
  pentester: { actions: p('auto', 'ask',  'ask',  'ask',       'ask',       'ask',       'ask'), ips: true,  default: 'ask' },
  sector:    { actions: p('auto', 'auto', 'auto', 'highlight', 'highlight', 'highlight', 'off'), ips: false, default: 'ask' },
};

if (typeof module !== 'undefined') module.exports = { PROFILES };
