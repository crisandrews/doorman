#!/usr/bin/env node
// Validates a doorman configuration without starting anything. Usage: DOORMAN_CONFIG=path node scripts/validate-config.js
import { loadConfig } from '../src/config.js';

const file = process.env.DOORMAN_CONFIG || process.argv[2];
if (!file) {
  console.error('Usage: DOORMAN_CONFIG=/path/config.json node scripts/validate-config.js');
  process.exit(2);
}
try {
  const cfg = loadConfig(file);
  console.log(`OK: ${cfg.sites.size} registered site(s): ${[...cfg.sites.keys()].join(', ') || '(none)'}`);
  console.log(`API ${cfg.api.host}:${cfg.api.port} · approval ${cfg.approval.host}:${cfg.approval.port} · public ${cfg.approval.publicBaseUrl || '(local only)'}`);
  const excluded = [...cfg.sites.values()].filter((s) => !s.remember).map((s) => s.id);
  console.log(
    `Agent: ${cfg.agent.name} · page language (ui.locale): ${cfg.ui.locale} · browser language (browser.locale): ${cfg.browser.locale} · preview: ${cfg.approval.preview ? 'yes' : 'no'} · "Remember on this Mac": ${
      cfg.remember.enabled ? `yes (up to ${cfg.remember.maxAutoPerDay} automatic sign-ins per site in 24 h${excluded.length ? `; excluded: ${excluded.join(', ')}` : ''})` : 'no'
    } · new sites approved from the phone (newSites): ${cfg.newSites.enabled ? `yes (up to ${cfg.newSites.maxPerDay} per 24 h)` : 'no'}`,
  );
} catch (err) {
  console.error(String(err.message || err));
  process.exit(1);
}
