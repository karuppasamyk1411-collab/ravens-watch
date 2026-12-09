#!/usr/bin/env node
/**
 * Verify the Discover agent filter actually constrains the document table.
 *
 * Loads the "Alerts - No Noise" saved search with an agent.name filter applied
 * (kingslanding, include) and reads the rendered rows. If any row shows an
 * agent other than the filtered one, the table is not honouring the filter.
 *
 * Usage: node filter-check.js
 */
'use strict';

const puppeteer = require('puppeteer-core');
const BASE = 'https://192.168.56.50';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';

const AGENT = process.argv[2] || 'kingslanding';

// RisON filter state matching what the dashboard puts in the URL for an
// include filter on agent.name.
function filterUrl(agent) {
  const meta = `(alias:!n,disabled:!f,index:'wazuh-alerts-*',key:agent.name,negate:!f,params:(query:${agent}),type:phrase)`;
  const query = `(match_phrase:(agent.name:${agent}))`;
  const state = `('$state':(store:appState),meta:${meta},query:${query})`;
  return `${BASE}/app/data-explorer/discover#?_a=(discover:(columns:!(_source),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))&_g=(time:(from:now-24h,to:now))&_q=(filters:!(${state}))`;
}

async function login(page) {
  await page.goto(BASE + '/app/login', { waitUntil: 'domcontentloaded', timeout: 45000 });
  await page.waitForSelector('[data-test-subj="user-name"]', { timeout: 25000 });
  await page.type('[data-test-subj="user-name"]', 'admin');
  await page.type('[data-test-subj="password"]', 'admin');
  await page.click('[data-test-subj="submit"]');
  await new Promise((r) => setTimeout(r, 7000));
  return !/\/app\/login/.test(page.url());
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    protocolTimeout: 300000,
    args: ['--ignore-certificate-errors', '--no-sandbox', '--disable-dev-shm-usage'],
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1600, height: 1000 });

  const consoleErrors = [];
  page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
  page.on('pageerror', (e) => consoleErrors.push('pageerror: ' + e.message));

  try {
    const ok = await login(page);
    console.log('login:', ok ? 'OK' : 'FAILED');
    if (!ok) { await browser.close(); process.exit(1); }

    const url = filterUrl(AGENT);
    console.log('loading filtered view for agent =', AGENT);
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 });
    await new Promise((r) => setTimeout(r, 9000));

    // Give the table time to settle after its own fetch.
    await new Promise((r) => setTimeout(r, 4000));

    const info = await page.evaluate(() => {
      const txt = (sel) => {
        const el = document.querySelector(sel);
        return el ? el.textContent.trim() : null;
      };
      // hit count
      const hitsMatch = (document.body.innerText.match(/([\d,]+)\s+hits/i) || [])[1] || null;

      // read the data grid rows
      const rows = Array.from(document.querySelectorAll('table tbody tr'));
      const parsed = rows.map((tr) => {
        const cells = Array.from(tr.querySelectorAll('td')).map((td) => td.innerText.trim());
        return cells;
      }).filter((c) => c.length > 0);

      // column headers
      const heads = Array.from(document.querySelectorAll('table thead th')).map((th) => th.innerText.trim());

      return {
        url: location.href,
        hits: hitsMatch,
        headers: heads,
        rowCount: parsed.length,
        sample: parsed.slice(0, 12),
        hasTimestampColumn: heads.some((h) => h === '@timestamp'),
        bodyHasError: /null_pointer|search_phase_execution|Result window is too large/i.test(document.body.innerText),
      };
    });

    console.log('\n--- RENDERED STATE ---');
    console.log('url:', info.url.slice(0, 160));
    console.log('hits shown:', info.hits);
    console.log('columns:', JSON.stringify(info.headers));
    console.log('@timestamp column present:', info.hasTimestampColumn);
    console.log('error text on page:', info.bodyHasError);
    console.log('rows rendered:', info.rowCount);
    console.log('\nfirst rows:');
    for (const r of info.sample) console.log('  ', JSON.stringify(r));

    // Determine which agent column is which
    const agentIdx = info.headers.findIndex((h) => h === 'agent.name');
    console.log('\nagent.name column index:', agentIdx);

    let leaked = [];
    if (agentIdx >= 0) {
      for (const r of info.sample) {
        const v = r[agentIdx];
        if (v && v !== AGENT && v !== '-' && v !== '') leaked.push(v);
      }
    }
    console.log('leaked agents in rows:', leaked.length ? JSON.stringify([...new Set(leaked)]) : 'NONE');

    if (consoleErrors.length) {
      console.log('\nconsole errors (first 5):');
      for (const e of consoleErrors.slice(0, 5)) console.log('  ', e.slice(0, 200));
    }

    await page.screenshot({ path: 'C:\\Users\\karuppasamy k\\AppData\\Local\\Temp\\commandcode\\C--Users-karuppasamy-k\\88e673ec-c09c-452f-95b9-07082130925a\\scratchpad\\discover-filter.png', fullPage: false });
    console.log('\nscreenshot saved');
  } finally {
    await browser.close();
  }
})().catch((e) => { console.error('FATAL:', e.message); process.exit(1); });
