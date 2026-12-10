#!/usr/bin/env node
/**
 * Discover UI filter-behaviour matrix (section 4, cases f, k, l, m, o).
 *
 * The 20-case filter-matrix.js proves query SEMANTICS for every filter type.
 * This file proves the UI CHROME around them: pin, negate a pinned filter,
 * temporarily disable / re-enable, remove all chips, and a wildcard typed
 * into the Lucene query bar.
 *
 * Two lessons baked in:
 *   1. `_count` rejects a `size` body field -> use `_search` with size:0.
 *   2. Do NOT assert "rows contain >1 agent" to prove a filter was removed.
 *      kingslanding is the highest-volume agent in this lab, so its events
 *      fill the whole first page even when nothing is filtered. Assert on the
 *      hit count against the API instead, and keep row checks only where the
 *      predicate is one-sided (e.g. "no row may be kingslanding").
 *
 * This Dashboard build has no single "Remove all filters" control; the bar
 * exposes a per-chip Delete only. Case (o) therefore removes every chip.
 */
'use strict';

const puppeteer = require('puppeteer-core');
const https = require('https');

const BASE = 'https://192.168.56.50';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const IDX = 'wazuh-alerts-*';
const COLS = ['agent.name', 'rule.level', 'rule.id', 'rule.description'];

const rison = (v) => String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
const q = (v) => `'${rison(v)}'`;

function urlWith({ filters, query }) {
  const state = `discover:(columns:!(${COLS.join(',')}),isDirty:!f,sort:!()),metadata:(indexPattern:'${IDX}',view:discover)`;
  let qs = `_a=(${state})&_g=(time:(from:now-24h,to:now))`;
  if (filters) qs += `&_q=(filters:!(${filters}))`;
  if (query) qs += `&_q=(query:(language:lucene,query:${q(query)}))`;
  return `${BASE}/app/data-explorer/discover#?${qs}`;
}

function phrase(key, val, negate) {
  const n = negate ? '!t' : '!f';
  return `('$state':(store:appState),meta:(alias:!n,disabled:!f,index:'${IDX}',key:${key},negate:${n},params:(query:${q(val)}),type:phrase),query:(match_phrase:(${key}:${q(val)})))`;
}

/* ── API: _search with size:0 (NOT _count, which rejects `size`) ── */
function apiCount(query) {
  return new Promise((resolve) => {
    const data = JSON.stringify({ size: 0, track_total_hits: true, query });
    const req = https.request({
      host: '192.168.56.50', port: 9200, path: `/${IDX}/_search`, method: 'POST',
      rejectUnauthorized: false,
      headers: {
        Authorization: 'Basic ' + Buffer.from('admin:admin').toString('base64'),
        'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data),
      },
    }, (res) => {
      let b = ''; res.on('data', (d) => (b += d));
      res.on('end', () => {
        try { resolve(JSON.parse(b).hits.total.value); } catch { resolve(null); }
      });
    });
    req.on('error', () => resolve(null));
    req.write(data); req.end();
  });
}

/* ── browser ── */
async function freshPage(browser, url) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.setViewport({ width: 1600, height: 1000 });
  await page.goto(BASE + '/app/login', { waitUntil: 'domcontentloaded', timeout: 45000 });
  await page.waitForSelector('[data-test-subj="user-name"]', { timeout: 25000 });
  await page.type('[data-test-subj="user-name"]', 'admin');
  await page.type('[data-test-subj="password"]', 'admin');
  await page.click('[data-test-subj="submit"]');
  await new Promise((r) => setTimeout(r, 9000));
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45000 });
  await settle(page);
  return { ctx, page };
}

async function readState(page) {
  return page.evaluate(() => {
    const chips = Array.from(document.querySelectorAll('[data-test-subj^="filter filter-"]'))
      .map((e) => ({ subj: e.getAttribute('data-test-subj') }));
    const m = document.body.innerText.match(/([\d,]+)\+?\s*hits/i);
    const rows = Array.from(document.querySelectorAll('table tbody tr'))
      .map((tr) => Array.from(tr.querySelectorAll('td')).map((td) => td.textContent.trim()))
      .filter((r) => r.length > 1);
    const heads = Array.from(document.querySelectorAll('table thead th')).map((t) => t.textContent.trim());
    return { chips, hits: m ? parseInt(m[1].replace(/,/g, ''), 10) : null, rows, heads };
  });
}

async function settle(page, expectHits, timeoutMs = 40000) {
  const t0 = Date.now();
  // wait for rows to exist
  while (Date.now() - t0 < 15000) {
    const n = await page.evaluate(() => document.querySelectorAll('table tbody tr').length);
    if (n > 0) break;
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (expectHits !== undefined) {
    // wait until the hit count actually changes to the expected value
    while (Date.now() - t0 < timeoutMs) {
      const st = await readState(page);
      if (st.hits !== null && Math.abs(st.hits - expectHits) <= Math.max(12, Math.round(expectHits * 0.01))) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  await new Promise((r) => setTimeout(r, 2500));
}

function agentCol(state) {
  const i = state.heads.findIndex((h) => h === 'agent.name');
  return state.rows.map((r) => (i >= 0 ? r[i] : undefined));
}

async function openChipMenu(page, n = 0) {
  const chips = await page.$$('[data-test-subj^="filter filter-enabled"], [data-test-subj^="filter filter-disabled"]');
  if (!chips[n]) throw new Error('filter chip ' + n + ' not found');
  await chips[n].click();
  await page.waitForSelector('[data-test-subj="pinFilter"]', { timeout: 15000 });
  await new Promise((r) => setTimeout(r, 600));
}

async function closeMenu(page) {
  await page.keyboard.press('Escape');
  await new Promise((r) => setTimeout(r, 1200));
}

const results = [];
function record(n, name, ok, detail) {
  results.push({ n, name, ok, detail });
  console.log(`[${n}] ${name} ... ${ok ? 'PASS' : 'FAIL'} | ${detail}`);
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new', protocolTimeout: 300000,
    args: ['--ignore-certificate-errors', '--no-sandbox', '--disable-dev-shm-usage'],
  });

  const R = (from) => ({ range: { timestamp: { gte: from, lte: 'now' } } });
  const UNFILTERED = await apiCount({ bool: { filter: [R('now-24h')] } });
  const INCLUDED = await apiCount({ bool: { filter: [R('now-24h'), { term: { 'agent.name': 'kingslanding' } }] } });
  const NEGATED = await apiCount({ bool: { filter: [R('now-24h')], must_not: [{ term: { 'agent.name': 'kingslanding' } }] } });
  const WILDCARD = await apiCount({ bool: { filter: [R('now-24h')], must: [{ wildcard: { 'agent.name': { value: '*land*' } } }] } });
  console.log(`baseline API (24h): unfiltered=${UNFILTERED} kingslanding=${INCLUDED} not-kingslanding=${NEGATED} *land*=${WILDCARD}\n`);

  const near = (a, b) => a !== null && b !== null && Math.abs(a - b) <= Math.max(12, Math.round(b * 0.01));

  /* ── k) pin a filter ── */
  {
    const { ctx, page } = await freshPage(browser, urlWith({ filters: phrase('agent.name', 'kingslanding', false) }));
    await openChipMenu(page);
    await page.click('[data-test-subj="pinFilter"]');
    await closeMenu(page);
    const st = await readState(page);
    const pinned = st.chips.some((c) => /filter-pinned/.test(c.subj));
    record('k', 'Pin a filter', pinned && near(st.hits, INCLUDED),
      `chip has filter-pinned=${pinned} | hits=${st.hits} api=${INCLUDED} | subj=${JSON.stringify(st.chips.map((c) => c.subj.replace(/\s+/g, ' ').trim()))}`);
    await ctx.close();
  }

  /* ── l) negate a pinned filter ── */
  {
    const { ctx, page } = await freshPage(browser, urlWith({ filters: phrase('agent.name', 'kingslanding', false) }));
    await openChipMenu(page);
    await page.click('[data-test-subj="pinFilter"]');
    await closeMenu(page);
    await openChipMenu(page);
    await page.click('[data-test-subj="negateFilter"]');
    await closeMenu(page);
    await settle(page, NEGATED);
    const st = await readState(page);
    const agents = agentCol(st);
    const negatedChip = st.chips.some((c) => /filter-negated/.test(c.subj));
    const noKL = agents.length > 0 && agents.every((a) => a !== 'kingslanding');
    record('l', 'Negate a pinned filter', negatedChip && near(st.hits, NEGATED) && noKL,
      `chip filter-negated=${negatedChip} | hits=${st.hits} api=${NEGATED} | rows=${agents.length} kingslanding-rows=${agents.filter((a) => a === 'kingslanding').length}`);
    await ctx.close();
  }

  /* ── m) disable then re-enable ── */
  {
    const { ctx, page } = await freshPage(browser, urlWith({ filters: phrase('agent.name', 'kingslanding', false) }));
    const before = await readState(page);

    await openChipMenu(page);
    await page.click('[data-test-subj="disableFilter"]');
    await closeMenu(page);
    await settle(page, UNFILTERED);
    const off = await readState(page);
    const offChipDisabled = off.chips.some((c) => /filter-disabled/.test(c.subj));

    await openChipMenu(page);
    await page.click('[data-test-subj="disableFilter"]');
    await closeMenu(page);
    await settle(page, INCLUDED);
    const on = await readState(page);
    const onAgents = agentCol(on);
    const backToFiltered = onAgents.length > 0 && onAgents.every((a) => a === 'kingslanding');

    const ok = near(before.hits, INCLUDED)
      && offChipDisabled && near(off.hits, UNFILTERED)
      && near(on.hits, INCLUDED) && backToFiltered;
    record('m', 'Disable then re-enable filter', ok,
      `hits filtered=${before.hits} disabled=${off.hits}(api-unfiltered=${UNFILTERED}) re-enabled=${on.hits}(api-filtered=${INCLUDED}) | disabled-chip=${offChipDisabled} | re-enabled rows all-kingslanding=${backToFiltered}`);
    await ctx.close();
  }

  /* ── o) remove every filter (this build has no single remove-all control) ── */
  {
    const { ctx, page } = await freshPage(browser, urlWith({ filters: phrase('agent.name', 'kingslanding', false) }));
    const before = await readState(page);
    let removed = 0;
    for (let i = 0; i < 6; i++) {
      const n = await page.evaluate(() => document.querySelectorAll('[data-test-subj^="filter filter-"]').length);
      if (n === 0) break;
      await openChipMenu(page);
      await page.click('[data-test-subj="deleteFilter"]');
      await closeMenu(page);
      removed++;
      await new Promise((r) => setTimeout(r, 2000));
    }
    await settle(page, UNFILTERED);
    const after = await readState(page);
    const ok = after.chips.length === 0 && near(after.hits, UNFILTERED)
      && before.hits !== null && near(before.hits, INCLUDED);
    record('o', 'Remove all filters (per-chip Delete)', ok,
      `removed=${removed} chips ${before.chips.length}->${after.chips.length} hits ${before.hits}->${after.hits} api-unfiltered=${UNFILTERED}`);
    await ctx.close();
  }

  /* ── f) wildcard in the Lucene query bar, on agent.name ── */
  {
    const { ctx, page } = await freshPage(browser, urlWith({ query: 'agent.name:*land*' }));
    await settle(page, WILDCARD);
    const st = await readState(page);
    const agents = agentCol(st);
    const ok = agents.length > 0 && agents.every((a) => /land/i.test(String(a))) && near(st.hits, WILDCARD);
    record('f', 'Query bar wildcard — agent.name:*land*', ok,
      `rows=${agents.length} non-matching=${agents.filter((a) => !/land/i.test(String(a))).length} hits=${st.hits} api=${WILDCARD} agents=${JSON.stringify([...new Set(agents)])}`);
    await ctx.close();
  }

  await browser.close();

  console.log('\n=== SUMMARY ===');
  for (const r of results) console.log(`  ${r.ok ? 'PASS' : 'FAIL'}  [${r.n}] ${r.name}`);
  const pass = results.filter((r) => r.ok).length;
  console.log(`\n${pass}/${results.length} PASS, ${results.length - pass} FAIL`);
  process.exit(pass === results.length ? 0 : 1);
})().catch((e) => { console.error('FATAL', e.message); process.exit(2); });
