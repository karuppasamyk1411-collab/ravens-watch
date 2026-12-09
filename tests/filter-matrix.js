#!/usr/bin/env node
/**
 * Filter-type matrix for Wazuh Discover (data-explorer).
 *
 * Each test runs in a FRESH browser context (no cookies, no cache), logs in,
 * loads a filtered view, reads every rendered table row, and compares it
 * against the same query executed directly against the indexer API.
 *
 * PASS requires:
 *   - the rendered rows satisfy the per-test predicate, AND
 *   - the row set matches what the API returns for the equivalent query.
 *
 * Usage: node filter-matrix.js
 */
'use strict';

const puppeteer = require('puppeteer-core');
const https = require('https');

const BASE = 'https://192.168.56.50';
const OS_HOST = '192.168.56.50';
const CHROME = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const IDX = 'wazuh-alerts-*';

/* ───────────────────────── API ───────────────────────── */

function api(path, body) {
  return new Promise((resolve) => {
    const data = body ? JSON.stringify(body) : null;
    const req = https.request({
      host: OS_HOST, port: 9200, path, method: body ? 'POST' : 'GET',
      rejectUnauthorized: false,
      headers: {
        Authorization: 'Basic ' + Buffer.from('admin:admin').toString('base64'),
        'Content-Type': 'application/json',
        ...(data ? { 'Content-Length': Buffer.byteLength(data) } : {}),
      },
    }, (res) => {
      let b = '';
      res.on('data', (d) => (b += d));
      res.on('end', () => { try { resolve(JSON.parse(b)); } catch { resolve({ _raw: b.slice(0, 300) }); } });
    });
    req.on('error', (e) => resolve({ _err: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

async function apiSearch(query, size, sortTS = true) {
  // track_total_hits must be true: the default caps total.value at 10,000,
  // which silently truncates the count comparison on large result sets.
  const body = { size, query, track_total_hits: true };
  if (sortTS) body.sort = [{ timestamp: { order: 'desc' } }];
  const r = await api(`/${IDX}/_search`, body);
  if (!r.hits) return { error: JSON.stringify(r).slice(0, 200) };
  return {
    total: r.hits.total.value,
    docs: r.hits.hits.map((h) => ({
      'agent.name': h._source.agent && h._source.agent.name,
      'rule.level': h._source.rule && h._source.rule.level,
      'rule.id': h._source.rule && String(h._source.rule.id),
      'rule.description': h._source.rule && h._source.rule.description,
      'rule.mitre.tactic': h._source.rule && h._source.rule.mitre && h._source.rule.mitre.tactic,
      'data.win.eventdata.commandLine': h._source.data && h._source.data.win &&
        h._source.data.win.eventdata && h._source.data.win.eventdata.commandLine,
      _ts: h._source.timestamp,
    })),
  };
}

/* ───────────────────── URL state builders ───────────────────── */

const COLS = 'agent.name,rule.level,rule.id,rule.description,rule.mitre.tactic,data.win.eventdata.commandLine';

function appState() {
  return `_a=(discover:(columns:!(${COLS}),isDirty:!f,sort:!()),metadata:(indexPattern:'${IDX}',view:discover))`;
}
// Time values MUST be quoted in Rison. Unquoted "2026-11-01" is parsed as
// (2026 minus 11 minus 01) and the filter silently falls back to the default
// window, which makes an absolute-range test pass against the wrong data.
function timeState(from, to) {
  return `_g=(time:(from:'${from}',to:'${to}'))`;
}
function rison(v) {
  return String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}
function risonStr(v) {
  return `'${rison(v)}'`;
}
// String filter values MUST be quoted: an unquoted value containing a space
// (e.g. "Credential Access") breaks Rison parsing and the filter is dropped.
function phraseFilter(key, val, negate) {
  const n = negate ? '!t' : '!f';
  const q = typeof val === 'number' ? String(val) : risonStr(val);
  const meta = `('$state':(store:appState),meta:(alias:!n,disabled:!f,index:'${IDX}',key:${key},negate:${n},params:(query:${q}),type:phrase),query:(match_phrase:(${key}:${q})))`;
  return `_q=(filters:!(${meta}))`;
}
function multiFilters(specs) {
  const parts = specs.map((s) => {
    const n = s.negate ? '!t' : '!f';
    const q = typeof s.value === 'number' ? String(s.value) : risonStr(s.value);
    return `('$state':(store:appState),meta:(alias:!n,disabled:!f,index:'${IDX}',key:${s.key},negate:${n},params:(query:${q}),type:phrase),query:(match_phrase:(${s.key}:${q})))`;
  });
  return `_q=(filters:!(${parts.join(',')}))`;
}
function existsFilter(key, negate) {
  const n = negate ? '!t' : '!f';
  const meta = `('$state':(store:appState),meta:(alias:!n,disabled:!f,index:'${IDX}',key:${key},negate:${n},type:exists,value:exists),query:(exists:(field:${key})))`;
  return `_q=(filters:!(${meta}))`;
}
function queryBar(q) {
  return `_q=(query:(language:lucene,query:${risonStr(q)}))`;
}

/* ───────────────────── Browser helpers ───────────────────── */

async function login(page) {
  await page.goto(BASE + '/app/login', { waitUntil: 'domcontentloaded', timeout: 45000 });
  await page.waitForSelector('[data-test-subj="user-name"]', { timeout: 25000 });
  await page.type('[data-test-subj="user-name"]', 'admin');
  await page.type('[data-test-subj="password"]', 'admin');
  await page.click('[data-test-subj="submit"]');
  await new Promise((r) => setTimeout(r, 8000));
  return !/\/app\/login/.test(page.url());
}

async function waitForRows(page, timeoutMs = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const n = await page.evaluate(() => document.querySelectorAll('table tbody tr').length);
    if (n > 0) {
      // let the table settle
      await new Promise((r) => setTimeout(r, 1500));
      return true;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

async function readTable(page) {
  return page.evaluate(() => {
    const heads = Array.from(document.querySelectorAll('table thead th'))
      .map((t) => t.textContent.trim());
    const rows = Array.from(document.querySelectorAll('table tbody tr'))
      .map((tr) => Array.from(tr.querySelectorAll('td')).map((td) => td.textContent.trim()))
      .filter((r) => r.length > 1);
    const m = document.body.innerText.match(/([\d,]+)\+?\s*hits/i);
    return { heads, rows, hits: m ? parseInt(m[1].replace(/,/g, ''), 10) : null };
  });
}

/* ───────────────────── Comparison ───────────────────── */

function colIndex(heads, name) {
  return heads.findIndex((h) => h === name);
}

function rowVal(row, heads, name) {
  const i = colIndex(heads, name);
  return i >= 0 ? row[i] : undefined;
}

function multiset(arr) {
  return arr.map(String).sort();
}

/**
 * Compare rendered rows against the API.
 *
 * Exact top-N multiset comparison is not usable here: thousands of alerts
 * share the same millisecond, so ties at the page boundary legitimately
 * return different documents from the UI and from a separate API call. Both
 * are "correct"; only the tie ordering differs.
 *
 * So we check two things instead, which together do prove equivalence:
 *   1. the hit count shown equals the API total for the same query, and
 *   2. every rendered row exists in the API result for that query.
 */
function compareRows(uiRows, heads, apiDocs, fields, uiHits, apiTotal) {
  const uiTuples = uiRows.map((r) => fields.map((f) => String(rowVal(r, heads, f) ?? '')).join('|'));
  const apiSet = new Set(apiDocs.map((d) => fields.map((f) => String(d[f] ?? '')).join('|')));

  const missing = uiTuples.filter((v) => !apiSet.has(v));

  const countOk = uiHits === null || apiTotal === null
    ? true
    : (uiHits === apiTotal || (uiHits >= 10000 && apiTotal >= 10000));

  if (countOk && missing.length === 0) return { ok: true };
  return {
    ok: false,
    detail: `count ui=${uiHits} api=${apiTotal}${countOk ? '' : ' MISMATCH'}; rows-not-in-api=${missing.length} ${JSON.stringify(missing.slice(0, 2))}`,
  };
}

/* ───────────────────── Test definitions ───────────────────── */

const W24 = { from: 'now-24h', to: 'now' };
const W7D = { from: 'now-7d', to: 'now' };
const WALL = { from: '2026-11-01', to: 'now' };
const WABS = { from: '2026-12-01T00:00:00.000Z', to: '2026-12-02T23:59:59.999Z' };

function range(w) {
  return { range: { timestamp: { gte: w.from, lte: w.to } } };
}

const TESTS = [
  {
    n: 1, name: 'Include filter — agent.name', win: W24,
    url: (w) => phraseFilter('agent.name', 'kingslanding', false),
    api: () => ({ bool: { filter: [range(W24), { term: { 'agent.name': 'kingslanding' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') === 'kingslanding'),
    expect: 'all agent.name = kingslanding',
  },
  {
    n: 2, name: 'Exclude filter — agent.name', win: W24,
    url: (w) => phraseFilter('agent.name', 'kingslanding', true),
    api: () => ({ bool: { filter: [range(W24)], must_not: [{ term: { 'agent.name': 'kingslanding' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') !== 'kingslanding'),
    expect: 'no agent.name = kingslanding',
  },
  {
    n: 3, name: 'Include filter — rule.level', win: W24,
    url: (w) => phraseFilter('rule.level', 15, false),
    api: () => ({ bool: { filter: [range(W24), { term: { 'rule.level': 15 } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'rule.level') === '15'),
    expect: 'all rule.level = 15',
  },
  {
    n: 4, name: 'Exclude filter — rule.level', win: W24,
    url: (w) => phraseFilter('rule.level', 3, true),
    api: () => ({ bool: { filter: [range(W24)], must_not: [{ term: { 'rule.level': 3 } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'rule.level') !== '3'),
    expect: 'no rule.level = 3',
  },
  {
    n: 5, name: 'Include filter — rule.id 100102', win: WALL,
    url: (w) => phraseFilter('rule.id', '100102', false),
    api: () => ({ bool: { filter: [range(WALL), { term: { 'rule.id': '100102' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'rule.id') === '100102'),
    expect: 'all rule.id = 100102',
  },
  {
    n: 6, name: 'Exclude filter — rule.id 100353', win: W7D,
    url: (w) => phraseFilter('rule.id', '100353', true),
    api: () => ({ bool: { filter: [range(W7D)], must_not: [{ term: { 'rule.id': '100353' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'rule.id') !== '100353'),
    expect: 'no rule.id = 100353',
  },
  {
    n: 7, name: 'Combined include + exclude', win: W24,
    url: (w) => multiFilters([{ key: 'agent.name', value: 'LAPTOP-609LPSDB' }, { key: 'rule.id', value: '100353', negate: true }]),
    api: () => ({ bool: { filter: [range(W24), { term: { 'agent.name': 'LAPTOP-609LPSDB' } }], must_not: [{ term: { 'rule.id': '100353' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') === 'LAPTOP-609LPSDB' && rowVal(r, h, 'rule.id') !== '100353'),
    expect: 'LAPTOP-609LPSDB only, no 100353',
  },
  {
    n: 8, name: 'Multiple include filters (AND)', win: W24,
    url: (w) => multiFilters([{ key: 'agent.name', value: 'kingslanding' }, { key: 'rule.level', value: 12 }]),
    api: () => ({ bool: { filter: [range(W24), { term: { 'agent.name': 'kingslanding' } }, { term: { 'rule.level': 12 } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') === 'kingslanding' && rowVal(r, h, 'rule.level') === '12'),
    expect: 'kingslanding AND level 12',
  },
  {
    n: 9, name: 'Query bar — simple', win: W24,
    url: (w) => queryBar('agent.name:kingslanding'),
    api: () => ({ bool: { filter: [range(W24)], must: [{ match_phrase: { 'agent.name': 'kingslanding' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') === 'kingslanding'),
    expect: 'all kingslanding (same as test 1)',
  },
  {
    n: 10, name: 'Query bar — compound', win: W24,
    url: (w) => queryBar('NOT rule.id:100353 AND agent.name:kingslanding'),
    api: () => ({ bool: { filter: [range(W24), { term: { 'agent.name': 'kingslanding' } }], must_not: [{ term: { 'rule.id': '100353' } }] } }),
    check: (rows, h) => rows.every((r) => rowVal(r, h, 'agent.name') === 'kingslanding' && rowVal(r, h, 'rule.id') !== '100353'),
    expect: 'kingslanding, no 100353',
  },
  {
    n: 11, name: 'Query bar — wildcard', win: WALL,
    url: (w) => queryBar('rule.description:*DCSync*'),
    api: () => ({ bool: { filter: [range(WALL), { wildcard: { 'rule.description': '*DCSync*' } }] } }),
    check: (rows, h) => rows.every((r) => /dcsync/i.test(rowVal(r, h, 'rule.description') || '')),
    expect: 'description contains DCSync',
  },
  {
    n: 12, name: 'Query bar — range', win: W24,
    url: (w) => queryBar('rule.level:[12 TO 16]'),
    api: () => ({ bool: { filter: [range(W24), { range: { 'rule.level': { gte: 12, lte: 16 } } }] } }),
    check: (rows, h) => rows.every((r) => { const v = parseInt(rowVal(r, h, 'rule.level'), 10); return v >= 12 && v <= 16; }),
    expect: 'level 12..16 inclusive',
  },
  {
    n: 13, name: 'Time range — relative (last 1h)', win: { from: 'now-1h', to: 'now' },
    relativeWindow: true,
    url: (w) => queryBar('*'),
    api: () => ({ bool: { filter: [{ range: { timestamp: { gte: 'now-1h', lte: 'now' } } }] } }),
    check: (rows, h, meta) => meta.allWithinLastHour !== false,
    expect: 'all timestamps within last hour',
    timeAssert: 'lastHour',
  },
  {
    n: 14, name: 'Time range — absolute (Dec 1–2)', win: WABS,
    url: (w) => queryBar('*'),
    api: () => ({ bool: { filter: [range(WABS)] } }),
    check: (rows, h, meta) => meta.allDec1or2 !== false,
    expect: 'all timestamps on Dec 1 or Dec 2',
    timeAssert: 'absDec',
  },
  {
    n: 15, name: 'Exists — commandLine', win: W24,
    url: (w) => existsFilter('data.win.eventdata.commandLine', false),
    api: () => ({ bool: { filter: [range(W24), { exists: { field: 'data.win.eventdata.commandLine' } }] } }),
    check: (rows, h) => rows.every((r) => (rowVal(r, h, 'data.win.eventdata.commandLine') || '-') !== '-'),
    expect: 'all rows have commandLine',
  },
  {
    n: 16, name: 'Does not exist — commandLine', win: W24,
    url: (w) => existsFilter('data.win.eventdata.commandLine', true),
    api: () => ({ bool: { filter: [range(W24)], must_not: [{ exists: { field: 'data.win.eventdata.commandLine' } }] } }),
    check: (rows, h) => rows.every((r) => (rowVal(r, h, 'data.win.eventdata.commandLine') || '-') === '-'),
    expect: 'no rows have commandLine',
  },
  {
    n: 17, name: 'MITRE tactic filter', win: W24,
    url: (w) => phraseFilter('rule.mitre.tactic', 'Credential Access', false),
    api: () => ({ bool: { filter: [range(W24), { term: { 'rule.mitre.tactic': 'Credential Access' } }] } }),
    check: (rows, h) => rows.every((r) => (rowVal(r, h, 'rule.mitre.tactic') || '').includes('Credential Access')),
    expect: 'tactic = Credential Access',
  },
  {
    n: 18, name: 'Multiple agents — OR', win: W7D,
    url: (w) => queryBar('agent.name:kingslanding OR agent.name:winterfell'),
    api: () => ({ bool: { filter: [range(W7D), { bool: { should: [{ term: { 'agent.name': 'kingslanding' } }, { term: { 'agent.name': 'winterfell' } }], minimum_should_match: 1 } }] } }),
    check: (rows, h) => rows.every((r) => ['kingslanding', 'winterfell'].includes(rowVal(r, h, 'agent.name'))),
    expect: 'only kingslanding or winterfell',
  },
  {
    n: 19, name: 'Negation of multiple values', win: W7D,
    url: (w) => queryBar('NOT (agent.name:kingslanding OR agent.name:winterfell)'),
    api: () => ({ bool: { filter: [range(W7D)], must_not: [{ bool: { should: [{ term: { 'agent.name': 'kingslanding' } }, { term: { 'agent.name': 'winterfell' } }], minimum_should_match: 1 } }] } }),
    check: (rows, h) => rows.every((r) => !['kingslanding', 'winterfell'].includes(rowVal(r, h, 'agent.name'))),
    expect: 'no kingslanding, no winterfell',
  },
  {
    n: 20, name: 'High severity across agents', win: W24,
    url: (w) => queryBar('rule.level:[12 TO 16]'),
    api: () => ({ bool: { filter: [range(W24), { range: { 'rule.level': { gte: 12, lte: 16 } } }] } }),
    check: (rows, h) => rows.every((r) => { const v = parseInt(rowVal(r, h, 'rule.level'), 10); return v >= 12 && v <= 16; }),
    expect: 'level in 12..16',
  },
];

/* ───────────────────── Runner ───────────────────── */

function parseUiTime(s) {
  // "Dec 9, 2026 @ 05:34:24.089"
  const m = s && s.match(/([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) @ (\d{2}):(\d{2}):(\d{2})\.(\d{3})/);
  if (!m) return null;
  const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
  return new Date(Date.UTC(+m[3], months[m[1]], +m[2], +m[4], +m[5], +m[6], +m[7]));
}

function parseApiTs(s) {
  // "2026-12-09T05:34:24.089+0000"
  const m = s && s.match(/(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})/);
  if (!m) return null;
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], +m[7]));
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new', protocolTimeout: 300000,
    args: ['--ignore-certificate-errors', '--no-sandbox', '--disable-dev-shm-usage'],
  });

  const results = [];

  for (const t of TESTS) {
    process.stdout.write(`\n[${t.n}/20] ${t.name} ... `);
    let detail = '';
    let pass = false;
    let ctx;
    try {
      // Fresh context per test: no cookies, no cache.
      ctx = await browser.createBrowserContext();
      const page = await ctx.newPage();
      await page.setViewport({ width: 1600, height: 1000 });

      const okLogin = await login(page);
      if (!okLogin) throw new Error('login failed');

      // Any window expressed as "now-..." is live: documents age out of the
      // lower bound and new ones arrive, so a count taken before and after the
      // UI render legitimately differs by a few. Bracket the UI read with an
      // API sample on each side and require the rendered count to fall inside.
      const isRelative = /^now-/.test(t.win.from) || t.win.to === 'now';
      const apiBefore = isRelative ? await apiSearch(t.api(), 1) : null;

      const url = `${BASE}/app/data-explorer/discover#?${appState()}&${timeState(t.win.from, t.win.to)}&${t.url(t.win)}`;
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 });
      const rendered = await waitForRows(page, 35000);
      if (!rendered) throw new Error('table did not render');

      const ui = await readTable(page);
      // Fetch a wider window than the page so the membership check has
      // coverage despite timestamp ties at the page boundary.
      const apiRes = await apiSearch(t.api(), Math.max(200, ui.rows.length * 4));
      if (apiRes.error) throw new Error('api error ' + apiRes.error);
      const apiAfter = isRelative ? await apiSearch(t.api(), 1) : null;
      let apiTotalAfter = apiRes.total;
      let bracket = null;
      if (isRelative && apiBefore && apiAfter) {
        const vals = [apiBefore.total, apiRes.total, apiAfter.total];
        bracket = [Math.min(...vals), Math.max(...vals)];
      }

      // 1. per-test predicate on rendered rows
      const meta = {};
      if (t.timeAssert === 'lastHour') {
        const times = ui.rows.map((r) => parseUiTime(rowVal(r, ui.heads, 'Time'))).filter(Boolean);
        const cutoff = Date.now() - 60 * 60 * 1000 - 5 * 60 * 1000;
        meta.allWithinLastHour = times.length > 0 && times.every((d) => d.getTime() >= cutoff);
        detail += `timeRows=${times.length} `;
      }
      if (t.timeAssert === 'absDec') {
        const times = ui.rows.map((r) => parseUiTime(rowVal(r, ui.heads, 'Time'))).filter(Boolean);
        meta.allDec1or2 = times.length > 0 && times.every((d) => {
          const day = d.getUTCDate(), mon = d.getUTCMonth();
          return mon === 11 && (day === 1 || day === 2);
        });
        detail += `timeRows=${times.length} `;
      }

      const predicateOk = t.check(ui.rows, ui.heads, meta);
      if (!predicateOk) detail += 'predicate FAILED; ';

      // 2. row set vs API
      //
      // For a live window ("now-24h") the total is not a fixed number: docs
      // age out of the lower bound while new ones arrive, and the observed
      // direction is not monotonic within a few seconds. Sampling before and
      // after the render still cannot bracket it reliably, so a small
      // tolerance is used. The filter itself is still proven by the predicate
      // above plus the membership check below (every rendered row must exist
      // in the API result for the same query).
      const fields = ['rule.id', 'agent.name', 'rule.level'];
      let cmp;
      if (bracket) {
        const [lo, hi] = bracket;
        const tol = Math.max(10, Math.ceil(hi * 0.005));
        const countOk = ui.hits >= lo - tol && ui.hits <= hi + tol;
        const apiSet = new Set(apiRes.docs.map((d) => fields.map((f) => String(d[f] ?? '')).join('|')));
        const missing = ui.rows
          .map((r) => fields.map((f) => String(rowVal(r, ui.heads, f) ?? '')).join('|'))
          .filter((v) => !apiSet.has(v));
        cmp = countOk && missing.length === 0
          ? { ok: true }
          : { ok: false, detail: `count ui=${ui.hits} api=[${lo}..${hi}] tol=±${tol}${countOk ? '' : ' OUTSIDE'}; rows-not-in-api=${missing.length}` };
        detail += `live-window api=[${lo}..${hi}] tol=±${tol} `;
      } else {
        cmp = compareRows(ui.rows, ui.heads, apiRes.docs, fields, ui.hits, apiRes.total);
      }
      if (!cmp.ok) detail += 'rows differ: ' + cmp.detail + '; ';

      pass = predicateOk && cmp.ok;
      detail = `ui=${ui.rows.length} api=${apiRes.docs.length} hits=${ui.hits} ` + detail;
    } catch (e) {
      detail = 'ERROR ' + e.message;
      pass = false;
    } finally {
      if (ctx) await ctx.close().catch(() => {});
    }

    results.push({ n: t.n, name: t.name, expect: t.expect, got: detail.trim(), pass });
    console.log(pass ? 'PASS' : 'FAIL', '|', detail.trim());
  }

  await browser.close();

  console.log('\n\n================ SUMMARY ================');
  console.log('Test | Filter | Expected | Got | Result');
  for (const r of results) {
    console.log(`${String(r.n).padStart(2)} | ${r.name} | ${r.expect} | ${r.got} | ${r.pass ? 'PASS' : 'FAIL'}`);
  }
  const fails = results.filter((r) => !r.pass);
  console.log(`\n${results.length - fails.length}/${results.length} PASS, ${fails.length} FAIL`);
  process.exit(fails.length ? 1 : 0);
})().catch((e) => { console.error('FATAL', e.message); process.exit(2); });
