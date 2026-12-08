/* SOC Pagination v5 — EUI DataGrid native-click edition
   Fixes: rpp-sync page-snap, reload loop, navOnce race, auth guard */
(function () {
  'use strict';

  /* ─── config ─── */
  var DEFAULT_RRP = 50;
  var PAGE_SIZES  = [10, 20, 25, 50, 100, 150, 200];   /* presets, Splunk-style */
  var RPP_MIN     = 1, RPP_MAX = 500;                  /* custom range; must match the bundle patch */
  var LS_RPP_KEY  = 'soc-rpp';    /* read by the patched Discover bundle (PAGINATED_PAGE_SIZE) */
  var BATCH       = 500;          /* rows pre-loaded per batch            */
  function validRpp(n) { return n === Math.floor(n) && n >= RPP_MIN && n <= RPP_MAX; }
  function readRpp() {
    try { var n = parseInt(localStorage.getItem(LS_RPP_KEY), 10); if (validRpp(n)) return n; } catch (e) {}
    return DEFAULT_RRP;
  }
  function applyRpp(n) {
    if (!validRpp(n) || n === S.rpp) return;
    var firstRow = (S.page - 1) * S.rpp + 1;
    var newPage  = Math.max(1, Math.ceil(firstRow / n));
    try { localStorage.setItem(LS_RPP_KEY, String(n)); } catch (e) {}
    S.menuOpen = false; S.custFocus = false; S.custVal = null;

    if (!window.__socRppLive) {
      /* Older bundle without the live patch: only a reload picks the size up */
      sessionStorage.setItem(SS_PAGE_KEY, String(newPage));
      location.reload();
      return;
    }

    /* Live: the bundle reads window.__socRpp on every slice. Any native page click
       re-runs goToPage with the new size, then steer to the page holding firstRow. */
    window.__socRpp = n;
    S.rpp = n; S.notice = null;
    sessionStorage.setItem(SS_PAGE_KEY, String(newPage));
    var cur  = getNativeCurrentPage() || 1;
    var prev = document.querySelector('[data-test-subj="pagination-button-previous"]');
    var next = document.querySelector('[data-test-subj="pagination-button-next"]');
    var kick = (cur > 1 && prev && !prev.disabled) ? prev : ((next && !next.disabled) ? next : null);
    if (!kick) {
      /* Single page and nothing to click that would re-run goToPage: fall back to a reload */
      location.reload();
      return;
    }
    fireClick(kick);
    S.page = newPage;
    renderBar();
    setTimeout(function () { _navigating = false; navOnce(newPage); }, 350);
  }
  var SS_PAGE_KEY = 'soc-pg-page';
  var CONFIG_IDS  = ['2.19.6', '7.10.2'];
  var BAR_ID      = 'soc-pg-bar';
  var DASH_STRIP  = 'soc-dash-pg-strip';
  var STYLE_ID    = 'soc-pg-styles';
  var ENH_ATTR    = 'data-soc-enhanced';

  /* ─── state ─── */
  var S = { rpp: readRpp(), loaded: DEFAULT_RRP, page: 1, total: 0 };
  var _wired      = false;
  var _rppSynced  = false;   /* true once S.rpp has been confirmed from native */
  var _navigating = false;

  /* Capture saved page BEFORE tick() can wipe sessionStorage */
  var _savedPage = parseInt(sessionStorage.getItem(SS_PAGE_KEY) || '1', 10);

  /* ─── debug helper (window._socPgDebug = true in console to enable) ─── */
  function log() {
    if (!window._socPgDebug) return;
    console.log.apply(console, ['[SOC-PG]'].concat(Array.prototype.slice.call(arguments)));
  }

  /* ─── CSS injection ─── */
  function injectStyles() {
    if (document.getElementById(STYLE_ID)) return;
    var css = [
      '#soc-pg-bar {',
      '  position:fixed;bottom:0;left:0;right:0;z-index:100000;',
      '  background:linear-gradient(180deg,#0d1428 0%,#080d1c 100%);',
      '  border-top:1px solid transparent;background-clip:padding-box;',
      '  box-shadow:0 -1px 0 rgba(0,229,204,.35),0 -6px 24px rgba(0,0,0,.75);',
      '  padding:0 20px;display:flex;align-items:center;gap:8px;height:40px;',
      '  font-family:"Inter","Segoe UI",system-ui,sans-serif;',
      '  font-size:12px;color:#6b8fa8;user-select:none;',
      '}',
      '#soc-pg-bar .soc-dot{width:6px;height:6px;border-radius:50%;background:#00e5cc;',
      '  box-shadow:0 0 6px rgba(0,229,204,.9);animation:soc-pulse 2s ease-in-out infinite;flex-shrink:0}',
      '@keyframes soc-pulse{0%,100%{opacity:1;box-shadow:0 0 6px rgba(0,229,204,.9)}',
      '  50%{opacity:.5;box-shadow:0 0 10px rgba(0,229,204,.4)}}',
      '#soc-pg-bar .soc-count{color:#00e5cc;font-weight:600;font-size:12px;white-space:nowrap}',
      '#soc-pg-bar .soc-rpp-label{color:#445e72;font-size:11px;white-space:nowrap;margin-left:4px}',
      '#soc-pg-bar .soc-rpp-wrap{position:relative;display:inline-flex}',
      '#soc-pg-bar .soc-rpp-btn{background:#0b1120;color:#00e5cc;border:1px solid rgba(0,229,204,.3);border-radius:6px;',
      '  padding:3px 10px;font-size:11px;font-family:inherit;font-weight:600;cursor:pointer;white-space:nowrap}',
      '#soc-pg-bar .soc-rpp-btn:hover{border-color:rgba(0,229,204,.65)}',
      '#soc-pg-bar .soc-rpp-menu{position:absolute;bottom:calc(100% + 8px);right:0;min-width:180px;',
      '  background:#0b1120;border:1px solid rgba(0,229,204,.35);border-radius:8px;padding:6px;',
      '  box-shadow:0 -8px 28px rgba(0,0,0,.7);display:flex;flex-direction:column;gap:2px}',
      '#soc-pg-bar .soc-rpp-menu[hidden]{display:none}',
      '#soc-pg-bar .soc-rpp-item{background:transparent;border:0;border-radius:5px;color:#9fb6c8;text-align:left;',
      '  padding:5px 10px;font-size:12px;font-family:inherit;cursor:pointer}',
      '#soc-pg-bar .soc-rpp-item:hover{background:rgba(0,229,204,.08);color:#00e5cc}',
      '#soc-pg-bar .soc-rpp-item.on{color:#00e5cc;font-weight:700}',
      '#soc-pg-bar .soc-rpp-item.on::before{content:"\\2713  "}',
      '#soc-pg-bar .soc-rpp-custom{display:flex;gap:6px;border-top:1px solid rgba(0,229,204,.15);margin-top:4px;padding-top:8px}',
      '#soc-pg-bar .soc-rpp-custom input{flex:1;min-width:0;background:#060a16;color:#e6f6ff;',
      '  border:1px solid rgba(0,229,204,.3);border-radius:5px;padding:4px 8px;font-size:12px;font-family:inherit;outline:none}',
      '#soc-pg-bar .soc-rpp-custom input:focus{border-color:#00e5cc}',
      '#soc-pg-bar .soc-rpp-apply{background:rgba(0,229,204,.16);color:#00e5cc;border:1px solid rgba(0,229,204,.6);',
      '  border-radius:5px;padding:4px 10px;font-size:11px;font-weight:700;font-family:inherit;cursor:pointer}',
      '#soc-pg-bar .soc-rpp-err{color:#ff8a65;font-size:11px;padding:2px 4px 0;min-height:0}',
      '#soc-pg-bar .soc-rpp-err:empty{display:none}',
      '#soc-pg-bar .soc-sep{width:1px;height:20px;background:rgba(0,229,204,.12);flex-shrink:0}',
      '#soc-pg-bar .soc-coin{display:inline-flex;align-items:center;justify-content:center;',
      '  min-width:26px;height:26px;border-radius:50%;',
      '  background:rgba(0,229,204,.18);border:1.5px solid rgba(0,229,204,.7);',
      '  color:#00e5cc;font-weight:700;font-size:11px;',
      '  box-shadow:0 0 10px rgba(0,229,204,.35);padding:0 5px;flex-shrink:0}',
      '#soc-pg-bar .soc-nav{background:transparent;border:1px solid rgba(0,229,204,.2);border-radius:6px;',
      '  color:#4a6878;font-size:11px;font-family:inherit;font-weight:500;',
      '  padding:3px 10px;cursor:pointer;white-space:nowrap;',
      '  transition:border-color .15s,color .15s,background .15s}',
      '#soc-pg-bar .soc-nav:hover:not(:disabled){border-color:rgba(0,229,204,.5);color:#00e5cc;background:rgba(0,229,204,.06)}',
      '#soc-pg-bar .soc-nav:disabled{opacity:.3;cursor:default}',
      '#soc-pg-bar .soc-pg{background:transparent;border:1px solid rgba(0,229,204,.14);border-radius:16px;',
      '  color:#4a6878;font-size:11px;font-family:inherit;padding:3px 9px;min-width:28px;cursor:pointer;',
      '  transition:border-color .15s,color .15s,background .15s,box-shadow .15s;line-height:1.4}',
      '#soc-pg-bar .soc-pg:hover:not(:disabled):not(.soc-pg-active){border-color:rgba(0,229,204,.4);color:#00d4bc;background:rgba(0,229,204,.07)}',
      '#soc-pg-bar .soc-pg.soc-pg-active{background:rgba(0,229,204,.16);border-color:#00e5cc;color:#00e5cc;',
      '  font-weight:700;box-shadow:0 0 8px rgba(0,229,204,.25);cursor:default}',
      '#soc-pg-bar .soc-dots{color:#334455;font-size:11px;padding:0 1px;line-height:1.4}',
      '#soc-dash-pg-strip{display:inline-flex;align-items:center;gap:2px;margin-left:10px;',
      '  vertical-align:middle;background:rgba(0,229,204,.04);',
      '  border:1px solid rgba(0,229,204,.14);border-radius:10px;padding:2px 6px}',
      '#soc-dash-pg-strip .soc-dpg{background:transparent;border:none;border-radius:10px;',
      '  color:#4a6878;font-size:10px;font-family:"Inter","Segoe UI",system-ui,sans-serif;',
      '  padding:1px 7px;min-width:20px;cursor:pointer;transition:color .15s,background .15s;line-height:1.5}',
      '#soc-dash-pg-strip .soc-dpg:hover:not(:disabled):not(.soc-dpg-active){color:#00e5cc;background:rgba(0,229,204,.1)}',
      '#soc-dash-pg-strip .soc-dpg.soc-dpg-active{color:#00e5cc;font-weight:700;background:rgba(0,229,204,.18);',
      '  box-shadow:0 0 6px rgba(0,229,204,.2);cursor:default}',
      '#soc-dash-pg-strip .soc-dpg:disabled{opacity:.3;cursor:default}',
      '#soc-dash-pg-strip .soc-ddots{color:#334455;font-size:10px;padding:0 1px}',
      /* Native Discover pager shows "of 0" (OSD passes no totalItems); SOC bar drives it while hidden */
      '[data-test-subj="osdDocTablePagination"]{display:none!important}',
      '#soc-pg-bar .soc-notice{color:#ff8a65;font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}'
    ].join('\n');
    var style = document.createElement('style');
    style.id = STYLE_ID; style.textContent = css;
    document.head.appendChild(style);
  }

  /* ─── API helpers ─── */
  function req(method, path, body) {
    return fetch(location.origin + path, {
      method: method, credentials: 'include',
      headers: { 'osd-xsrf': 'true', 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined
    }).then(function (r) { return r.json(); });
  }

  function loadRpp() {
    return req('GET', '/api/saved_objects/config/' + CONFIG_IDS[0])
      .then(function (d) {
        var v = Number((d.attributes || {})['discover:sampleSize'] || 0);
        log('loadRpp =>', v || 'NOT SET');
        return v || DEFAULT_RRP;
      })
      .catch(function (e) { log('loadRpp error', e); return DEFAULT_RRP; });
  }

  function saveRpp(n) {
    log('saveRpp =>', n);
    return Promise.all(CONFIG_IDS.map(function (id) {
      return req('PUT', '/api/saved_objects/config/' + id, { attributes: { 'discover:sampleSize': n } })
        .then(function (r) { return { id: id, ok: !(r && r.error) }; })
        .catch(function () { return { id: id, ok: false }; });
    })).then(function (res) {
      var ok = res.some(function (x) { return x.ok; });
      log('saveRpp result ok=', ok, res);
      return ok;
    });
  }

  function readHits() {
    var sels = ['[data-test-subj="discoverQueryHits"]', '.dscResultCount', '.hitsCount', '[class*="hitsCounter"]'];
    for (var i = 0; i < sels.length; i++) {
      var el = document.querySelector(sels[i]);
      if (el) { var m = el.textContent.replace(/,/g, '').match(/\d+/); if (m) return +m[0]; }
    }
    return 0;
  }

  /* ─── native EUI DataGrid helpers ─── */

  function getNativePageSize() {
    var btn = document.querySelector('[data-test-subj="tablePaginationPopoverButton"]');
    if (btn) {
      var nums = btn.textContent.replace(/,/g, '').match(/\d+/g);
      if (nums && nums.length) return +nums[nums.length - 1];
    }
    return 0;
  }

  function getNativeCurrentPage() {
    /* EUI renders page buttons as pagination-button-{0-based-index}.
       Active one has aria-current="page" or euiPaginationButton-isActive class. */
    var active = document.querySelector('.euiPaginationButton-isActive');
    if (active) {
      var ix = (active.getAttribute('data-test-subj') || '').match(/pagination-button-(\d+)/);
      if (ix) return parseInt(ix[1], 10) + 1;
    }
    /* Fallback: aria-current */
    var btns = document.querySelectorAll('[data-test-subj^="pagination-button-"]');
    for (var i = 0; i < btns.length; i++) {
      var b = btns[i];
      var subj = b.getAttribute('data-test-subj') || '';
      if (subj === 'pagination-button-next' || subj === 'pagination-button-previous') continue;
      if (b.getAttribute('aria-current') === 'page' || b.getAttribute('aria-pressed') === 'true') {
        var idx = subj.match(/pagination-button-(\d+)/);
        if (idx) return parseInt(idx[1], 10) + 1;
      }
    }
    return null; /* can't determine */
  }

  function nativePaginationReady() {
    return !!(document.querySelector('[data-test-subj="pagination-button-next"]') ||
              document.querySelector('[data-test-subj="tablePaginationPopoverButton"]'));
  }

  function fireClick(el) {
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  }

  function clickNativePage(fromPage, toPage) {
    /* Native pager shows numbered buttons near the active page — click directly if visible */
    var direct = document.querySelector('[data-test-subj="pagination-button-' + (toPage - 1) + '"]');
    if (direct && !direct.disabled) { log('direct click page', toPage); fireClick(direct); return; }
    var nowPage = getNativeCurrentPage();
    if (nowPage !== null) fromPage = nowPage;
    var diff = toPage - fromPage;
    if (diff === 0) return;
    var fwd = diff > 0;
    var steps = Math.abs(diff);
    log('clickNativePage', fromPage, '->', toPage, '(', steps, 'clicks, fwd=', fwd, ')');
    var delay = 0;
    for (var i = 0; i < steps; i++) {
      (function (d, step) {
        setTimeout(function () {
          var sel = fwd ? '[data-test-subj="pagination-button-next"]'
                        : '[data-test-subj="pagination-button-previous"]';
          var btn = document.querySelector(sel);
          log('click #' + (step+1) + ' btn=', btn ? 'found' : 'MISSING', btn && btn.disabled ? 'DISABLED' : 'ok');
          if (btn && !btn.disabled) fireClick(btn);
        }, d);
      })(delay, i);
      delay += 300; /* 300ms between clicks so React re-renders in between */
    }
  }

  /* navOnce: navigate to targetPage after reload, guarded against races */
  function navOnce(targetPage) {
    if (_navigating) { log('navOnce blocked (already navigating)'); return; }
    _navigating = true;
    log('navOnce target=', targetPage);
    /* Discover may re-render and reset its pager to page 1 while a large sampleSize loads,
       so steer one step at a time and stop only once the native page holds at the target. */
    var ticks = 0, stable = 0;
    (function steer() {
      ticks++;
      var cur = getNativeCurrentPage();
      if (cur === targetPage) {
        if (++stable >= 4) { _navigating = false; S.page = targetPage; renderBar(); log('navOnce done at', targetPage); return; }
      } else {
        stable = 0;
        if (cur !== null) {
          var direct = document.querySelector('[data-test-subj="pagination-button-' + (targetPage - 1) + '"]');
          var step = document.querySelector('[data-test-subj="pagination-button-' + (cur < targetPage ? 'next' : 'previous') + '"]');
          var btn = (direct && !direct.disabled) ? direct : step;
          if (btn && !btn.disabled) fireClick(btn);
        }
      }
      if (ticks > 120) { _navigating = false; log('navOnce gave up at', cur); return; }
      setTimeout(steer, 350);
    })();
  }

  /* ─── button factories ─── */
  function mkNavBtn(label, onClick, disabled) {
    var b = document.createElement('button');
    b.className = 'soc-nav'; b.textContent = label; b.disabled = !!disabled;
    if (!disabled && onClick) b.addEventListener('click', onClick);
    return b;
  }
  function mkPageBtn(label, onClick, active) {
    var b = document.createElement('button');
    b.className = 'soc-pg' + (active ? ' soc-pg-active' : '');
    b.textContent = label; b.disabled = !!active;
    if (!active && onClick) b.addEventListener('click', onClick);
    return b;
  }
  function mkDots() { var s = document.createElement('span'); s.className = 'soc-dots'; s.textContent = '…'; return s; }

  function buildPageCluster(cur, pages, goFn) {
    var frag = document.createDocumentFragment();
    frag.appendChild(mkNavBtn('‹ Prev', function () { goFn(cur - 1); }, cur <= 1));
    var shown = [];
    for (var p = Math.max(1, cur - 2); p <= Math.min(pages, cur + 2); p++) shown.push(p);
    if (shown[0] !== 1) {
      frag.appendChild(mkPageBtn('1', function () { goFn(1); }, cur === 1));
      if (shown[0] > 2) frag.appendChild(mkDots());
    }
    shown.forEach(function (pg) {
      (function (pg) { frag.appendChild(mkPageBtn(String(pg), function () { goFn(pg); }, pg === cur)); })(pg);
    });
    if (shown[shown.length - 1] !== pages) {
      if (shown[shown.length - 1] < pages - 1) frag.appendChild(mkDots());
      frag.appendChild(mkPageBtn(String(pages), function () { goFn(pages); }, cur === pages));
    }
    frag.appendChild(mkNavBtn('Next ›', function () { goFn(cur + 1); }, cur >= pages));
    return frag;
  }

  /* ═══════════════════════════════════════════════════════
     PART A — Discover bar
     ═══════════════════════════════════════════════════════ */

  function isDiscover() {
    return location.pathname.indexOf('data-explorer') !== -1 ||
           location.pathname.indexOf('/app/discover')  !== -1;
  }

  function renderBar() {
    var bar = document.getElementById(BAR_ID);
    if (!bar) return;
    bar.innerHTML = '';

    var total = S.total, rpp = S.rpp, cur = S.page;
    var pages = total > 0 ? Math.ceil(total / rpp) : 1;
    if (total > 0 && cur > pages) S.page = cur = pages;
    var from = (cur - 1) * rpp + 1;
    var to   = Math.min(cur * rpp, total);

    log('renderBar page=', cur, '/', pages, 'rpp=', rpp, 'total=', total);

    /* Dot */
    var dot = document.createElement('span'); dot.className = 'soc-dot'; bar.appendChild(dot);

    /* Count */
    var count = document.createElement('span'); count.className = 'soc-count';
    count.textContent = total > 0 ? from.toLocaleString() + '–' + to.toLocaleString() + ' of ' + total.toLocaleString() : 'Loading…';
    bar.appendChild(count);

    if (S.notice) {
      var nt = document.createElement('span'); nt.className = 'soc-notice';
      nt.textContent = S.notice; nt.title = S.notice; bar.appendChild(nt);
    }

    /* Spacer */
    var sp = document.createElement('span'); sp.style.flex = '1'; bar.appendChild(sp);

    /* Rows/page */
    /* The patched Discover bundle reads PAGINATED_PAGE_SIZE from localStorage at load,
       so a size change is stored and the page reloaded at the same first row. */
    /* Splunk-style "N Per Page" menu: presets plus a custom count */
    var wrap = document.createElement('span'); wrap.className = 'soc-rpp-wrap';
    var btn = document.createElement('button'); btn.className = 'soc-rpp-btn'; btn.type = 'button';
    btn.textContent = rpp + ' Per Page ▾';
    btn.title = window.__socRpp ? 'Records per page' : 'Records per page (bundle not patched: fixed at 50)';
    var menu = document.createElement('div'); menu.className = 'soc-rpp-menu'; menu.hidden = true;
    PAGE_SIZES.forEach(function (n) {
      var it = document.createElement('button'); it.type = 'button';
      it.className = 'soc-rpp-item' + (n === rpp ? ' on' : '');
      it.textContent = n + ' Per Page';
      it.addEventListener('click', function () { applyRpp(n); });
      menu.appendChild(it);
    });
    var cust = document.createElement('div'); cust.className = 'soc-rpp-custom';
    var inp = document.createElement('input'); inp.type = 'number'; inp.min = RPP_MIN; inp.max = RPP_MAX;
    inp.placeholder = 'Custom (' + RPP_MIN + '–' + RPP_MAX + ')';
    if (PAGE_SIZES.indexOf(rpp) < 0) inp.value = rpp;
    /* the bar re-renders when hit counts change: keep what is being typed */
    if (S.menuOpen && S.custVal != null) inp.value = S.custVal;
    inp.addEventListener('input', function () { S.custVal = inp.value; });
    var ok = document.createElement('button'); ok.type = 'button'; ok.className = 'soc-rpp-apply'; ok.textContent = 'Apply';
    var err = document.createElement('div'); err.className = 'soc-rpp-err';
    function submit() {
      var n = Number(inp.value);
      if (!validRpp(n)) { err.textContent = 'Enter a whole number from ' + RPP_MIN + ' to ' + RPP_MAX; return; }
      applyRpp(n);
    }
    ok.addEventListener('click', submit);
    inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') submit(); if (e.key === 'Escape') menu.hidden = true; });
    cust.appendChild(inp); cust.appendChild(ok);
    menu.appendChild(cust); menu.appendChild(err);
    btn.addEventListener('click', function (e) {
      e.stopPropagation(); menu.hidden = !menu.hidden; S.menuOpen = !menu.hidden;
      if (!menu.hidden) setTimeout(function () { inp.focus(); }, 0);
    });
    menu.addEventListener('click', function (e) { e.stopPropagation(); });
    if (S.menuOpen) {
      menu.hidden = false;
      if (S.custFocus) setTimeout(function () { inp.focus(); }, 0);
    }
    inp.addEventListener('focus', function () { S.custFocus = true; });
    inp.addEventListener('blur',  function () { S.custFocus = false; });
    wrap.appendChild(btn); wrap.appendChild(menu);
    bar.appendChild(wrap);

    /* Sep */
    var sep = document.createElement('span'); sep.className = 'soc-sep'; bar.appendChild(sep);

    /* Page coin */
    var coin = document.createElement('span'); coin.className = 'soc-coin';
    coin.textContent = 'P' + cur; coin.title = 'Page ' + cur + ' of ' + pages;
    bar.appendChild(coin);

    /* Sep */
    var sep2 = document.createElement('span'); sep2.className = 'soc-sep'; bar.appendChild(sep2);

    /* Page cluster */
    bar.appendChild(buildPageCluster(cur, pages, function (pg) {
      var total2 = S.total, rpp2 = S.rpp;
      var pages2 = total2 > 0 ? Math.ceil(total2 / rpp2) : 1;
      if (pg < 1 || pg > pages2) return;
      var needed = pg * rpp2;
      sessionStorage.setItem(SS_PAGE_KEY, String(pg));
      log('goPage', pg, 'needed=', needed, 'loaded=', S.loaded);
      if (needed > S.loaded) {
        var newLoad = Math.ceil(needed / BATCH) * BATCH;
        saveRpp(newLoad).then(function (ok) {
          if (ok) { location.reload(); return; }
          /* Write rejected (e.g. indexer read-only from full disk): stay put and say why */
          sessionStorage.setItem(SS_PAGE_KEY, String(S.page));
          S.notice = 'Cannot load past row ' + S.loaded.toLocaleString() + ': settings save failed (indexer read-only / disk full?)';
          renderBar();
        });
      } else {
        var fromPage = S.page;
        S.page = pg; S.notice = null;
        clickNativePage(fromPage, pg);
        renderBar();
      }
    }));
  }

  /* Bundles are cached for a year under a fixed URL, so a browser that loaded Discover
     before the server-side showPagination patch keeps the infinite-scroll table.
     Detect it, force-refresh the cached bundle, reload once. */
  var BUST_KEY = 'soc-pg-bundle-bust';
  function healStaleBundle() {
    var hasRows  = !!document.querySelector('[data-test-subj="docTableExpandToggleColumn"]');
    var hasPager = !!document.querySelector('[data-test-subj="osdDocTablePagination"]');
    /* A pager without window.__socRpp is the pre-rows-per-page bundle: refresh it too */
    /* ...or one whose size differs from the chosen one (an older cached patch clamping custom sizes) */
    var fresh = hasPager && !!window.__socRppLive && window.__socRpp === readRpp();
    if (!hasRows || fresh) { if (fresh) sessionStorage.removeItem(BUST_KEY); return; }
    if (sessionStorage.getItem(BUST_KEY)) { log('stale bundle persists after bust'); return; }
    var urls = Array.prototype.slice.call(document.querySelectorAll('script[src*="/bundles/plugin/discover/"]'))
      .map(function (s) { return s.src; });
    log('stale discover bundle detected, refreshing', urls);
    if (!urls.length) return;
    sessionStorage.setItem(BUST_KEY, '1');
    Promise.all(urls.map(function (u) { return fetch(u, { cache: 'reload', credentials: 'include' }).catch(function () {}); }))
      .then(function () { location.reload(); });
  }

  function ensureBar() {
    if (!isDiscover()) return false;
    if (document.getElementById(BAR_ID)) return true;

    injectStyles();
    var bar = document.createElement('div'); bar.id = BAR_ID;
    if (!document.body) return false;
    document.body.appendChild(bar);

    if (_wired) return true;
    _wired = true;

    loadRpp().then(function (sz) {
      log('ensureBar sz=', sz, '_savedPage=', _savedPage);

      /* Auto-upgrade to BATCH if sampleSize is too small.
         Guard: _savedPage > 1 means we're already in a reload-to-page cycle — don't loop. */
      if (sz < BATCH && _savedPage <= 1) {
        log('auto-upgrade', sz, '->', BATCH);
        S.loaded = BATCH;
        saveRpp(BATCH).then(function (ok) {
          if (ok) { location.reload(); }
          else {
            /* Auth failed — proceed with current sz, pagination will reload on demand */
            log('auto-upgrade saveRpp failed, proceeding with sz=', sz);
            S.loaded = sz; init();
          }
        });
        return;
      }

      S.loaded = Math.max(sz, DEFAULT_RRP);
      init();
    });

    function init() {
      /* Restore page from sessionStorage */
      if (_savedPage > 1) S.page = _savedPage;
      log('init S=', JSON.stringify(S));
      /* Start immediately: sets _navigating so drift correction can't overwrite the restored page */
      if (S.page > 1) navOnce(S.page);

      var tries = 0;
      (function poll() {
        var h = readHits();
        if (h > 0) {
          S.total = h;
          /* Sync rpp from native on first confirmed data render */
          var nRpp = getNativePageSize();
          if (nRpp > 0 && !_rppSynced) {
            log('initial rpp sync', S.rpp, '->', nRpp);
            S.rpp = nRpp;
            _rppSynced = true;
          }
          renderBar();
          setTimeout(healStaleBundle, 4000);
        } else if (++tries < 40) {
          setTimeout(poll, 500);
        } else {
          renderBar(); /* show bar even with 0 hits (empty index) */
        }
      })();

      /* Interval: sync rpp changes the user makes via native controls.
         CRITICAL: on FIRST sync (_rppSynced=false) just adopt the value.
         Only recompute page AFTER the initial sync (user changed rows/page mid-session). */
      setInterval(function () {
        var h    = readHits();
        var nRpp = getNativePageSize();

        if (nRpp > 0 && nRpp !== S.rpp) {
          if (!_rppSynced) {
            /* First sync — adopt value, keep page as-is */
            log('interval first rpp sync', S.rpp, '->', nRpp);
            S.rpp = nRpp;
            _rppSynced = true;
          } else {
            /* User changed native rows/page — preserve first visible row */
            var firstRow = (S.page - 1) * S.rpp + 1;
            var newPage  = Math.max(1, Math.ceil(firstRow / nRpp));
            log('interval rpp change', S.rpp, '->', nRpp, 'page', S.page, '->', newPage);
            S.rpp  = nRpp;
            S.page = newPage;
          }
          renderBar();
        }

        /* Also try to sync S.page from native (self-healing if we drifted) */
        var nPage = getNativeCurrentPage();
        if (nPage !== null && nPage !== S.page && !_navigating) {
          log('page drift correction: S.page=', S.page, 'native=', nPage);
          S.page = nPage;
          renderBar();
        }

        if (h > 0 && h !== S.total) { S.total = h; renderBar(); }
      }, 1500);
    }

    return true;
  }

  /* ═══════════════════════════════════════════════════════
     PART B — Dashboard panel enhancer
     ═══════════════════════════════════════════════════════ */

  function isDashboard() { return location.pathname.indexOf('/app/dashboards') !== -1; }

  function parseRange(text) {
    var m = text.replace(/,/g, '').match(/(\d+)\s*[-–]\s*(\d+)\s+of\s+(\d+)/);
    if (m) return { from: +m[1], to: +m[2], total: +m[3] };
    return null;
  }

  function findRangeEl() {
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
    var node;
    while ((node = walker.nextNode())) {
      var r = parseRange(node.textContent || '');
      if (r && r.total > 0) return { node: node, range: r };
    }
    return null;
  }

  function enhancePanel(navEl, range) {
    if (navEl.getAttribute(ENH_ATTR)) return;
    navEl.setAttribute(ENH_ATTR, '1');
    var rpp = range.to - range.from + 1; if (rpp < 1) rpp = 50;
    var pages = Math.ceil(range.total / rpp);
    var cur   = Math.ceil(range.to / rpp);
    injectStyles();
    var strip = document.createElement('span'); strip.id = DASH_STRIP;

    function goPage(target) {
      var diff = target - cur; if (diff === 0) return;
      var area = navEl.closest('div') || document.body;
      var btns = area.querySelectorAll('button');
      var nBtn = null, pBtn = null;
      btns.forEach(function (b) {
        var txt = b.textContent.trim(), lbl = (b.getAttribute('aria-label') || '').toLowerCase();
        if (txt === '>' || lbl.indexOf('next') !== -1) nBtn = b;
        if (txt === '<' || lbl.indexOf('prev') !== -1) pBtn = b;
      });
      var btn = diff > 0 ? nBtn : pBtn; if (!btn) return;
      var steps = Math.abs(diff), delay = 0;
      for (var i = 0; i < steps; i++) {
        (function () { setTimeout(function () { if (btn) btn.click(); }, delay); })();
        delay += 180;
      }
      setTimeout(function () {
        var old = document.getElementById(DASH_STRIP); if (old) old.remove();
        navEl.removeAttribute(ENH_ATTR);
      }, delay + 350);
    }

    function dBtn(label, onClick, active, disabled) {
      var b = document.createElement('button');
      b.className = 'soc-dpg' + (active ? ' soc-dpg-active' : '');
      b.textContent = label; b.disabled = !!disabled;
      if (!disabled && !active && onClick) b.addEventListener('click', onClick);
      return b;
    }
    function dDots() { var s = document.createElement('span'); s.className = 'soc-ddots'; s.textContent = '…'; return s; }

    strip.appendChild(dBtn('«', cur <= 1 ? null : function () { goPage(1); }, false, cur <= 1));
    var shown = [];
    for (var p = Math.max(1, cur - 2); p <= Math.min(pages, cur + 2); p++) shown.push(p);
    if (shown[0] !== 1) {
      strip.appendChild(dBtn('1', function () { goPage(1); }, cur === 1, false));
      if (shown[0] > 2) strip.appendChild(dDots());
    }
    shown.forEach(function (pg) {
      (function (pg) { strip.appendChild(dBtn(String(pg), pg === cur ? null : function () { goPage(pg); }, pg === cur, false)); })(pg);
    });
    if (shown[shown.length - 1] !== pages) {
      if (shown[shown.length - 1] < pages - 1) strip.appendChild(dDots());
      strip.appendChild(dBtn(String(pages), cur === pages ? null : function () { goPage(pages); }, cur === pages, false));
    }
    strip.appendChild(dBtn('»', cur >= pages ? null : function () { goPage(pages); }, false, cur >= pages));
    navEl.appendChild(strip);
  }

  function scanDashboard() {
    if (!isDashboard()) return;
    if (document.getElementById(DASH_STRIP)) return;
    var result = findRangeEl(); if (!result) return;
    var el = result.node.parentElement, nav = null;
    for (var i = 0; i < 12 && el; i++) {
      var btns = el.querySelectorAll ? el.querySelectorAll('button') : [];
      var hasNav = false;
      btns.forEach(function (b) {
        var txt = b.textContent.trim(), lbl = (b.getAttribute('aria-label') || '').toLowerCase();
        if (txt === '<' || txt === '>' || lbl.indexOf('prev') !== -1 || lbl.indexOf('next') !== -1) hasNav = true;
      });
      if (hasNav) { nav = el; break; }
      el = el.parentElement;
    }
    if (!nav) nav = result.node.parentElement;
    if (!nav.querySelector('#' + DASH_STRIP)) enhancePanel(nav, result.range);
  }

  /* ═══════════════════════════════════════════════════════
     Master loop
     ═══════════════════════════════════════════════════════ */

  var lastApp = null;

  function tick() {
    var app  = location.pathname;
    var path = app + location.hash;

    if (app !== lastApp) {
      var isInit = lastApp === null;
      lastApp = app;
      var old = document.getElementById(BAR_ID); if (old) old.remove();
      var old2 = document.getElementById(DASH_STRIP); if (old2) old2.remove();
      S.page = 1; S.total = 0; S.rpp = readRpp();
      _wired = false; _rppSynced = false; _navigating = false;
      if (!isInit) { _savedPage = 1; sessionStorage.removeItem(SS_PAGE_KEY); }
      log('app change ->', app, 'isInit=', isInit);
    }

    if (isDiscover()) ensureBar();
    if (isDashboard()) scanDashboard();
  }

  function start() {
    tick();
    setInterval(tick, 500);
    /* close the per-page menu on any click outside it */
    document.addEventListener('click', function () {
      if (!S.menuOpen) return;
      S.menuOpen = false; S.custFocus = false;
      var m = document.querySelector('#' + BAR_ID + ' .soc-rpp-menu'); if (m) m.hidden = true;
    });
    if (window.MutationObserver && document.body) {
      new MutationObserver(function (muts) {
        if (muts.some(function (m) { return m.addedNodes.length > 0; }) && isDashboard()) scanDashboard();
      }).observe(document.body, { childList: true, subtree: true });
    }
  }

  /* expose test helper */
  window._socPgState = function () {
    return {
      S: S, _savedPage: _savedPage, _wired: _wired,
      _rppSynced: _rppSynced, _navigating: _navigating,
      nativeRpp: getNativePageSize(),
      nativePage: getNativeCurrentPage(),
      hits: readHits(),
      nextBtn: !!document.querySelector('[data-test-subj="pagination-button-next"]'),
      prevBtn: !!document.querySelector('[data-test-subj="pagination-button-previous"]'),
      rppBtn:  !!document.querySelector('[data-test-subj="tablePaginationPopoverButton"]')
    };
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
