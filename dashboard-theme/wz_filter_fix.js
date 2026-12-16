/* wz_filter_fix.js - keep Discover results in sync with filter / query changes
 *
 * OSD data-explorer updates the URL via history.replaceState (no 'hashchange'
 * event) and sometimes updates the filter pills without re-running the search,
 * leaving a stale hit count + document table. We POLL the filter/query state
 * (like soc_pagination.js does) and, when it changes, force a fresh fetch.
 *
 * The filter/query state is read with a parenthesis-balanced extractor so it is
 * immune to nested rison and to unrelated churn (isDirty, columns, sort, time).
 */
(function () {
  'use strict';

  if (window.location.pathname.indexOf('/app/data-explorer/discover') === -1) return;

  var FLAG = 'wz_filter_pill_refresh';
  var STORM_KEY = 'wz_filter_reloads';
  var POLL_MS = 400;
  var DEBOUNCE_MS = 700;   /* reload this long after filter changes settle */

  function rawHash() { return decodeURIComponent(window.location.hash || ''); }

  function hasUrlFilters() {
    return /filters:!\([^)]+\)/.test(rawHash());
  }

  function pillsVisible() {
    return document.querySelectorAll('[data-test-subj="filter"], [data-test-subj^="filter filter-"]').length > 0;
  }

  /* extract every "<marker>...)" where the closing ) is paren-balanced.
     marker ends with the opening '(' of the rison group, e.g. "filters:!(" */
  function extractBalanced(s, marker) {
    var out = [];
    var i = 0;
    while (true) {
      var idx = s.indexOf(marker, i);
      if (idx < 0) break;
      var depth = 1;             /* the '(' at the end of marker */
      var j = idx + marker.length;
      while (j < s.length && depth > 0) {
        var c = s.charAt(j);
        if (c === '(') depth++;
        else if (c === ')') depth--;
        j++;
      }
      out.push(s.slice(idx, j));
      i = j;
    }
    return out.join('|');
  }

  /* signature of just the parts that must trigger a refetch:
     all filter arrays (app + global) and the query */
  function stateSig() {
    var h = rawHash();
    return extractBalanced(h, 'filters:!(') + '##' + extractBalanced(h, 'query:(');
  }

  /* (1) on load: filters in URL but pills never render -> reload once */
  function checkPillRender() {
    if (!hasUrlFilters()) return;
    var key = window.location.href;
    if (sessionStorage.getItem(FLAG) === key) return;
    if (!pillsVisible()) {
      sessionStorage.setItem(FLAG, key);
      window.location.reload();
    }
  }

  /* (2) force a fresh fetch. A full reload is the only thing that reliably
     re-queries the document table on this build (count + histogram refetch on
     their own, but the table does not until a reload or a pagination click).
     storm guard: never more than 4 reloads in 10s, so it can't loop. */
  function stormGuard() {
    var now = Date.now(), arr;
    try { arr = JSON.parse(sessionStorage.getItem(STORM_KEY) || '[]'); } catch (e) { arr = []; }
    arr = arr.filter(function (t) { return now - t < 10000; });
    arr.push(now);
    sessionStorage.setItem(STORM_KEY, JSON.stringify(arr));
    return arr.length > 4;
  }
  function doReload() {
    if (stormGuard()) return;
    window.location.reload();
  }

  var lastSig = stateSig();
  var ready = false;
  var debTimer = null;

  window.addEventListener('load', function () {
    setTimeout(checkPillRender, 1800);
    lastSig = stateSig();
    /* ignore OSD's own startup hash normalisation */
    setTimeout(function () { lastSig = stateSig(); ready = true; }, 2500);
  });

  /* POLL (replaceState does not fire hashchange), then DEBOUNCE: reload once,
     shortly after the filter/query changes stop, so rapid clicks are never
     missed and never trigger overlapping reloads. */
  setInterval(function () {
    var cur = stateSig();
    if (!ready) { lastSig = cur; return; }
    if (cur === lastSig) return;
    lastSig = cur;
    clearTimeout(debTimer);
    debTimer = setTimeout(doReload, DEBOUNCE_MS);
  }, POLL_MS);
})();
