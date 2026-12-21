/*
 * ZPA Mini-SIEM: "Log trace" drawer.
 *
 * Opens from any element carrying data-trace-user (plus data-trace-date and,
 * for a report row, data-trace-sids) and shows every raw ZPA record of that
 * user and day, the track it built and why SessionIDs were merged.
 * Data: GET /report/<date>/trace?user=U (see log_trace.py).
 *
 * Sections:
 *   2. Transport       fetchTrace(date, user) -> Promise<json>
 *   3. DOM helpers     createElement / textContent only, never innerHTML with data
 *   4. State           one object, re-render on change
 *   5. Renderers       header, banner, timeline, tracks, merge decisions, sessions, records
 *   6. Exports         Excel from the server; CSV / .log / .json as client-side Blobs
 *   7. Drawer          open / close / focus trap / Esc
 *   8. Wire-up         one delegated click handler driven by data-action attributes
 *
 * CSP: no inline handlers, no innerHTML with data (raw values are untrusted).
 * Timeline positions use element.style (CSSOM), allowed without 'unsafe-inline'.
 */
(function (global) {
  'use strict';

  /* ===================================================================== */
  /* 2. Transport                                                          */
  /* ===================================================================== */

  function fetchTrace(date, user) {
    var url = '/report/' + encodeURIComponent(date) + '/trace?user=' + encodeURIComponent(user);
    return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (res) {
        var type = res.headers.get('Content-Type') || '';
        /* An expired session redirects to the HTML login page. */
        if (res.redirected || type.indexOf('application/json') < 0) {
          throw { status: 401, message: 'Your session has expired. Reload the page and log in again.' };
        }
        return res.json().then(function (body) {
          if (res.ok) return body;
          throw {
            status: res.status,
            retryAfter: Number(res.headers.get('Retry-After')) || null,
            message: body.message || ('HTTP ' + res.status),
            requestId: body.request_id || null
          };
        });
      }, function () {
        throw { status: 0, message: 'The dashboard could not be reached. Check the connection and retry.' };
      });
  }

  /* ===================================================================== */
  /* 3. DOM helpers                                                        */
  /* ===================================================================== */

  function append(e, children) {
    if (children == null || children === false) return;
    if (Array.isArray(children)) { children.forEach(function (c) { append(e, c); }); return; }
    if (typeof children === 'string' || typeof children === 'number') { e.appendChild(document.createTextNode(String(children))); return; }
    e.appendChild(children);
  }
  function h(tag, cls, children, attrs) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (attrs) Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    append(e, children);
    return e;
  }
  function btn(cls, label, action, data) {
    var e = h('button', cls, label, { type: 'button', 'data-action': action });
    if (data) Object.keys(data).forEach(function (k) { e.setAttribute('data-' + k, data[k]); });
    return e;
  }
  function chip(cls, label, title) {
    var e = h('span', 'tr-chip ' + (cls || ''), label);
    if (title) e.title = title;
    return e;
  }
  function mono(text, cls) { return h('code', 'tr-mono ' + (cls || ''), text); }
  function trackClass(n) { return n ? 'tk-' + (((n - 1) % 6) + 1) : 'tk-x'; }
  /* the sid, plus the verdict for records of a sid that belong elsewhere */
  function groupKey(r) { return r.track || !/^other day/.test(r.assignment) ? r.sid : r.sid + ' | ' + r.assignment; }
  function trackChip(n, extra) { return chip(trackClass(n) + ' tr-chip-track ' + (extra || ''), n ? 'Track ' + n : 'excluded'); }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function num(n) { return (n == null) ? '' : Number(n).toLocaleString('en-US'); }
  /* the report and the rebuilt tracks spell an open track as "In corso" */
  function sameShape(a, b) {
    return a.status === 'AUTHENTICATED' && b.status === 'AUTHENTICATED' && !b.late &&
      a.public_ip === b.public_ip && a.private_ip === b.private_ip && a.city === b.city &&
      a.trusted === b.trusted && a.version === b.version && a.client_type === b.client_type &&
      a.assignment === b.assignment;
  }
  function endOf(t) { return t.end && t.end !== 'In corso' ? t.end : null; }
  function secOf(t) { if (!t || t.indexOf(' ') >= 0) return 0; var p = t.split(':').map(Number); return p[0] * 3600 + p[1] * 60 + (p[2] || 0); }
  function fmtDur(s) {
    if (s == null) return '';
    s = Math.round(s);
    var hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    if (hh) return hh + ' h ' + mm + ' min';
    if (mm) return mm + ' min ' + ss + ' s';
    return s + ' s';
  }
  function fmtGap(g) {
    if (g == null) return '';
    var a = Math.abs(g);
    var txt = a >= 60 ? fmtDur(a) : a + ' s';
    return g < 0 ? txt + ' before the chain end' : txt + ' after the chain end';
  }
  function shortSid(sid) { return sid.length > 10 ? sid.slice(0, 6) + '…' + sid.slice(-3) : sid; }
  function $(id) { return document.getElementById(id); }

  /* ===================================================================== */
  /* 4. State                                                              */
  /* ===================================================================== */

  var state = {
    open: false, data: null, status: 'idle', error: null,
    scope: 'day',            /* 'day' | track index (number) */
    openerSids: [],          /* session_ids of the report row that opened the drawer */
    filters: { track: 'all', hideExcluded: false, collapsePeriodic: true, text: '', sid: null, raw: false },
    expandedGroups: {}, collapsedGroups: {}, openDiffs: {},
    opener: null, requestToken: 0, retryTimer: null
  };

  var RULES = {
    first: 'First kept session of the day: starts a new track.',
    same_public_ip: 'Merged: gap within 60 s, same trusted network, and the Public IP is already in the chain (same uplink).',
    same_private_ip: 'Merged: gap within 60 s, same trusted network, and the Private IP is already in the chain (client interface unchanged, egress path differs).',
    overlap: 'Merged: the session started before the chain’s running end (tunnel switchover: the new tunnel came up before the old DISCONNECTED landed).',
    gap_too_large: 'New track: the gap from the previous chain end is greater than 60 s.',
    same_uplink: 'Merged: same device with the same Public and Private IP as a segment of the chain; only the Trusted Network differs (two parallel tunnels of one device, one of them without TrustedNetworksNames), so the Trusted Network does not split the row.',
    trusted_network_changed: 'New track: the Trusted Network differs from the chain and the session is not on the same device and uplink (Public and Private IP) of any segment, so the segments are not merged even though the gap is within 60 s.',
    chain_in_progress: 'New track: the previous chain is still open (no DISCONNECTED yet) and the session shares neither its Public nor its Private IP on the same device and trusted network; an open chain absorbs only parallel tunnels of the same uplink.',
    attempt_burst: 'Merged: a connection attempt (no heartbeat, under 240 s, Rx under 50 KB) following other attempts from the same uplink within 20 min; the burst is one row with its attempt count.',
    earlier_track: 'Merged into an earlier track of the same device: the newest track refused the session (another network or device came in between, e.g. a laptop flapping between the office LAN and a phone hotspot), and an earlier track of the same device, still open or ended within the gap, accepts it under the usual rules (detail shows which rule).',
    device_changed:'New track: the session overlaps the chain but comes from another device; a concurrent access is shown, not folded.',
    no_common_ip: 'New track: gap within 60 s, but neither the Public nor the Private IP matches any segment of the chain and there is no overlap.'
  };

  var DIFF_FIELDS = [
    ['start', 'session_start', 'Start'], ['end', 'session_end', 'End'], ['duration', 'duration', 'Duration'],
    ['main_public_ip', 'main_public_ip', 'Main public IP'], ['other_public_ips', 'other_public_ips', 'Other public IPs'],
    ['main_private_ip', 'main_private_ip', 'Main private IP'], ['other_private_ips', 'other_private_ips', 'Other private IPs'],
    ['city', 'city', 'City'], ['device', 'device', 'Device'], ['trusted_network', 'trusted_network', 'Trusted net'],
    ['bytes_rx', 'bytes_rx', 'Bytes Rx'], ['bytes_tx', 'bytes_tx', 'Bytes Tx']
  ];
  function norm(v) { if (v == null) return 'In corso'; if (Array.isArray(v)) return v.join(', '); return String(v); }
  function trackDiff(t) {
    if (!t.report_row) return [];
    var out = [];
    DIFF_FIELDS.forEach(function (f) {
      var a = norm(t[f[0]]), b = norm(t.report_row[f[1]]);
      if (a !== b) out.push({ label: f[2], rebuilt: a, report: b });
    });
    return out;
  }
  function sessionsOf(track) { return state.data.sessions.filter(function (s) { return s.track === track; }); }
  function sessionBySid(sid) { return state.data.sessions.filter(function (s) { return s.sid === sid; })[0]; }
  function trackOf(sid) { var s = sessionBySid(sid); return s ? s.track : null; }

  /* ===================================================================== */
  /* 5. Renderers                                                          */
  /* ===================================================================== */

  function renderAll() {
    var d = state.data;
    renderHeader();
    if (!d) return;
    renderBanner();
    var unavailable = d.raw_available === false;
    ['sec-timeline', 'sec-merge', 'sec-sessions', 'sec-records'].forEach(function (id) { $(id).hidden = unavailable; });
    $('trace-nav').hidden = unavailable;
    renderTracks();
    if (unavailable) { $('trace-export').hidden = true; return; }
    renderTimeline();
    renderMerge();
    renderSessions();
    renderRecords();
    renderExportMenu();
  }

  function renderHeader() {
    var d = state.data;
    var meta = $('trace-meta'); clear(meta);
    var scope = $('trace-scope'); clear(scope);
    $('trace-export').hidden = !d;
    if (!d) return;
    $('trace-user').textContent = d.user;
    $('trace-date').textContent = d.date;

    var parts = [];
    if (d.raw_available === false) {
      parts.push(h('span', 'tr-meta-item tr-meta-warn', ['Raw logs purged (retention ended ', d.raw_available_until, ')']));
    } else {
      var srcTitle = d.sources.map(function (s) { return s.file + ': ' + s.covers; }).join('\n');
      parts.push(h('span', 'tr-meta-item', ['Rebuilt now from ', h('abbr', null, d.sources.length + ' log file' + (d.sources.length === 1 ? '' : 's'), { title: srcTitle }),
        ' in ', d.scan_ms < 100 ? '< 0.1' : (d.scan_ms / 1000).toFixed(1), ' s (', d.scanned_at.replace('T', ' '), ')']));
      if (d.raw_available_until) parts.push(h('span', 'tr-meta-item', ['Raw logs kept until ', d.raw_available_until]));
    }
    var rep = d.report || {};
    parts.push(rep.file
      ? h('span', 'tr-meta-item', ['Report ', mono(rep.file), rep.generated_at ? ' generated ' + rep.generated_at.replace('T', ' ') : ''])
      : h('span', 'tr-meta-item tr-meta-warn', 'No report on disk for this day yet'));
    parts.push(h('span', 'tr-meta-item', ['Times in ', d.timezone]));
    append(meta, parts);

    /* scope chips */
    append(scope, h('span', 'tr-scope-label', 'Scope'));
    var dayChip = btn('tr-scope-chip' + (state.scope === 'day' ? ' is-active' : ''), 'Whole day', 'scope', { track: 'day' });
    dayChip.setAttribute('aria-pressed', String(state.scope === 'day'));
    append(scope, dayChip);
    d.tracks.forEach(function (t) {
      var lbl = ['Track ' + t.index, h('span', 'tr-scope-sub', ' ' + t.start.slice(0, 5) + ' to ' + (endOf(t) ? endOf(t).slice(0, 5) : 'open'))];
      var b = btn('tr-scope-chip ' + trackClass(t.index) + (state.scope === t.index ? ' is-active' : ''), lbl, 'scope', { track: String(t.index) });
      b.setAttribute('aria-pressed', String(state.scope === t.index));
      append(scope, b);
    });
  }

  function renderBanner() {
    var d = state.data, box = $('trace-banner'); clear(box);
    if (d.raw_available === false) {
      box.className = 'tr-banner tr-banner-info';
      append(box, [h('strong', null, 'Raw logs for ' + d.date + ' are no longer available.'),
        h('p', null, ['Retention is 30 days (purged after ', d.raw_available_until, '). The rows below are what the report on disk says; they cannot be verified against raw records any more.'])]);
      return;
    }
    if (!d.report || !d.report.file) {
      box.className = 'tr-banner tr-banner-info';
      append(box, [h('strong', null, 'No report on disk for ' + d.date + ' yet.'),
        h('p', null, [d.tracks.length + ' track' + (d.tracks.length === 1 ? '' : 's') + ' rebuilt from ' + num(d.records.length) +
          ' raw records with the same code as the nightly report. This is what the report would contain if it ran now; there is nothing to compare against yet.'])]);
      if (d.truncated) append(box, h('p', 'tr-banner-note', 'Record list truncated by the server; export the raw .log for the complete set.'));
      return;
    }
    var changed = d.tracks.filter(function (t) { return t.report_match === 'changed'; });
    var missing = d.tracks.filter(function (t) { return t.report_match === 'not_in_report'; });
    var reportOnly = d.report_only_rows || [];
    var openerLost = state.openerSids.length && !d.tracks.some(function (t) { return t.session_ids.some(function (s) { return state.openerSids.indexOf(s) >= 0; }); });

    if (!changed.length && !missing.length && !reportOnly.length) {
      box.className = 'tr-banner tr-banner-ok';
      append(box, [h('strong', null, 'Rebuilt view matches the report.'),
        h('p', null, [d.tracks.length + ' track' + (d.tracks.length === 1 ? '' : 's') + ' rebuilt from ' + num(d.records.length) + ' raw records with the same code as the nightly report; every row is identical.'])]);
    } else {
      box.className = 'tr-banner tr-banner-warn';
      var bits = [];
      if (changed.length) bits.push(changed.length + ' track' + (changed.length === 1 ? '' : 's') + ' changed');
      if (missing.length) bits.push(missing.length + ' rebuilt track' + (missing.length === 1 ? '' : 's') + ' not in the report');
      if (reportOnly.length) bits.push(reportOnly.length + ' report row' + (reportOnly.length === 1 ? '' : 's') + ' not rebuilt');
      append(box, h('strong', null, 'Report differs from the view rebuilt now: ' + bits.join(', ') + '.'));
      var ul = h('ul', 'tr-banner-list');
      changed.forEach(function (t) {
        var diffs = trackDiff(t);
        var late = d.records.filter(function (r) { return r.late && t.session_ids.indexOf(r.sid) >= 0; });
        var li = h('li', null, [trackChip(t.index), ' ']);
        append(li, diffs.map(function (x, i) { return [i ? '; ' : '', x.label + ': report says ', h('b', null, x.report), ', rebuilt says ', h('b', null, x.rebuilt)]; }));
        if (late.length) append(li, h('div', 'tr-muted', late.length + ' record' + (late.length === 1 ? '' : 's') + ' received after the report ran (' + ((d.report && d.report.generated_at) || '').replace('T', ' ') + '): #' + late.map(function (r) { return r.n; }).join(', #') + '. The nightly report could not see them.'));
        ul.appendChild(li);
      });
      missing.forEach(function (t) { ul.appendChild(h('li', null, [trackChip(t.index), ' is rebuilt from raw logs but has no matching row in the report.'])); });
      reportOnly.forEach(function (r) {
        var reasons = (r.session_ids || []).map(function (sid) { var s = sessionBySid(sid); return s ? shortSid(sid) + ' is now ' + s.verdict : shortSid(sid) + ' not found in raw logs'; });
        ul.appendChild(h('li', null, [chip('tk-x', 'report only'), ' row ' + r.session_start + ' to ' + r.session_end + ' exists in the report but was not rebuilt' + (reasons.length ? ': ' + reasons.join('; ') : '') + '.']));
      });
      box.appendChild(ul);
    }
    if (openerLost) append(box, h('p', 'tr-banner-note', 'The row you opened is not among the rebuilt tracks; showing the whole day with the report-only row highlighted.'));
    if (d.truncated) append(box, h('p', 'tr-banner-note', 'Record list truncated by the server; export the raw .log for the complete set.'));
  }

  /* --- Timeline ---------------------------------------------------------- */
  function packLanes(items) {
    var rows = [];
    items.forEach(function (it) {
      var placed = false;
      for (var r = 0; r < rows.length && !placed; r++) {
        if (rows[r].every(function (o) { return it.s >= o.e || it.e <= o.s; })) { rows[r].push(it); it.row = r; placed = true; }
      }
      if (!placed) { rows.push([it]); it.row = rows.length - 1; }
    });
    return rows.length;
  }
  function renderTimeline() {
    var d = state.data, box = $('trace-timeline'); clear(box);
    var axis = h('div', 'tr-tl-axis');
    axis.appendChild(h('div', 'tr-tl-lane-label', ''));
    var ax = h('div', 'tr-tl-axis-track');
    for (var hh = 0; hh <= 24; hh += 2) {
      var tick = h('span', 'tr-tl-tick', pad2(hh));
      tick.style.left = (hh / 24 * 100) + '%';
      ax.appendChild(tick);
    }
    axis.appendChild(ax);
    box.appendChild(axis);

    var lanes = d.tracks.map(function (t) { return { label: 'Track ' + t.index, track: t.index, cls: trackClass(t.index), sessions: sessionsOf(t.index), report: t.report_row }; });
    var excluded = d.sessions.filter(function (s) { return !s.track; });
    if (excluded.length) lanes.push({ label: 'Excluded', track: null, cls: 'tk-x', sessions: excluded });

    /* An open session of today ends "now", not at midnight. */
    var dayEnd = d.scanned_at && d.scanned_at.slice(0, 10) === d.date ? secOf(d.scanned_at.slice(11, 19)) : 86400;
    lanes.forEach(function (ln) {
      var items = ln.sessions.map(function (s) {
        var st = secOf(s.start), en = s.end ? secOf(s.end) : dayEnd;
        if (en < st) en = 86400; /* ended after midnight */
        return { s: st, e: Math.max(en, st + 60), sess: s };
      }).sort(function (a, b) { return a.s - b.s; });
      var rows = packLanes(items);
      var lane = h('div', 'tr-tl-lane ' + ln.cls + (state.scope === ln.track ? ' is-selected' : ''));
      var label = btn('tr-tl-lane-label', ln.label, 'scope', { track: ln.track == null ? 'day' : String(ln.track) });
      if (ln.track == null) { label = h('div', 'tr-tl-lane-label', ln.label); }
      lane.appendChild(label);
      var area = h('div', 'tr-tl-area');
      area.style.height = (rows * 18 + (ln.report ? 8 : 0) + 6) + 'px';
      items.forEach(function (it) {
        var s = it.sess;
        var bar = btn('tr-tl-bar' + (s.track ? '' : ' is-excluded') + (state.filters.sid === s.sid ? ' is-focus' : ''), shortSid(s.sid), 'filter-sid', { sid: s.sid });
        bar.style.left = (it.s / 86400 * 100) + '%';
        bar.style.width = (Math.max(it.e - it.s, 60) / 86400 * 100) + '%';
        bar.style.top = (it.row * 18) + 'px';
        bar.title = s.sid + '\n' + s.start + ' to ' + (s.end || 'open') + (s.duration_s != null ? ' (' + fmtDur(s.duration_s) + ')' : '') + '\n' + num(s.records) + ' records, ' + s.verdict;
        if (!s.end) bar.classList.add('is-open');
        area.appendChild(bar);
      });
      if (ln.report) {
        var rs = secOf(ln.report.session_start), re = ln.report.session_end === 'In corso' ? 86400 : secOf(ln.report.session_end);
        var rb = h('div', 'tr-tl-report' + (ln.report.session_end === 'In corso' ? ' is-open' : ''));
        rb.style.left = (rs / 86400 * 100) + '%';
        rb.style.width = (Math.max(re - rs, 60) / 86400 * 100) + '%';
        rb.style.top = (rows * 18 + 2) + 'px';
        rb.title = 'Report row: ' + ln.report.session_start + ' to ' + ln.report.session_end;
        area.appendChild(rb);
      }
      lane.appendChild(area);
      box.appendChild(lane);
    });

    var legend = $('trace-legend'); clear(legend);
    append(legend, [
      h('span', 'tr-legend-item', [h('i', 'tr-legend-swatch tk-1'), 'SessionID segment (click to filter records)']),
      h('span', 'tr-legend-item', [h('i', 'tr-legend-swatch tr-legend-report'), 'span of the report row']),
      h('span', 'tr-legend-item', [h('i', 'tr-legend-swatch tk-x'), 'excluded session']),
      h('span', 'tr-legend-item', [h('i', 'tr-legend-swatch tr-legend-open'), 'no DISCONNECTED (open)'])
    ]);
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  /* --- Tracks table ------------------------------------------------------ */
  function matchChip(m) {
    if (m === 'exact') return chip('tr-chip-ok', 'matches report');
    if (m === 'changed') return chip('tr-chip-warn', 'differs');
    if (m === 'not_in_report') return state.data.report && state.data.report.file ? chip('tr-chip-err', 'not in report') : chip('tk-x', 'no report yet');
    return chip('tk-x', 'report only');
  }
  /* Last activity, end reason and reading flags of a track or report row
     (absent on reports generated before these fields existed). */
  function activityCell(t) {
    if (!t.end_reason) return h('span', 'tr-muted', 'n/a');
    var out = [];
    if (t.last_activity) out.push(h('div', null, ['last ', mono(t.last_activity)]));
    out.push(chip(/^timeout/.test(t.end_reason) ? 'tr-chip-warn' : 'tr-chip-rule', t.end_reason));
    if (t.stale_tunnel) out.push(chip('tr-chip-warn', 'stale tunnel'));
    if (t.attempts) out.push(chip('tr-chip-rule', t.attempts + ' attempt' + (t.attempts === 1 ? '' : 's')));
    if (t.via_pse) out.push(chip('tr-chip-rule', 'via PSE'));
    if (t.probe_public_ip) out.push(h('div', 'tr-muted tr-small', 'egress ' + t.probe_public_ip + ' (probe)'));
    if (t.logged_end) out.push(h('div', 'tr-muted tr-small', 'logged end ' + t.logged_end));
    if (t.parallel_to && t.parallel_to.length) out.push(h('div', 'tr-muted tr-small', 'parallel to ' + t.parallel_to.map(shortSid).join(', ')));
    return out;
  }

  function renderTracks() {
    var d = state.data, box = $('trace-tracks'); clear(box);
    $('trace-tracks-title').textContent = d.raw_available === false ? 'Report rows (raw logs no longer available)' : 'Tracks: rebuilt now vs report on disk';
    var table = h('table', 'tr-table tr-tracks-table');
    var hasSite = d.tracks.some(function (t) { return t.site_match; });
    var heads = ['#', 'Vs report', 'Start', 'End', 'Duration', 'Activity', 'Public IP', 'Private IP', 'City', 'Device', 'Trusted net'];
    if (hasSite) heads.push('Site');
    heads.push('Bytes Rx / Tx', 'Sessions');
    var thead = h('thead', null, h('tr', null, heads.map(function (c) { return h('th', null, c); })));
    table.appendChild(thead);
    var tbody = h('tbody');

    d.tracks.forEach(function (t) {
      var diffs = trackDiff(t);
      var tr = h('tr', 'tr-track-row' + (state.scope === t.index ? ' is-selected' : ''), null, { 'data-action': 'scope', 'data-track': String(t.index), tabindex: '0', role: 'button' });
      append(tr, [
        h('td', null, trackChip(t.index)),
        h('td', 'tr-wrap', diffs.length ? [matchChip(t.report_match), ' ', btn('tr-link', (state.openDiffs[t.index] ? 'hide' : 'show') + ' diff', 'diff-toggle', { track: String(t.index) })] : matchChip(t.report_match)),
        h('td', null, mono(t.start)),
        h('td', null, endOf(t) ? mono(endOf(t)) : chip('tr-chip-open', 'In corso')),
        h('td', null, mono(t.duration)),
        h('td', 'tr-wrap', activityCell(t)),
        h('td', null, ipCell(t.main_public_ip, t.other_public_ips)),
        h('td', null, ipCell(t.main_private_ip, t.other_private_ips)),
        h('td', null, t.city),
        h('td', null, t.device),
        h('td', null, t.trusted_network || h('span', 'tr-muted', 'none')),
        hasSite ? h('td', 'tr-wrap', t.site || h('span', 'tr-muted', (t.site_match || '').replace(/_/g, ' ')),
          { title: [t.site_type, t.site_city, t.site_region].filter(Boolean).join(' · ') }) : null,
        h('td', null, mono(num(t.bytes_rx) + ' / ' + num(t.bytes_tx))),
        h('td', 'tr-wrap', t.session_ids.map(function (sid) { return btn('tr-sid ' + trackClass(t.index), shortSid(sid), 'filter-sid', { sid: sid }); }))
      ]);
      tbody.appendChild(tr);
      if (diffs.length && state.openDiffs[t.index]) {
        var dt = h('table', 'tr-diff');
        dt.appendChild(h('thead', null, h('tr', null, [h('th', null, 'Field'), h('th', null, 'Report (on disk)'), h('th', null, 'Rebuilt now')])));
        var db = h('tbody');
        diffs.forEach(function (x) { db.appendChild(h('tr', null, [h('td', null, x.label), h('td', 'tr-diff-old', x.report), h('td', 'tr-diff-new', x.rebuilt)])); });
        dt.appendChild(db);
        var cell = h('td', 'tr-diff-cell', dt, { colspan: String(heads.length) });
        tbody.appendChild(h('tr', 'tr-diff-row', cell));
      }
    });

    (d.report_only_rows || []).forEach(function (r) {
      var hl = (r.session_ids || []).some(function (s) { return state.openerSids.indexOf(s) >= 0; });
      var tr = h('tr', 'tr-track-row is-report-only' + (hl ? ' is-selected' : ''));
      append(tr, [
        h('td', null, chip('tk-x', 'report')),
        h('td', 'tr-wrap', [matchChip('report_only'), (r.session_ids || []).map(function (sid) { var s = sessionBySid(sid); return s ? h('div', 'tr-muted tr-small', 'now ' + s.verdict) : null; })]),
        h('td', null, mono(r.session_start)), h('td', null, mono(r.session_end)), h('td', null, mono(r.duration)),
        h('td', 'tr-wrap', activityCell(r)),
        h('td', null, ipCell(r.main_public_ip, r.other_public_ips)), h('td', null, ipCell(r.main_private_ip, r.other_private_ips)),
        h('td', null, r.city), h('td', null, r.device), h('td', null, r.trusted_network || h('span', 'tr-muted', 'none')),
        h('td', null, mono(num(r.bytes_rx) + ' / ' + num(r.bytes_tx))),
        h('td', 'tr-wrap', (r.session_ids || []).map(function (sid) { var s = sessionBySid(sid); return s ? btn('tr-sid tk-x', shortSid(sid), 'filter-sid', { sid: sid }) : mono(shortSid(sid), 'tr-muted'); }))
      ]);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    box.appendChild(h('div', 'tr-table-wrap', table));
    box.appendChild(h('p', 'tr-muted tr-small', d.raw_available === false
      ? 'Rows copied from the report file; nothing could be rebuilt.'
      : 'Rebuilt rows use the same parser and merge rules as the nightly job (zapp only, auth probes under 5 s dropped, merge gap 60 s, connection attempts grouped). Activity: last time the row received data and why it ended; a stale tunnel is an old tunnel kept open until the timeout while a newer row was already active. Click a row to scope the drawer to that track.'));
  }
  function ipCell(main, others) {
    var out = [mono(main)];
    if (others && others.length) out.push(h('span', 'tr-muted tr-small', ' +' + others.length + ' (' + others.join(', ') + ')'));
    return out;
  }

  /* --- Merge decisions --------------------------------------------------- */
  function renderMerge() {
    var d = state.data, ol = $('trace-merge'); clear(ol);
    var prevTrack = null;
    d.merge_decisions.forEach(function (m, i) {
      var inScope = state.scope === 'day' || state.scope === m.track || (m.action === 'new_track' && prevTrack === state.scope);
      var li = h('li', 'tr-md ' + (m.action === 'merged' ? 'tr-md-merged' : 'tr-md-new') + (inScope ? '' : ' is-dim'));
      var head = h('div', 'tr-md-head', [
        h('span', 'tr-md-step', String(i + 1)),
        btn('tr-sid ' + trackClass(m.track), m.sid, 'filter-sid', { sid: m.sid }),
        h('span', 'tr-md-arrow', m.action === 'merged' ? '→ joins' : '→ starts'),
        trackChip(m.track),
        chip('tr-chip-rule', m.rule.replace(/_/g, ' ')),
        m.gap_s != null ? h('span', 'tr-md-gap', ['gap ', mono((m.gap_s > 0 ? '+' : '') + m.gap_s + ' s'), ' (' + fmtGap(m.gap_s) + ')']) : null
      ]);
      var s = sessionBySid(m.sid);
      var body = h('div', 'tr-md-body', [
        h('div', null, RULES[m.rule] || m.rule),
        m.detail ? h('div', 'tr-muted', m.detail) : null,
        s ? h('div', 'tr-md-facts', [mono(s.start + ' to ' + (s.end || 'open')), ' · ', mono(s.public_ips.join(', ')), ' / ', mono(s.private_ips.join(', ')), ' · ', s.trusted_network || 'no trusted network']) : null
      ]);
      append(li, [head, body]);
      ol.appendChild(li);
      prevTrack = m.track;
    });
    var excl = d.sessions.filter(function (s) { return !s.track; });
    if (excl.length) {
      var li = h('li', 'tr-md tr-md-excluded');
      append(li, [h('div', 'tr-md-head', [h('span', 'tr-md-step', '•'), h('strong', null, excl.length + ' session' + (excl.length === 1 ? '' : 's') + ' never entered the merge step')]),
        h('ul', 'tr-md-excl-list', excl.map(function (s) { return h('li', null, [btn('tr-sid tk-x', s.sid, 'filter-sid', { sid: s.sid }), ' ', s.verdict, ' ', h('span', 'tr-muted', '(' + num(s.records) + ' record' + (s.records === 1 ? '' : 's') + ')')]); }))]);
      ol.appendChild(li);
    }
  }

  /* --- Sessions ---------------------------------------------------------- */
  function renderSessions() {
    var d = state.data, box = $('trace-sessions'); clear(box);
    var all = d.sessions.slice().sort(function (a, b) {
      if (!!a.track !== !!b.track) return a.track ? -1 : 1;
      if (a.track !== b.track) return a.track - b.track;
      return secOf(a.start) - secOf(b.start);
    });
    var shown = state.scope === 'day' ? all : all.filter(function (s) { return s.track === state.scope; });
    var info = h('p', 'tr-muted tr-small', state.scope === 'day'
      ? (all.length === 1 ? 'The only SessionID' : 'All ' + all.length + ' SessionIDs') + ' seen for this user on ' + d.date + ' (kept first, then excluded).'
      : ['Showing ' + shown.length + ' of ' + all.length + ' SessionIDs (scope: track ' + state.scope + '). ', btn('tr-link', 'Show whole day', 'scope', { track: 'day' })]);
    box.appendChild(info);
    var grid = h('div', 'tr-sess-grid');
    shown.forEach(function (s) {
      var card = h('article', 'tr-sess ' + trackClass(s.track) + (state.filters.sid === s.sid ? ' is-focus' : ''));
      append(card, h('header', 'tr-sess-head', [mono(s.sid, 'tr-sess-sid'), trackChip(s.track), s.verdict !== 'kept' ? h('span', 'tr-sess-verdict', s.verdict) : null]));
      var dl = h('dl', 'tr-kv');
      function kv(k, v) { dl.appendChild(h('dt', null, k)); dl.appendChild(h('dd', null, v)); }
      kv('Time', [mono(s.start), ' to ', s.end ? mono(s.end) : chip('tr-chip-open', 'open'), s.duration_s != null ? h('span', 'tr-muted', ' (' + fmtDur(s.duration_s) + ')') : null]);
      kv('Records', [num(s.records), h('span', 'tr-muted', ' raw')]);
      kv('Client', s.client_type + ' ' + s.version);
      kv('Public IP', mono(s.public_ips.join(', ')));
      kv('Private IP', mono(s.private_ips.join(', ')));
      kv('City', s.cities.join(', '));
      kv('Trusted net', s.trusted_network || h('span', 'tr-muted', 'none'));
      kv('Host', s.hostname);
      append(card, dl);
      append(card, h('footer', 'tr-sess-foot', btn('tr-link', 'Show its records', 'filter-sid', { sid: s.sid })));
      grid.appendChild(card);
    });
    box.appendChild(grid);
  }

  /* --- Records ----------------------------------------------------------- */
  function populateTrackFilter() {
    var sel = $('f-track'); clear(sel);
    sel.appendChild(h('option', null, 'All tracks', { value: 'all' }));
    state.data.tracks.forEach(function (t) { sel.appendChild(h('option', null, 'Track ' + t.index + ' (' + t.start.slice(0, 5) + ' to ' + (endOf(t) ? endOf(t).slice(0, 5) : 'open') + ')', { value: String(t.index) })); });
    sel.appendChild(h('option', null, 'Excluded only', { value: 'excluded' }));
    sel.value = state.filters.track;
  }
  function recordMatches(r, f, q) {
    if (f.track === 'excluded' ? r.track != null : (f.track !== 'all' && r.track !== Number(f.track))) return false;
    if (f.hideExcluded && r.track == null) return false;
    if (f.sid && r.sid !== f.sid) return false;
    if (q) {
      var hay = [r.time, r.sid, r.status, r.public_ip, r.private_ip, r.city, r.trusted, r.version, r.client_type, r.assignment, String(r.n)].join(' ').toLowerCase();
      if (hay.indexOf(q) < 0 && (!f.raw || r.raw.toLowerCase().indexOf(q) < 0)) return false;
    }
    return true;
  }
  function renderRecords() {
    var d = state.data, f = state.filters;
    var table = $('trace-records');
    var tbody = table.tBodies[0]; clear(tbody);
    table.classList.toggle('show-raw', f.raw);
    $('f-sid-wrap').hidden = !f.sid;
    if (f.sid) $('f-sid').textContent = f.sid;

    var q = f.text.trim().toLowerCase();
    var visible = d.records.filter(function (r) { return recordMatches(r, f, q); });

    /* group by sid in order of first appearance; records of the same sid
       authenticated on another day (re-authenticated tunnel) get their own group */
    var groups = [], bySid = {};
    visible.forEach(function (r) {
      var key = groupKey(r);
      if (!bySid[key]) { bySid[key] = { key: key, sid: r.sid, recs: [], track: r.track, assignment: r.assignment }; groups.push(bySid[key]); }
      bySid[key].recs.push(r);
    });

    var shownRows = 0, collapsedCount = 0;
    groups.forEach(function (g) {
      var sess = sessionBySid(g.sid);
      var collapsed = !!state.collapsedGroups[g.key];
      var gh = h('tr', 'tr-rec-group ' + trackClass(g.track));
      var cell = h('td', null, null, { colspan: '13' });
      append(cell, [
        (function () { var b = btn('tr-rec-toggle', collapsed ? '▸' : '▾', 'toggle-group', { sid: g.key }); b.setAttribute('aria-label', (collapsed ? 'Expand' : 'Collapse') + ' records of ' + g.sid); b.setAttribute('aria-expanded', String(!collapsed)); return b; })(),
        mono(g.sid, 'tr-rec-sid'),
        trackChip(g.track),
        h('span', 'tr-muted', [num(g.recs.length) + (g.key === g.sid && sess && g.recs.length !== sess.records ? ' of ' + num(sess.records) : '') + ' records', sess && g.key === g.sid ? ', ' + sess.start + ' to ' + (sess.end || 'open') : '']),
        g.track ? null : h('span', 'tr-rec-verdict', g.assignment),
        f.sid === g.sid ? null : btn('tr-link tr-rec-only', 'only this', 'filter-sid', { sid: g.sid })
      ]);
      gh.appendChild(cell);
      tbody.appendChild(gh);
      if (collapsed) { collapsedCount += g.recs.length; return; }

      var expanded = !!state.expandedGroups[g.key];
      var i = 0;
      while (i < g.recs.length) {
        var r = g.recs[i];
        tbody.appendChild(recordRow(r));
        if (f.raw) tbody.appendChild(h('tr', 'tr-rec-raw', h('td', null, h('pre', null, r.raw), { colspan: '13' })));
        shownRows++;
        /* Collapse the following heartbeats: AUTHENTICATED records whose only change is the byte counters. */
        var j = i + 1;
        if (f.collapsePeriodic && !expanded) while (j < g.recs.length && sameShape(g.recs[j - 1], g.recs[j])) j++;
        if (j - i > 1) {
          var run = g.recs.slice(i + 1, j), last = run[run.length - 1];
          var sr = h('tr', 'tr-rec-dups ' + trackClass(g.track));
          var sc = h('td', null, null, { colspan: '13' });
          append(sc, [h('span', 'tr-rec-dups-dot'), '+' + num(run.length) + ' periodic AUTHENTICATED heartbeat' + (run.length === 1 ? '' : 's') +
            ' (same IPs, network and version; only counters change), ' + run[0].time + ' to ' + last.time +
            ', last Rx ' + num(last.bytes_rx) + ' / Tx ' + num(last.bytes_tx) + ' ',
            btn('tr-link', 'show them', 'expand-dups', { sid: g.key })]);
          sr.appendChild(sc);
          tbody.appendChild(sr);
          collapsedCount += run.length;
        }
        i = j;
      }
    });

    if (d.raw_available !== false) renderExportMenu();
    var filteredOut = d.records.length - visible.length;
    $('f-count').textContent = 'Showing ' + num(shownRows) + ' of ' + num(d.records.length) + ' records' +
      (collapsedCount ? ' (' + num(collapsedCount) + ' collapsed' : '') + (filteredOut ? (collapsedCount ? ', ' : ' (') + num(filteredOut) + ' filtered out' : '') + ((collapsedCount || filteredOut) ? ')' : '') + '.';
    if (!visible.length) tbody.appendChild(h('tr', null, h('td', 'tr-empty', 'No records match the current filters.', { colspan: '13' })));
  }
  function recordRow(r) {
    var tr = h('tr', 'tr-rec' + (r.duplicate ? ' is-dup' : '') + (r.late ? ' is-late' : '') + (r.track ? '' : ' is-excluded'));
    append(tr, [
      h('td', 'tr-rec-n', mono(String(r.n))),
      h('td', null, [mono(r.day && r.day !== state.data.date ? r.day + ' ' + r.time : r.time), r.late ? chip('tr-chip-late', 'late', 'Received after the report was generated') : null]),
      h('td', null, [h('i', 'tr-dot ' + trackClass(r.track)), mono(shortSid(r.sid), 'tr-rec-sidshort')], { title: r.sid }),
      h('td', null, chip(r.status === 'AUTHENTICATED' ? 'tr-chip-auth' : 'tr-chip-disc', r.status === 'AUTHENTICATED' ? 'AUTH' : 'DISC', r.status)),
      h('td', null, mono(r.public_ip)),
      h('td', null, mono(r.private_ip)),
      h('td', null, r.city),
      h('td', null, r.trusted || h('span', 'tr-muted', 'none')),
      h('td', 'tr-num', mono(num(r.bytes_rx))),
      h('td', 'tr-num', mono(num(r.bytes_tx))),
      h('td', null, mono(r.version)),
      h('td', null, r.client_type),
      h('td', null, r.track ? trackChip(r.track) : chip('tk-x', r.assignment))
    ]);
    return tr;
  }

  /* ===================================================================== */
  /* 6. Exports                                                            */
  /* ===================================================================== */

  function csvCell(v) {
    var s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = '\'' + s;         /* neutralise spreadsheet formula injection */
    return '"' + s.replace(/"/g, '""') + '"';
  }
  function download(name, content, type) {
    var blob = new Blob([content], { type: type });
    var url = URL.createObjectURL(blob);
    var a = h('a', null, null, { href: url, download: name });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  function scopeSuffix() { return state.scope === 'day' ? '' : '_track' + state.scope; }
  function fileBase() { return 'zpa-trace_' + state.data.date + '_' + state.data.user.replace(/[^A-Za-z0-9.@_-]/g, '_'); }
  /* records in the current scope (selected track, or the whole day), ignoring the table filters */
  function scopedRecords() { return state.scope === 'day' ? state.data.records : state.data.records.filter(function (r) { return r.track === state.scope; }); }
  function xlsxUrl() {
    return '/report/' + encodeURIComponent(state.data.date) + '/trace.xlsx?user=' + encodeURIComponent(state.data.user) + (state.scope === 'day' ? '' : '&track=' + state.scope);
  }
  function exportRecords(mode) {
    var cols = ['n', 'time', 'sid', 'status', 'public_ip', 'private_ip', 'city', 'trusted', 'bytes_rx', 'bytes_tx', 'version', 'client_type', 'track', 'assignment', 'duplicate', 'late', 'raw'];
    var q = state.filters.text.trim().toLowerCase();
    var rows = mode === 'filtered' ? state.data.records.filter(function (r) { return recordMatches(r, state.filters, q); }) : scopedRecords();
    var lines = [cols.join(',')].concat(rows.map(function (r) { return cols.map(function (c) { return csvCell(r[c] == null ? '' : r[c]); }).join(','); }));
    download(fileBase() + (mode === 'filtered' ? '_records-filtered.csv' : '_records' + scopeSuffix() + '.csv'), '﻿' + lines.join('\r\n'), 'text/csv;charset=utf-8');
  }
  function exportRaw() { download(fileBase() + scopeSuffix() + '.log', scopedRecords().map(function (r) { return r.raw; }).join('\n') + '\n', 'text/plain;charset=utf-8'); }
  function exportJson() { download(fileBase() + '.json', JSON.stringify(state.data, null, 2), 'application/json'); }
  function exportXlsx() {
    /* Built server-side from the cached scan. Fetched rather than navigated so
       that an error (busy, expired session) shows a toast instead of
       replacing the page with JSON. */
    var url = xlsxUrl(), name = fileBase() + scopeSuffix() + '.xlsx';
    toast('Preparing the Excel file (Records, Sessions, Tracks, Merge decisions)...');
    fetch(url, { credentials: 'same-origin' }).then(function (res) {
      var type = res.headers.get('Content-Type') || '';
      if (res.ok && type.indexOf('spreadsheetml') >= 0) return res.blob().then(function (b) { download(name, b, type); toast('Excel file downloaded.'); });
      if (res.status === 503) return toast('The server is busy with another scan. Retry in a few seconds.');
      if (res.redirected || type.indexOf('text/html') >= 0) return toast('Your session has expired. Reload the page and log in again.');
      return res.json().then(function (b) { toast('Excel export failed: ' + (b.message || ('HTTP ' + res.status)) + (b.request_id ? ' (request id ' + b.request_id + ')' : '')); },
        function () { toast('Excel export failed (HTTP ' + res.status + ').'); });
    }, function () { toast('The dashboard could not be reached. Retry.'); });
  }
  var toastTimer = null;
  function toast(msg) {
    var t = $('trace-toast'); t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.hidden = true; }, 6000);
  }
  function renderExportMenu() {
    var d = state.data; if (!d) return;
    var scopeTxt = state.scope === 'day' ? 'whole day (' + num(d.records.length) + ' records)' : 'track ' + state.scope + ' (' + num(scopedRecords().length) + ' records)';
    $('trace-export-scope').textContent = scopeTxt;
    $('trace-export-xlsx').setAttribute('href', xlsxUrl());
    var q = state.filters.text.trim().toLowerCase();
    var n = d.records.filter(function (r) { return recordMatches(r, state.filters, q); }).length;
    $('trace-export-filtered').textContent = num(n) + ' rows with the current filters';
  }

  /* ===================================================================== */
  /* 7. Drawer: open / close / states / focus                              */
  /* ===================================================================== */

  function drawer() { return $('trace-drawer'); }

  function openTrace(opts) {
    var date = opts.date, user = opts.user, sids = opts.sids || [];
    state.open = true; state.data = null; state.error = null; state.openerSids = sids; state.opener = opts.opener || document.activeElement;
    state.scope = 'day';
    state.filters = { track: 'all', hideExcluded: false, collapsePeriodic: true, text: '', sid: null, raw: false };
    state.expandedGroups = {}; state.collapsedGroups = {}; state.openDiffs = {};
    syncFilterInputs();
    $('trace-user').textContent = user;
    $('trace-date').textContent = date;
    drawer().hidden = false; $('trace-backdrop').hidden = false;
    $('trace-nav').hidden = true; /* shown again by renderAll once data is in */
    document.body.classList.add('tr-drawer-open');
    renderHeader();
    setStatus('loading', { user: user, date: date });
    $('trace-close').focus();
    load(date, user);
  }

  function load(date, user) {
    var token = ++state.requestToken;
    fetchTrace(date, user).then(function (json) {
      if (token !== state.requestToken || !state.open) return;
      state.data = json;
      /* initial scope: the track that contains any of the opener's session_ids */
      var hit = json.tracks.filter(function (t) { return t.session_ids.some(function (s) { return state.openerSids.indexOf(s) >= 0; }); })[0];
      state.scope = hit ? hit.index : 'day';
      state.filters.track = hit ? String(hit.index) : 'all';
      populateTrackFilter();
      setStatus('ready');
      renderAll();
      if (hit) state.openDiffs[hit.index] = trackDiff(hit).length > 0, renderTracks();
      $('trace-body').scrollTop = 0;
    }, function (err) {
      if (token !== state.requestToken || !state.open) return;
      state.error = err || {};
      setStatus(err && err.status === 503 ? 'busy' : 'error', { user: user, date: date, err: err });
    });
  }

  function setStatus(status, ctx) {
    state.status = status;
    var box = $('trace-state'); clear(box);
    var content = $('trace-content');
    if (state.retryTimer) { clearInterval(state.retryTimer); state.retryTimer = null; }
    if (status === 'ready') { box.hidden = true; content.hidden = false; return; }
    content.hidden = true; box.hidden = false;
    if (status === 'loading') {
      box.className = 'tr-state tr-state-loading';
      append(box, [h('div', 'tr-spinner', null, { 'aria-hidden': 'true' }),
        h('p', 'tr-state-title', 'Scanning raw logs for ' + ctx.user + ' on ' + ctx.date),
        h('p', 'tr-muted', 'Reading the day’s syslog files (and those of the next days, for sessions still open at the rotation) and rebuilding the rows with the report code. It can take a while: the time depends on how many log records there are.'),
        h('div', 'tr-skel', [h('div', 'tr-skel-line w60'), h('div', 'tr-skel-line w90'), h('div', 'tr-skel-line w80'), h('div', 'tr-skel-line w40')])]);
    } else if (status === 'busy') {
      box.className = 'tr-state tr-state-busy';
      var wait = (ctx.err && ctx.err.retryAfter) || 5;
      var cd = h('span', null, String(wait));
      append(box, [h('p', 'tr-state-title', 'The server is busy'),
        h('p', null, [(ctx.err && ctx.err.message) || 'Another trace scan is running.', ' Only one scan runs at a time to protect the collector. Retrying automatically in ', cd, ' s.']),
        h('p', null, [btn('btn', 'Retry now', 'retry'), ' ', btn('btn tr-btn-ghost', 'Close', 'close')])]);
      state.retryTimer = setInterval(function () {
        wait -= 1; cd.textContent = String(wait);
        if (wait <= 0) { clearInterval(state.retryTimer); state.retryTimer = null; retry(); }
      }, 1000);
    } else if (status === 'error') {
      box.className = 'tr-state tr-state-error';
      var e = ctx.err || {};
      append(box, [h('p', 'tr-state-title', e.status === 404 ? 'Nothing to trace' : 'Could not build the trace'),
        h('p', null, e.message || 'Unexpected error.'),
        e.requestId ? h('p', 'tr-muted tr-small', ['Request id ', mono(e.requestId), ' (quote it when reporting the problem; details are in /var/log/zpa-siem/app.log).']) : null,
        h('p', null, [btn('btn', 'Retry', 'retry'), ' ', btn('btn tr-btn-ghost', 'Close', 'close')])]);
    }
  }
  function retry() { if (!state.open) return; var u = $('trace-user').textContent, d = $('trace-date').textContent; setStatus('loading', { user: u, date: d }); load(d, u); }

  function closeTrace() {
    state.open = false; state.requestToken++;
    if (state.retryTimer) { clearInterval(state.retryTimer); state.retryTimer = null; }
    drawer().hidden = true; $('trace-backdrop').hidden = true;
    document.body.classList.remove('tr-drawer-open');
    $('trace-export').removeAttribute('open');
    if (state.opener && typeof state.opener.focus === 'function') state.opener.focus();
  }

  function focusables() {
    return Array.prototype.filter.call(drawer().querySelectorAll('button, [href], input, select, textarea, summary, [tabindex]:not([tabindex="-1"])'),
      function (el) { return !el.disabled && el.offsetParent !== null; });
  }
  function onKeydown(e) {
    if (!state.open) return;
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('[role="button"][data-action]')) {
      e.preventDefault(); e.target.click(); return;
    }
    if (e.key === 'Escape') {
      var menu = $('trace-export');
      if (menu.hasAttribute('open')) { menu.removeAttribute('open'); menu.querySelector('summary').focus(); e.preventDefault(); return; }
      e.preventDefault(); closeTrace(); return;
    }
    if (e.key === 'Tab') {
      var f = focusables(); if (!f.length) return;
      var first = f[0], last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !drawer().contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }

  function syncFilterInputs() {
    var f = state.filters;
    $('f-hide-excluded').checked = f.hideExcluded;
    $('f-collapse-periodic').checked = f.collapsePeriodic;
    $('f-text').value = f.text;
    $('f-raw').checked = f.raw;
  }

  function setScope(v) {
    state.scope = v === 'day' ? 'day' : Number(v);
    state.filters.track = v === 'day' ? 'all' : String(v);
    state.filters.sid = null;
    $('f-track').value = state.filters.track;
    renderAll();
  }
  function setSidFilter(sid) {
    state.filters.sid = sid;
    var t = trackOf(sid);
    if (state.scope !== 'day' && t !== state.scope) { state.scope = 'day'; state.filters.track = 'all'; $('f-track').value = 'all'; }
    if (state.filters.track === 'excluded' && t) { state.filters.track = 'all'; $('f-track').value = 'all'; }
    if (state.filters.hideExcluded && !t) { state.filters.hideExcluded = false; $('f-hide-excluded').checked = false; }
    renderAll();
    var target = $('sec-records');
    if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  /* ===================================================================== */
  /* 8. Wire-up                                                            */
  /* ===================================================================== */

  function onClick(e) {
    var openerEl = e.target.closest('[data-trace-user]');
    if (openerEl && !drawer().contains(openerEl)) {
      e.preventDefault();
      openTrace({
        user: openerEl.getAttribute('data-trace-user'),
        date: openerEl.getAttribute('data-trace-date') || document.body.getAttribute('data-report-date'),
        sids: (openerEl.getAttribute('data-trace-sids') || '').split(',').filter(Boolean),
        opener: openerEl
      });
      return;
    }
    if (e.target === $('trace-backdrop')) { closeTrace(); return; }
    var el = e.target.closest('[data-action]');
    if (!el || !drawer().contains(el)) return;
    /* row-level data-action must not swallow clicks on inner buttons */
    var inner = e.target.closest('button, a');
    if (inner && inner !== el && drawer().contains(inner)) return;
    var action = el.getAttribute('data-action');
    switch (action) {
      case 'close': closeTrace(); break;
      case 'retry': retry(); break;
      case 'scope': setScope(el.getAttribute('data-track')); break;
      case 'filter-sid': setSidFilter(el.getAttribute('data-sid')); break;
      case 'clear-sid': state.filters.sid = null; renderAll(); break;
      case 'diff-toggle': { var t = Number(el.getAttribute('data-track')); state.openDiffs[t] = !state.openDiffs[t]; renderTracks(); break; }
      case 'toggle-group': { var s1 = el.getAttribute('data-sid'); state.collapsedGroups[s1] = !state.collapsedGroups[s1]; renderRecords(); break; }
      case 'expand-dups': { state.expandedGroups[el.getAttribute('data-sid')] = true; renderRecords(); break; }
      case 'collapse-all': { state.data.records.forEach(function (r) { state.collapsedGroups[groupKey(r)] = true; }); renderRecords(); break; }
      case 'expand-all': { state.collapsedGroups = {}; renderRecords(); break; }
      case 'nav': { var tg = $(el.getAttribute('data-target')); if (tg) tg.scrollIntoView({ behavior: 'smooth', block: 'start' }); break; }
      case 'export': {
        var kind = el.getAttribute('data-kind');
        if (kind === 'xlsx') { e.preventDefault(); exportXlsx(); }
        else if (kind === 'csv-filtered') exportRecords('filtered');
        else if (kind === 'csv-scope') exportRecords('scope');
        else if (kind === 'raw') exportRaw();
        else if (kind === 'json') exportJson();
        $('trace-export').removeAttribute('open');
        break;
      }
    }
  }

  function onFilterChange(e) {
    var id = e.target.id, f = state.filters;
    if (id === 'f-track') { f.track = e.target.value; renderRecords(); }
    else if (id === 'f-hide-excluded') { f.hideExcluded = e.target.checked; renderRecords(); }
    else if (id === 'f-collapse-periodic') { f.collapsePeriodic = e.target.checked; renderRecords(); }
    else if (id === 'f-raw') { f.raw = e.target.checked; renderRecords(); }
  }
  var textTimer = null;
  function onFilterInput(e) {
    if (e.target.id !== 'f-text') return;
    clearTimeout(textTimer);
    textTimer = setTimeout(function () { state.filters.text = e.target.value; renderRecords(); }, 150);
  }

  function init() {
    if (!document.getElementById('trace-drawer')) return;
    document.addEventListener('click', onClick);
    document.addEventListener('keydown', onKeydown);
    var filters = document.getElementById('trace-filters');
    filters.addEventListener('change', onFilterChange);
    filters.addEventListener('input', onFilterInput);
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
  }
  global.ZpaTrace = { open: openTrace, close: closeTrace };
})(typeof window !== 'undefined' ? window : this);
