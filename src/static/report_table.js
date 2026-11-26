// Report page table. The rows come from /report/<date>/rows (JSON, gzipped)
// and only the rows in view are in the page: a day of 20,000 sessions keeps
// a few dozen <tr> instead of 20,000, so loading, scrolling, sorting and
// filtering stay fast. Values come from raw logs and the customer catalog:
// they are written with textContent only, never as HTML.
(function () {
    "use strict";

    var view = document.getElementById("report-view");
    if (!view) return;

    var DATE = view.getAttribute("data-date");
    var TRACE = view.getAttribute("data-trace") === "on";
    var LABELS = {};
    try { LABELS = JSON.parse(view.getAttribute("data-site-labels") || "{}") || {}; } catch (e) { LABELS = {}; }
    var STORE_KEY = "zpa.reportColumns.v1";
    // Also kept in a one-year cookie: the choice survives logout, browser
    // restarts and a browser that blocks localStorage. Column keys only.
    var COOKIE = "zpa_report_cols";
    var COOKIE_MAX_AGE = 365 * 24 * 3600;
    var DEFAULT_PRESET = "medium";
    var OVERSCAN = 15;

    var $ = function (id) { return document.getElementById(id); };
    var meta = $("rt-meta"), toolbar = $("rt-toolbar"), scroller = $("rt-scroll");
    var table = $("rt-table"), colgroup = $("rt-cols"), headRow = $("rt-head"), body = $("rt-body");
    var textIn = $("rt-text"), siteSel = $("rt-site"), matchSel = $("rt-match");
    var countEl = $("rt-count"), colList = $("rt-column-list"), colDetails = $("rt-columns");

    function str(v) { return v === null || v === undefined ? "" : String(v); }
    function list(v) { return Array.isArray(v) ? v.map(str).join(", ") : str(v); }
    function yes(v) { return v ? "yes" : ""; }
    function span(cls, text, title) {
        var s = document.createElement("span");
        s.className = cls;
        s.textContent = text;
        if (title) s.title = title;
        return s;
    }

    // Columns: key, label, group, width (px), presets it belongs to, the value
    // used for display/sort/filter, and an optional richer cell.
    var L = "light", M = "medium", F = "full";
    var COLUMNS = [
        { key: "username", label: "Username", group: "Session", w: 240, in: [L, M, F], get: function (r) { return str(r.username); },
          cell: function (td, r) {
              if (!TRACE) { td.textContent = str(r.username); return; }
              var b = document.createElement("button");
              b.type = "button";
              b.className = "trace-user-link";
              b.textContent = str(r.username);
              b.title = "Trace the whole day for this user";
              b.setAttribute("data-trace-user", str(r.username));
              b.setAttribute("data-trace-date", DATE);
              td.appendChild(b);
          } },
        { key: "date", label: "Date", group: "Session", w: 95, in: [F], get: function (r) { return str(r.date); } },
        { key: "session_start", label: "Start", group: "Session", w: 90, in: [L, M, F], get: function (r) { return str(r.session_start); } },
        { key: "session_end", label: "End", group: "Session", w: 90, in: [L, M, F], get: function (r) { return str(r.session_end); } },
        { key: "end_date", label: "End Date", group: "Session", w: 95, in: [F], get: function (r) { return str(r.end_date); } },
        { key: "duration", label: "Duration", group: "Session", w: 85, in: [L, M, F], get: function (r) { return str(r.duration); } },
        { key: "last_activity", label: "Last Activity", group: "Session", w: 140, in: [M, F], title: "Last time the row received data",
          get: function (r) { return str(r.last_activity); } },
        { key: "end_reason", label: "End Reason", group: "Session", w: 190, in: [L, M, F],
          title: "disconnect, timeout (the broker closed an idle tunnel), attempts, in corso",
          get: function (r) { return str(r.end_reason); },
          cell: function (td, r) {
              td.appendChild(document.createTextNode(str(r.end_reason)));
              if (r.stale_tunnel) {
                  td.appendChild(document.createTextNode(" "));
                  td.appendChild(span("tag-stale", "stale", "Old tunnel kept open until the timeout while a newer row was already active"));
              }
              if (r.attempts) td.appendChild(span("tag-muted", str(r.attempts) + " att."));
          } },
        { key: "sessions", label: "Sessions", group: "Session", w: 80, num: true, in: [F], title: "SessionIDs merged into the row",
          get: function (r) { return Number(r.sessions) || 0; } },
        { key: "attempts", label: "Attempts", group: "Session", w: 80, num: true, in: [F], get: function (r) { return Number(r.attempts) || 0; } },
        { key: "track_id", label: "Track ID", group: "Session", w: 190, in: [F], get: function (r) { return str(r.track_id); } },
        { key: "parallel_to", label: "Parallel To", group: "Session", w: 190, in: [F], get: function (r) { return list(r.parallel_to); } },
        { key: "stale_tunnel", label: "Stale Tunnel", group: "Session", w: 90, in: [F], get: function (r) { return yes(r.stale_tunnel); } },

        { key: "main_public_ip", label: "Main Public IP", group: "Network", w: 150, in: [M, F],
          get: function (r) { return str(r.main_public_ip || r.probe_public_ip); },
          cell: function (td, r) {
              if (r.main_public_ip || !r.probe_public_ip) { td.textContent = str(r.main_public_ip); return; }
              td.appendChild(span("tag-muted", str(r.probe_public_ip) + " (probe)", "Egress IP from the probe before a Private Service Edge session"));
          } },
        { key: "other_public_ips", label: "Other Public IPs", group: "Network", w: 160, in: [F], get: function (r) { return list(r.other_public_ips); } },
        { key: "main_private_ip", label: "Main Private IP", group: "Network", w: 135, in: [L, M, F], get: function (r) { return str(r.main_private_ip); } },
        { key: "other_private_ips", label: "Other Private IPs", group: "Network", w: 160, in: [F], get: function (r) { return list(r.other_private_ips); } },
        { key: "trusted_network", label: "Trusted Net", group: "Network", w: 140, in: [M, F], get: function (r) { return str(r.trusted_network); } },
        { key: "via_pse", label: "Via PSE", group: "Network", w: 75, in: [F], title: "A Private Service Edge leg was seen for the row",
          get: function (r) { return yes(r.via_pse); } },
        { key: "probe_public_ip", label: "Probe Public IP", group: "Network", w: 140, in: [F], get: function (r) { return str(r.probe_public_ip); } },
        { key: "city", label: "City", group: "Network", w: 110, in: [M, F], get: function (r) { return str(r.city); } },
        { key: "country", label: "Country", group: "Network", w: 75, in: [F], get: function (r) { return str(r.country); } },

        { key: "device", label: "Device", group: "Client", w: 125, in: [L, M, F], get: function (r) { return str(r.device); } },
        { key: "platform", label: "Platform", group: "Client", w: 85, in: [M, F], get: function (r) { return str(r.platform); } },
        { key: "client_version", label: "Version", group: "Client", w: 95, in: [M, F], get: function (r) { return str(r.client_version); } },

        { key: "site", label: LABELS["Site"] || "Site", group: "Site", w: 240, in: [L, M, F], sites: true,
          title: "Site of the main private IP (network catalog, longest prefix)", get: function (r) { return str(r.site); } },
        { key: "site_type", label: "Site Type", group: "Site", w: 100, in: [F], sites: true, get: function (r) { return str(r.site_type); } },
        { key: "site_city", label: LABELS["Site City"] || "Site City", group: "Site", w: 130, in: [M, F], sites: true, get: function (r) { return str(r.site_city); } },
        { key: "site_region", label: LABELS["Site Region"] || "Site Region", group: "Site", w: 150, in: [F], sites: true, get: function (r) { return str(r.site_region); } },
        { key: "site_match", label: "Site Match", group: "Site", w: 115, in: [M, F], sites: true,
          title: "matched, ambiguous, no_match, no_private_ip, not_trusted, catalog_unavailable",
          get: function (r) { return str(r.site_match); },
          cell: function (td, r) {
              var m = str(r.site_match);
              if (!m) return;
              var cls = /^[a-z_]+$/.test(m) ? "tag-site tag-site-" + m : "tag-site";
              td.appendChild(span(cls, m.replace(/_/g, " ")));
          } },
        { key: "other_sites", label: "Other Sites", group: "Site", w: 190, in: [F], sites: true, title: "Sites of the other private IPs of a merged row",
          get: function (r) { return list(r.other_sites); } },

        { key: "bytes_rx", label: "Bytes Rx", group: "Traffic", w: 110, num: true, in: [F], get: function (r) { return Number(r.bytes_rx) || 0; } },
        { key: "bytes_tx", label: "Bytes Tx", group: "Traffic", w: 110, num: true, in: [F], get: function (r) { return Number(r.bytes_tx) || 0; } },

        { key: "logs", label: "Logs", group: "Traffic", w: 70, in: [L, M, F], trace: true, nosort: true, title: "Raw ZPA records behind this row",
          get: function () { return ""; },
          cell: function (td, r) {
              var b = document.createElement("button");
              b.type = "button";
              b.className = "btn btn-sm trace-btn";
              b.textContent = "Trace";
              b.title = "Show the raw records behind this row";
              b.setAttribute("data-trace-user", str(r.username));
              b.setAttribute("data-trace-date", DATE);
              b.setAttribute("data-trace-sids", Array.isArray(r.session_ids) ? r.session_ids.map(str).join(",") : "");
              td.appendChild(b);
          } }
    ];

    // Fields searched by the text filter.
    var SEARCH_KEYS = ["username", "main_public_ip", "main_private_ip", "probe_public_ip", "device", "city", "country",
                       "platform", "client_version", "trusted_network", "end_reason", "track_id",
                       "site", "site_city", "site_region", "site_type"];
    var SEARCH_LISTS = ["other_public_ips", "other_private_ips", "other_sites", "site_candidates"];

    var rows = [], hasSites = false, available = [], selected = [], visibleCols = [];
    var order = [];                 // indexes of the rows that pass the filters, in display order
    var haystack = [], siteSets = [];
    var sortCol = null, sortDir = 1, keyCache = {};
    var rowH = 35, headH = 0, lastStart = -1, lastEnd = -1, pending = false;
    var collator = (window.Intl && Intl.Collator) ? new Intl.Collator(undefined, { numeric: true, sensitivity: "base" }) : null;

    // ---- column selection (per browser) -------------------------------------
    function presetKeys(name) {
        return available.filter(function (c) { return c.in.indexOf(name) !== -1; }).map(function (c) { return c.key; });
    }
    function readCookie() {
        var parts = document.cookie ? document.cookie.split("; ") : [];
        for (var i = 0; i < parts.length; i++) {
            if (parts[i].indexOf(COOKIE + "=") === 0) {
                var v = parts[i].slice(COOKIE.length + 1);
                return /^[a-z_.]+$/.test(v) ? v.split(".") : null;
            }
        }
        return null;
    }
    function writeCookie(keys) {
        var attrs = "; path=/; SameSite=Lax" + (location.protocol === "https:" ? "; Secure" : "");
        document.cookie = keys ? COOKIE + "=" + keys.join(".") + "; max-age=" + COOKIE_MAX_AGE + attrs
                               : COOKIE + "=; max-age=0" + attrs;
    }
    function loadSelection() {
        var saved = null;
        try { saved = JSON.parse(window.localStorage.getItem(STORE_KEY) || "null"); } catch (e) { saved = null; }
        var cols = saved && Array.isArray(saved.cols) ? saved.cols : readCookie();
        var keys = available.map(function (c) { return c.key; });
        if (cols) {
            var ok = cols.filter(function (k) { return keys.indexOf(k) !== -1; });
            if (ok.length) return ok;
        }
        return presetKeys(DEFAULT_PRESET);
    }
    function saveSelection(reset) {
        writeCookie(reset ? null : selected);
        try {
            if (reset) window.localStorage.removeItem(STORE_KEY);
            else window.localStorage.setItem(STORE_KEY, JSON.stringify({ cols: selected }));
        } catch (e) { /* blocked storage: the cookie still keeps the choice */ }
    }
    function sameSet(a, b) {
        if (a.length !== b.length) return false;
        for (var i = 0; i < a.length; i++) if (b.indexOf(a[i]) === -1) return false;
        return true;
    }
    function applySelection(keys, reset) {
        selected = keys.slice();
        saveSelection(reset);
        syncColumnPanel();
        buildHeader();
        redraw(true);
    }

    function buildColumnPanel() {
        colList.textContent = "";
        var group = null;
        available.forEach(function (c) {
            if (c.group !== group) {
                group = c.group;
                colList.appendChild(span("rt-group", group));
            }
            var label = document.createElement("label");
            var box = document.createElement("input");
            box.type = "checkbox";
            box.value = c.key;
            label.appendChild(box);
            label.appendChild(document.createTextNode(c.label));
            label.title = c.label;
            colList.appendChild(label);
        });
        colList.addEventListener("change", function () {
            var keys = [];
            Array.prototype.forEach.call(colList.querySelectorAll("input:checked"), function (b) { keys.push(b.value); });
            if (!keys.length) { syncColumnPanel(); return; }    // keep at least one column
            // Keep the report order, whatever the click order.
            applySelection(available.map(function (c) { return c.key; }).filter(function (k) { return keys.indexOf(k) !== -1; }));
        });
        colDetails.querySelectorAll("[data-preset]").forEach(function (b) {
            b.addEventListener("click", function () {
                var p = b.getAttribute("data-preset");
                if (p === "reset") applySelection(presetKeys(DEFAULT_PRESET), true);
                else applySelection(presetKeys(p));
            });
        });
        document.addEventListener("click", function (e) {
            if (colDetails.open && !colDetails.contains(e.target)) colDetails.open = false;
        });
        document.addEventListener("keydown", function (e) {
            if (e.key === "Escape" && colDetails.open) { colDetails.open = false; colDetails.querySelector("summary").focus(); }
        });
    }
    function syncColumnPanel() {
        Array.prototype.forEach.call(colList.querySelectorAll("input"), function (b) {
            b.checked = selected.indexOf(b.value) !== -1;
        });
        colDetails.querySelectorAll("[data-preset]").forEach(function (b) {
            var p = b.getAttribute("data-preset");
            if (p !== "reset") b.setAttribute("aria-pressed", sameSet(presetKeys(p), selected) ? "true" : "false");
        });
        colDetails.querySelector("summary").textContent = "Columns (" + selected.length + "/" + available.length + ")";
    }

    // ---- header -------------------------------------------------------------
    function buildHeader() {
        visibleCols = available.filter(function (c) { return selected.indexOf(c.key) !== -1; });
        colgroup.textContent = "";
        headRow.textContent = "";
        var total = 0;
        visibleCols.forEach(function (c) {
            var col = document.createElement("col");
            col.style.width = c.w + "px";
            colgroup.appendChild(col);
            total += c.w;
            var th = document.createElement("th");
            th.scope = "col";
            if (c.title) th.title = c.title;
            if (c.nosort) {
                th.className = "rt-static";
                th.textContent = c.label;
            } else {
                var b = document.createElement("button");
                b.type = "button";
                b.textContent = c.label;
                b.setAttribute("data-key", c.key);
                th.appendChild(b);
                if (sortCol === c.key) th.setAttribute("aria-sort", sortDir > 0 ? "ascending" : "descending");
            }
            headRow.appendChild(th);
        });
        table.style.width = total + "px";
        headH = headRow.offsetHeight || headH;
    }
    headRow.addEventListener("click", function (e) {
        var b = e.target.closest("button[data-key]");
        if (!b) return;
        var key = b.getAttribute("data-key");
        sortDir = sortCol === key ? -sortDir : 1;
        sortCol = key;
        sortOrder();
        buildHeader();
        scroller.scrollTop = 0;
        redraw(true);
    });

    // ---- filter and sort ----------------------------------------------------
    function columnByKey(key) {
        for (var i = 0; i < COLUMNS.length; i++) if (COLUMNS[i].key === key) return COLUMNS[i];
        return null;
    }
    function sortKeys(col) {
        if (!keyCache[col.key]) {
            keyCache[col.key] = rows.map(function (r) {
                var v = col.get(r);
                return col.num ? v : str(v);
            });
        }
        return keyCache[col.key];
    }
    function sortOrder() {
        var col = sortCol && columnByKey(sortCol);
        if (!col) return;
        var keys = sortKeys(col), dir = sortDir;
        var cmp = col.num ? function (a, b) { return a - b; }
                          : (collator ? collator.compare : function (a, b) { return a < b ? -1 : a > b ? 1 : 0; });
        order.sort(function (a, b) {
            var ka = keys[a], kb = keys[b];
            // Empty values last in both directions.
            if (!col.num && (ka === "") !== (kb === "")) return ka === "" ? 1 : -1;
            return dir * cmp(ka, kb) || a - b;
        });
    }
    function applyFilters() {
        var text = textIn.value.trim().toLowerCase();
        var terms = text ? text.split(/\s+/) : [];
        var site = siteSel.value, match = matchSel.value;
        order = [];
        for (var i = 0; i < rows.length; i++) {
            if (site && siteSets[i].indexOf(site) === -1) continue;
            if (match && str(rows[i].site_match) !== match) continue;
            var ok = true;
            for (var t = 0; t < terms.length; t++) {
                if (haystack[i].indexOf(terms[t]) === -1) { ok = false; break; }
            }
            if (ok) order.push(i);
        }
        sortOrder();
        countEl.textContent = order.length === rows.length ? "" : order.length + " of " + rows.length + " rows";
        scroller.scrollTop = 0;
        redraw(true);
    }
    var filterTimer = null;
    textIn.addEventListener("input", function () {
        clearTimeout(filterTimer);
        filterTimer = setTimeout(applyFilters, 150);
    });
    siteSel.addEventListener("change", applyFilters);
    matchSel.addEventListener("change", applyFilters);

    // ---- virtual rows -------------------------------------------------------
    function spacer(height) {
        var tr = document.createElement("tr");
        tr.className = "rt-spacer";
        tr.setAttribute("aria-hidden", "true");
        var td = document.createElement("td");
        td.colSpan = visibleCols.length || 1;
        td.style.height = height + "px";
        tr.appendChild(td);
        return tr;
    }
    function rowEl(r) {
        var tr = document.createElement("tr");
        if (r.session_end === "In corso") tr.className = "active";
        for (var c = 0; c < visibleCols.length; c++) {
            var col = visibleCols[c], td = document.createElement("td");
            if (col.num) td.className = "rt-num";
            if (col.cell) col.cell(td, r);
            else td.textContent = col.get(r);
            var full = td.textContent;
            if (full && col.w < full.length * 7.5 + 20) td.title = full;   // likely cut by the ellipsis
            tr.appendChild(td);
        }
        return tr;
    }
    function draw() {
        pending = false;
        var n = order.length;
        if (!n) {
            var tr = document.createElement("tr"), td = document.createElement("td");
            td.colSpan = visibleCols.length || 1;
            td.className = "rt-empty";
            td.textContent = rows.length ? "No rows match the filters." : "No sessions in this report.";
            tr.appendChild(td);
            body.textContent = "";
            body.appendChild(tr);
            lastStart = lastEnd = -1;
            return;
        }
        var top = Math.max(0, scroller.scrollTop - headH);
        var start = Math.max(0, Math.floor(top / rowH) - OVERSCAN);
        var end = Math.min(n, Math.ceil((top + scroller.clientHeight) / rowH) + OVERSCAN);
        if (start === lastStart && end === lastEnd) return;
        lastStart = start;
        lastEnd = end;
        var frag = document.createDocumentFragment();
        frag.appendChild(spacer(start * rowH));
        for (var i = start; i < end; i++) frag.appendChild(rowEl(rows[order[i]]));
        frag.appendChild(spacer((n - end) * rowH));
        body.textContent = "";
        body.appendChild(frag);
    }
    function redraw(force) {
        if (force) { lastStart = lastEnd = -1; }
        if (!pending) { pending = true; window.requestAnimationFrame(draw); }
    }
    function measure() {
        // The real row height (font, zoom) keeps scroll position and rows aligned.
        var tr = body.querySelector("tr:not(.rt-spacer)");
        var h = tr ? tr.getBoundingClientRect().height : 0;
        headH = headRow.offsetHeight || headH;
        if (h > 10 && Math.abs(h - rowH) > 0.5) { rowH = h; redraw(true); }
    }
    scroller.addEventListener("scroll", function () { redraw(false); }, { passive: true });
    window.addEventListener("resize", function () { redraw(true); });

    // ---- load ---------------------------------------------------------------
    function fail(msg) {
        meta.textContent = msg;
        meta.classList.add("rt-error");
    }
    function prepare(data) {
        rows = Array.isArray(data.sessions) ? data.sessions : [];
        hasSites = rows.some(function (r) { return r && r.site_match !== undefined; });
        available = COLUMNS.filter(function (c) { return (!c.sites || hasSites) && (!c.trace || TRACE); });

        var names = {}, matches = {};
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i] || (rows[i] = {});
            var parts = [];
            SEARCH_KEYS.forEach(function (k) { if (r[k]) parts.push(str(r[k])); });
            SEARCH_LISTS.forEach(function (k) { if (Array.isArray(r[k])) parts.push(r[k].map(str).join(" ")); });
            haystack.push(parts.join(" ").toLowerCase());
            var s = [];
            if (Array.isArray(r.site_candidates)) s = s.concat(r.site_candidates.map(str));
            if (Array.isArray(r.other_sites)) s = s.concat(r.other_sites.map(str));
            siteSets.push(s);
            s.forEach(function (n) { names[n] = true; });
            if (r.site_match) matches[str(r.site_match)] = true;
        }
        if (hasSites) {
            Object.keys(names).sort(function (a, b) { return a.toLowerCase() < b.toLowerCase() ? -1 : a.toLowerCase() > b.toLowerCase() ? 1 : 0; })
                .forEach(function (n) { siteSel.appendChild(new Option(n, n)); });
            Object.keys(matches).sort().forEach(function (m) { matchSel.appendChild(new Option(m.replace(/_/g, " "), m)); });
            $("rt-site-filter").hidden = false;
        }

        var info = [rows.length + " sessions"];
        if (data.timezone) info.push("Timezone: " + str(data.timezone));
        if (data.generated_at) info.push("Generated: " + str(data.generated_at));
        meta.textContent = info.join(" | ");
        toolbar.hidden = false;

        selected = loadSelection();
        buildColumnPanel();
        syncColumnPanel();
        buildHeader();
        order = rows.map(function (_, i) { return i; });
        draw();
        measure();
    }

    fetch(view.getAttribute("data-rows-url"), { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (resp) {
            var type = resp.headers.get("Content-Type") || "";
            if (resp.redirected || type.indexOf("application/json") === -1) {
                throw new Error("Your session has expired: reload the page to log in again.");
            }
            if (!resp.ok) throw new Error("The report could not be loaded (HTTP " + resp.status + ").");
            meta.textContent = "Preparing the rows...";
            return resp.json();
        })
        .then(prepare)
        .catch(function (err) { fail(err && err.message ? err.message : "The report could not be loaded."); });
})();
