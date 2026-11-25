// ZPA Mini-SIEM dashboard behaviour. Kept in a static file (no inline
// scripts or on* handlers) so the Content-Security-Policy can forbid them.
(function () {
    "use strict";

    // On-demand "generate today's report" button: show progress on submit.
    var form = document.getElementById("ondemand-form");
    if (form) {
        var btn = document.getElementById("ondemand-btn");
        form.addEventListener("submit", function () {
            if (btn) {
                btn.disabled = true;
                btn.textContent = "Generating... this may take a moment";
            }
        });
    }

    // Report page: filter rows by site (whole name, main or other sites) and
    // by match outcome. Rows carry data-sites (JSON list) and data-match.
    var siteSel = document.getElementById("site-filter-name");
    var matchSel = document.getElementById("site-filter-match");
    var reportTable = document.getElementById("report-table");
    if (siteSel && matchSel && reportTable) {
        var rows = Array.prototype.slice.call(reportTable.tBodies[0].rows);
        var siteSets = rows.map(function (r) {
            try { return JSON.parse(r.getAttribute("data-sites") || "[]"); } catch (e) { return []; }
        });
        var countEl = document.getElementById("site-filter-count");
        var pending = false;
        var apply = function () {
            pending = false;
            var site = siteSel.value, match = matchSel.value, shown = 0;
            rows.forEach(function (r, i) {
                var ok = (!site || siteSets[i].indexOf(site) !== -1) &&
                         (!match || r.getAttribute("data-match") === match);
                r.hidden = !ok;
                if (ok) shown++;
            });
            if (countEl) countEl.textContent = (site || match) ? shown + " of " + rows.length + " rows" : "";
        };
        var schedule = function () {
            if (!pending) { pending = true; window.requestAnimationFrame(apply); }
        };
        siteSel.addEventListener("change", schedule);
        matchSel.addEventListener("change", schedule);
    }

    // Sites page: filter the data-quality table by category and free text.
    var qCat = document.getElementById("quality-category");
    var qText = document.getElementById("quality-text");
    var qTable = document.getElementById("quality-table");
    if (qCat && qText && qTable) {
        var qRows = Array.prototype.slice.call(qTable.tBodies[0].rows);
        var qFilter = function () {
            var cat = qCat.value, text = qText.value.trim().toLowerCase();
            qRows.forEach(function (r) {
                r.hidden = (cat && r.getAttribute("data-category") !== cat) ||
                           (text && r.textContent.toLowerCase().indexOf(text) === -1);
            });
        };
        qCat.addEventListener("change", qFilter);
        qText.addEventListener("input", qFilter);
    }

    // Click-to-sort for tables marked with class "sortable". Headers with
    // data-nosort are skipped (e.g. the actions column).
    document.querySelectorAll("table.sortable").forEach(function (table) {
        Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th, col) {
            if (th.hasAttribute("data-nosort")) return;
            th.classList.add("sort-header");
            th.addEventListener("click", function () {
                var tbody = table.tBodies[0];
                var rows = Array.from(tbody.rows);
                var asc = table.dataset.sortCol == String(col) ? !(table.dataset.sortAsc === "true") : true;
                rows.sort(function (a, b) {
                    var va = a.cells[col].textContent.trim();
                    var vb = b.cells[col].textContent.trim();
                    var na = parseFloat(va), nb = parseFloat(vb);
                    if (!isNaN(na) && !isNaN(nb)) return asc ? na - nb : nb - na;
                    return asc ? va.localeCompare(vb) : vb.localeCompare(va);
                });
                rows.forEach(function (r) { tbody.appendChild(r); });
                table.dataset.sortCol = col;
                table.dataset.sortAsc = asc;
            });
        });
    });
})();
