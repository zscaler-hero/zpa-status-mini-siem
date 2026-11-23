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
