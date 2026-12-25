"use strict";

(async () => {
    const user = await PS.init("history");
    if (!user) return;

    const search = document.getElementById("search");
    const type = document.getElementById("type");
    const level = document.getElementById("level");
    const table = document.getElementById("table");
    const message = document.getElementById("message");
    let scans = [];

    async function load() {
        message.innerHTML = "";
        const params = new URLSearchParams();
        if (type.value) params.set("type", type.value);
        if (level.value) params.set("level", level.value);
        try {
            scans = await PS.api("/api/scans?" + params.toString());
            render();
        } catch (e) {
            PS.showError(message, e.message);
            table.innerHTML = "";
        }
    }

    function render() {
        const q = search.value.trim().toLowerCase();
        const rows = scans.filter(s => !q || s.target.toLowerCase().includes(q));
        if (rows.length === 0) {
            const filtered = q || type.value || level.value;
            table.innerHTML = '<div class="empty"><p>' +
                (filtered ? "No scans match these filters." : "You have not checked anything yet.") + "</p>" +
                (filtered ? "" : '<a class="btn" href="/check-link.html">Check a link</a>') + "</div>";
            return;
        }
        table.innerHTML =
            '<p class="muted small" style="margin-bottom:8px">' + rows.length + (rows.length === 1 ? " scan" : " scans") + "</p>" +
            '<div class="table-wrap"><table class="table"><thead><tr><th>Date</th><th>Type</th><th>What was checked</th>' +
            '<th class="num">Score</th><th>Result</th><th></th></tr></thead><tbody>' +
            rows.map(s =>
                "<tr>" +
                "<td>" + PS.esc(PS.formatDate(s.createdAt)) + "</td>" +
                "<td>" + PS.esc(PS.typeLabel(s.type)) + "</td>" +
                '<td class="target">' + PS.esc(s.target) + "</td>" +
                '<td class="num">' + s.riskScore + "</td>" +
                "<td>" + PS.levelBadge(s.riskLevel, s.riskLabel) + "</td>" +
                '<td class="actions"><a class="btn btn--secondary btn--small" href="/report.html?id=' + encodeURIComponent(s.id) +
                '">Report</a> <button type="button" class="btn btn--danger btn--small" data-delete="' + s.id + '">Delete</button></td>' +
                "</tr>").join("") +
            "</tbody></table></div>";
    }

    table.addEventListener("click", async (event) => {
        const button = event.target.closest("[data-delete]");
        if (!button) return;
        if (!window.confirm("Delete this scan from your history? This cannot be undone.")) return;
        button.disabled = true;
        try {
            await PS.api("/api/scans/" + encodeURIComponent(button.dataset.delete), { method: "DELETE" });
            scans = scans.filter(s => String(s.id) !== button.dataset.delete);
            render();
        } catch (e) {
            PS.showError(message, e.message);
            button.disabled = false;
        }
    });

    search.addEventListener("input", render);
    type.addEventListener("change", load);
    level.addEventListener("change", load);
    load();
})();
