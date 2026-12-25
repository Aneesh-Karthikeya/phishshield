"use strict";

(async () => {
    const user = await PS.init("admin", { adminOnly: true });
    if (!user) return;

    const content = document.getElementById("content");
    let d;
    let allScans;
    try {
        [d, allScans] = await Promise.all([PS.api("/api/admin/overview"), PS.api("/api/admin/scans")]);
    } catch (e) {
        PS.showError(content, e.message);
        return;
    }

    const patterns = d.topRules.length === 0
        ? '<p class="muted">No warning signs have been detected yet.</p>'
        : '<div class="chart-box"><canvas id="rules-chart" aria-label="Most common phishing patterns"></canvas></div>';

    content.innerHTML =
        '<section class="panel"><div class="summary">' +
        '<div><div class="summary__value">' + d.users + '</div><div class="summary__label">registered users</div></div>' +
        '<div><div class="summary__value">' + d.totalScans + '</div><div class="summary__label">total scans</div></div>' +
        '<div><div class="summary__value">' + d.urlScans + " / " + d.emailScans + " / " + d.qrScans +
        '</div><div class="summary__label">links / emails / QR codes</div></div>' +
        '<div><div class="summary__value">' + d.highRisk + '</div><div class="summary__label">high-risk detections</div></div>' +
        "</div>" + PSCharts.breakdownBar(d.safe, d.suspicious, d.highRisk) + "</section>" +

        '<div class="grid-2">' +
        '<section class="panel"><div class="panel__head"><h2>Most common phishing patterns</h2></div>' + patterns + "</section>" +
        '<section class="panel"><div class="panel__head"><h2>Detections this week</h2></div>' +
        '<div class="chart-box"><canvas id="weekly-chart" aria-label="Scans per day this week"></canvas></div></section>' +
        "</div>" +

        '<section class="panel"><div class="panel__head"><h2>Users</h2></div>' +
        '<div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Username</th><th>Role</th>' +
        '<th class="num">Scans</th><th>Joined</th></tr></thead><tbody>' +
        d.userStats.map(u => "<tr><td>" + PS.esc(u.fullName) + '</td><td class="mono">' + PS.esc(u.username) + "</td>" +
            "<td>" + PS.esc(u.role === "ADMIN" ? "Admin" : "User") + '</td><td class="num">' + u.scans + "</td>" +
            "<td>" + PS.esc(PS.formatDate(u.createdAt)) + "</td></tr>").join("") +
        "</tbody></table></div></section>" +

        '<section class="panel"><div class="panel__head"><h2>All scans</h2><p>Latest 500</p></div>' +
        '<div class="filters"><select id="f-type" aria-label="Filter by type"><option value="">All types</option>' +
        '<option value="URL">Links</option><option value="EMAIL">Emails</option><option value="QR">QR codes</option></select>' +
        '<select id="f-level" aria-label="Filter by result"><option value="">All results</option><option value="SAFE">Safe</option>' +
        '<option value="SUSPICIOUS">Suspicious</option><option value="HIGH_RISK">High risk</option></select></div>' +
        '<div id="scan-table"></div></section>';

    const typeFilter = document.getElementById("f-type");
    const levelFilter = document.getElementById("f-level");
    const scanTable = document.getElementById("scan-table");

    function renderScans() {
        const rows = allScans.filter(s => (!typeFilter.value || s.type === typeFilter.value) &&
            (!levelFilter.value || s.riskLevel === levelFilter.value));
        scanTable.innerHTML = rows.length === 0 ? '<p class="empty">No scans match.</p>' :
            '<div class="table-wrap"><table class="table"><thead><tr><th>Date</th><th>User</th><th>Type</th>' +
            '<th>What was checked</th><th class="num">Score</th><th>Result</th><th></th></tr></thead><tbody>' +
            PSCharts.scanRows(rows, { withUser: true }) + "</tbody></table></div>";
    }
    typeFilter.addEventListener("change", renderScans);
    levelFilter.addEventListener("change", renderScans);
    renderScans();

    PSCharts.weekly(document.getElementById("weekly-chart"), d.weekly);
    if (d.topRules.length > 0) {
        new Chart(document.getElementById("rules-chart"), {
            type: "bar",
            data: {
                labels: d.topRules.map(r => r.title),
                datasets: [{ label: "Times detected", data: d.topRules.map(r => r.count), backgroundColor: "#0a7c80" }]
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { beginAtZero: true, ticks: { precision: 0, font: { family: "Plex Mono" } } },
                    y: { grid: { display: false }, ticks: { font: { family: "Plex Sans" } } }
                }
            }
        });
    }
})();
