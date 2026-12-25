"use strict";

(async () => {
    const user = await PS.init("history");
    if (!user) return;

    const message = document.getElementById("message");
    const report = document.getElementById("report");
    const id = new URLSearchParams(window.location.search).get("id");

    if (!id || !/^\d+$/.test(id)) {
        PS.showError(message, "No report selected. Open a report from your scan history.");
        return;
    }

    let scan;
    try {
        scan = await PS.api("/api/scans/" + encodeURIComponent(id));
    } catch (e) {
        PS.showError(message, e.message);
        return;
    }

    document.title = "Report #" + scan.id + " - PhishShield";
    document.getElementById("title").textContent = "Scan report #" + scan.id;
    document.getElementById("meta").textContent =
        PS.typeLabel(scan.type) + " checked by " + scan.username + " on " + PS.formatDate(scan.createdAt);

    const input = document.createElement("section");
    input.className = "panel";
    input.innerHTML = '<div class="panel__head"><h2>What was checked</h2></div>' +
        '<div class="specimen"><div class="specimen__body mono">' + PS.esc(scan.inputText) + "</div></div>";

    const resultBox = document.createElement("div");
    resultBox.className = "stack";
    PS.renderResult(resultBox, scan, { showReportLink: false });

    report.append(input, resultBox);

    const actions = document.getElementById("actions");
    actions.hidden = false;
    document.getElementById("print").addEventListener("click", () => window.print());
    document.getElementById("download").href = "/api/scans/" + encodeURIComponent(scan.id) + "/download";
    const deleteButton = document.getElementById("delete");
    deleteButton.addEventListener("click", async () => {
        if (!window.confirm("Delete this scan from the history? This cannot be undone.")) return;
        deleteButton.disabled = true;
        try {
            await PS.api("/api/scans/" + encodeURIComponent(scan.id), { method: "DELETE" });
            window.location.href = "/history.html";
        } catch (e) {
            PS.showError(message, e.message);
            deleteButton.disabled = false;
        }
    });
})();
