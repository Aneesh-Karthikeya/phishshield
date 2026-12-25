"use strict";

(async () => {
    const user = await PS.init("dashboard");
    if (!user) return;

    const firstName = (user.fullName || user.username).split(" ")[0];
    document.getElementById("greeting").textContent = "Hello, " + firstName;

    const content = document.getElementById("content");
    let d;
    try {
        d = await PS.api("/api/dashboard");
    } catch (e) {
        PS.showError(content, e.message);
        return;
    }

    const quiz = d.quizAttempts === 0
        ? '<p class="muted">You have not taken the quiz yet. Ten example messages, about five minutes.</p>' +
          '<a class="btn btn--secondary" style="margin-top:14px" href="/quiz.html">Take the quiz</a>'
        : '<div class="summary__value">' + d.bestQuizPercent + '%</div><div class="summary__label">best score from ' +
          d.quizAttempts + (d.quizAttempts === 1 ? " attempt" : " attempts") + "</div>" +
          '<p class="muted small" style="margin-top:10px">Last attempt: ' + d.lastQuizPercent + "%</p>" +
          '<a class="btn btn--secondary" style="margin-top:14px" href="/quiz.html">Try again</a>';

    if (d.totalScans === 0) {
        content.innerHTML =
            '<section class="panel"><div class="empty">' +
            "<h2>No scans yet</h2><p>Paste a suspicious link or email to see how PhishShield explains its risk.</p>" +
            '<a class="btn" href="/check-link.html">Check your first link</a></div></section>' +
            '<section class="panel"><div class="panel__head"><h2>Awareness quiz</h2></div>' + quiz + "</section>";
        return;
    }

    const rules = d.topRules.length === 0 ? '<p class="muted">No warning signs detected yet.</p>'
        : '<ul class="rule-list">' + d.topRules.map(r =>
            "<li><span>" + PS.esc(r.title) + '</span><span class="count">' + r.count + "</span></li>").join("") + "</ul>";

    content.innerHTML =
        '<section class="panel">' +
        '<div class="summary">' +
        '<div><div class="summary__value">' + d.totalScans + '</div><div class="summary__label">total scans</div></div>' +
        '<div><div class="summary__value">' + d.urlScans + '</div><div class="summary__label">links analysed</div></div>' +
        '<div><div class="summary__value">' + d.emailScans + '</div><div class="summary__label">emails analysed</div></div>' +
        '<div><div class="summary__value">' + d.qrScans + '</div><div class="summary__label">QR codes scanned</div></div>' +
        "</div>" + PSCharts.breakdownBar(d.safe, d.suspicious, d.highRisk) + "</section>" +

        '<div class="grid-3-1">' +
        '<section class="panel"><div class="panel__head"><h2>This week</h2><p>Scans per day by result</p></div>' +
        '<div class="chart-box"><canvas id="weekly-chart" aria-label="Scans per day this week"></canvas></div></section>' +
        '<section class="panel"><div class="panel__head"><h2>All results</h2></div>' +
        '<div class="chart-box"><canvas id="risk-chart" aria-label="Results by risk level"></canvas></div></section>' +
        "</div>" +

        '<section class="panel"><div class="panel__head"><h2>Recent scans</h2><a href="/history.html">See all</a></div>' +
        '<div class="table-wrap"><table class="table"><thead><tr><th>Date</th><th>Type</th><th>What was checked</th>' +
        '<th class="num">Score</th><th>Result</th><th></th></tr></thead><tbody>' +
        PSCharts.scanRows(d.recent) + "</tbody></table></div></section>" +

        '<div class="grid-2">' +
        '<section class="panel"><div class="panel__head"><h2>Your most common warning signs</h2></div>' + rules + "</section>" +
        '<section class="panel"><div class="panel__head"><h2>Awareness quiz</h2></div>' + quiz + "</section>" +
        "</div>";

    PSCharts.weekly(document.getElementById("weekly-chart"), d.weekly);
    PSCharts.risk(document.getElementById("risk-chart"), d.safe, d.suspicious, d.highRisk);
})();
