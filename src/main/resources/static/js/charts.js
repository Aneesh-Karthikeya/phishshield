"use strict";

/* Chart and table helpers shared by the dashboard and the admin page. */
const RISK_COLORS = { SAFE: "#2e7d4f", SUSPICIOUS: "#a86500", HIGH_RISK: "#c2312f" };

/** Shared chart helpers (also used by the admin page). */
const PSCharts = {
    weekly(canvas, weekly) {
        return new Chart(canvas, {
            type: "bar",
            data: {
                labels: weekly.map(d => d.label),
                datasets: [
                    { label: "Safe", data: weekly.map(d => d.safe), backgroundColor: RISK_COLORS.SAFE },
                    { label: "Suspicious", data: weekly.map(d => d.suspicious), backgroundColor: RISK_COLORS.SUSPICIOUS },
                    { label: "High risk", data: weekly.map(d => d.highRisk), backgroundColor: RISK_COLORS.HIGH_RISK }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom", labels: { boxWidth: 12, font: { family: "Plex Sans" } } } },
                scales: {
                    x: { stacked: true, grid: { display: false }, ticks: { font: { family: "Plex Sans" } } },
                    y: { stacked: true, beginAtZero: true, ticks: { precision: 0, font: { family: "Plex Mono" } } }
                }
            }
        });
    },

    risk(canvas, safe, suspicious, high) {
        return new Chart(canvas, {
            type: "doughnut",
            data: {
                labels: ["Safe", "Suspicious", "High risk"],
                datasets: [{
                    data: [safe, suspicious, high],
                    backgroundColor: [RISK_COLORS.SAFE, RISK_COLORS.SUSPICIOUS, RISK_COLORS.HIGH_RISK],
                    borderWidth: 2,
                    borderColor: "#fff"
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "62%",
                plugins: { legend: { position: "bottom", labels: { boxWidth: 12, font: { family: "Plex Sans" } } } }
            }
        });
    },

    breakdownBar(safe, suspicious, high) {
        const total = safe + suspicious + high;
        if (total === 0) return "";
        const part = (n, level) => n > 0
            ? '<span style="width:' + (n * 100 / total).toFixed(2) + '%;background:' + RISK_COLORS[level] + '"></span>' : "";
        return '<div class="breakdown"><div class="breakdown__bar" role="img" aria-label="' +
            safe + " safe, " + suspicious + " suspicious, " + high + ' high risk">' +
            part(safe, "SAFE") + part(suspicious, "SUSPICIOUS") + part(high, "HIGH_RISK") + "</div>" +
            '<div class="breakdown__legend">' +
            '<span><span class="dot dot--SAFE"></span>' + safe + " safe</span>" +
            '<span><span class="dot dot--SUSPICIOUS"></span>' + suspicious + " suspicious</span>" +
            '<span><span class="dot dot--HIGH_RISK"></span>' + high + " high risk</span></div></div>";
    },

    scanRows(scans, { withUser = false } = {}) {
        return scans.map(s =>
            "<tr>" +
            "<td>" + PS.esc(PS.formatDate(s.createdAt)) + "</td>" +
            (withUser ? "<td>" + PS.esc(s.username) + "</td>" : "") +
            "<td>" + PS.esc(PS.typeLabel(s.type)) + "</td>" +
            '<td class="target">' + PS.esc(s.target) + "</td>" +
            '<td class="num">' + s.riskScore + "</td>" +
            "<td>" + PS.levelBadge(s.riskLevel, s.riskLabel) + "</td>" +
            '<td class="actions"><a href="/report.html?id=' + encodeURIComponent(s.id) + '">Report</a></td>' +
            "</tr>").join("");
    }
};
