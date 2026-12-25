/* =========================================================================
   PhishShield - shared browser code used by every page
   ========================================================================= */
"use strict";

const PS = (() => {

    const BRAND_SVG =
        '<svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">' +
        '<path d="M16 2.5 4.5 7v8.2c0 7.1 4.9 12.4 11.5 14.3 6.6-1.9 11.5-7.2 11.5-14.3V7L16 2.5Z" fill="#4fc3c7"/>' +
        '<path d="M17.6 8.5v9.2a3.6 3.6 0 1 1-7.2 0v-1.4" fill="none" stroke="#0f2537" stroke-width="2.4" stroke-linecap="round"/>' +
        '<path d="M10.4 16.3l-1.9 1.9" stroke="#0f2537" stroke-width="2.4" stroke-linecap="round"/>' +
        '</svg>';

    const NAV = [
        { href: "/index.html", label: "Dashboard", key: "dashboard" },
        { href: "/check-link.html", label: "Check a link", key: "link" },
        { href: "/check-email.html", label: "Check an email", key: "email" },
        { href: "/history.html", label: "Scan history", key: "history" },
        { divider: true },
        { href: "/quiz.html", label: "Awareness quiz", key: "quiz" },
        { href: "/learn.html", label: "Spot the signs", key: "learn" },
        { href: "/admin.html", label: "Admin", key: "admin", admin: true }
    ];

    let currentUser = null;

    /** Escapes text before putting it into HTML (user input is never trusted). */
    function esc(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }

    /** Calls the backend. Throws an Error with a readable message on failure. */
    async function api(path, options = {}) {
        const opts = { credentials: "same-origin", ...options };
        opts.headers = { Accept: "application/json", ...(options.headers || {}) };
        if (opts.body && !(opts.body instanceof FormData) && typeof opts.body !== "string") {
            opts.body = JSON.stringify(opts.body);
            opts.headers["Content-Type"] = "application/json";
        }
        let response;
        try {
            response = await fetch(path, opts);
        } catch (e) {
            throw new Error("Cannot reach the PhishShield server. Is it running?");
        }
        if (response.status === 401 && !path.startsWith("/api/auth/login")) {
            window.location.href = "/login.html";
            throw new Error("Please log in to continue.");
        }
        const type = response.headers.get("content-type") || "";
        const data = type.includes("application/json") ? await response.json() : null;
        if (!response.ok) {
            throw new Error((data && data.error) || "Request failed (" + response.status + ").");
        }
        return data;
    }

    function formatDate(iso) {
        if (!iso) return "";
        const d = new Date(iso);
        if (isNaN(d)) return iso;
        return d.toLocaleString(undefined, { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
    }

    function levelBadge(level, label) {
        return '<span class="level level--' + esc(level) + '">' + esc(label) + "</span>";
    }

    function typeLabel(type) {
        return { URL: "Link", EMAIL: "Email", QR: "QR code" }[type] || type;
    }

    function showError(container, message) {
        container.innerHTML = '<div class="alert alert--error" role="alert">' + esc(message) + "</div>";
    }

    /** Builds the sidebar and checks that the user is logged in. Returns the user. */
    async function init(activeKey, { adminOnly = false } = {}) {
        try {
            currentUser = await api("/api/auth/me");
        } catch (e) {
            if (!String(e.message).includes("log in")) {
                document.body.classList.remove("is-loading");
                const main = document.querySelector(".main");
                if (main) showError(main, e.message);
            }
            return null;
        }
        if (adminOnly && currentUser.role !== "ADMIN") {
            window.location.href = "/index.html";
            return null;
        }
        renderSidebar(activeKey);
        document.body.classList.remove("is-loading");
        return currentUser;
    }

    function renderSidebar(activeKey) {
        const sidebar = document.getElementById("sidebar");
        if (!sidebar) return;
        const links = NAV
            .filter(item => !item.admin || currentUser.role === "ADMIN")
            .map(item => item.divider
                ? '<div class="nav__divider" role="separator"></div>'
                : '<a href="' + item.href + '"' + (item.key === activeKey ? ' aria-current="page"' : "") + ">" + esc(item.label) + "</a>")
            .join("");
        sidebar.innerHTML =
            '<a class="brand" href="/index.html">' + BRAND_SVG + '<span class="brand__name">PhishShield</span></a>' +
            '<nav class="nav" aria-label="Main">' + links + "</nav>" +
            '<div class="sidebar__user">' +
            "<div><strong>" + esc(currentUser.fullName) + '</strong><span class="role">@' + esc(currentUser.username) +
            (currentUser.role === "ADMIN" ? " (admin)" : "") + "</span></div>" +
            '<div class="sidebar__actions"><button type="button" class="link-button" id="change-password">Change password</button>' +
            '<button type="button" class="link-button" id="logout">Log out</button></div></div>';

        document.getElementById("logout").addEventListener("click", async () => {
            try { await api("/api/auth/logout", { method: "POST" }); } finally { window.location.href = "/login.html"; }
        });
        document.getElementById("change-password").addEventListener("click", openPasswordDialog);
    }

    function openPasswordDialog() {
        let dialog = document.getElementById("password-dialog");
        if (!dialog) {
            dialog = document.createElement("dialog");
            dialog.id = "password-dialog";
            dialog.innerHTML =
                '<form method="dialog" id="password-form" novalidate>' +
                "<h2>Change password</h2>" +
                '<div class="field"><label for="pw-current">Current password</label>' +
                '<input type="password" id="pw-current" autocomplete="current-password" required></div>' +
                '<div class="field"><label for="pw-new">New password</label>' +
                '<input type="password" id="pw-new" autocomplete="new-password" minlength="6" required>' +
                '<p class="hint">At least 6 characters.</p></div>' +
                '<div id="pw-message"></div>' +
                '<div class="btn-row"><button type="button" class="btn btn--secondary" id="pw-cancel">Cancel</button>' +
                '<button type="submit" class="btn">Change password</button></div></form>';
            document.body.appendChild(dialog);
            dialog.querySelector("#pw-cancel").addEventListener("click", () => dialog.close());
            dialog.querySelector("#password-form").addEventListener("submit", async (event) => {
                event.preventDefault();
                const message = dialog.querySelector("#pw-message");
                message.innerHTML = "";
                try {
                    await api("/api/auth/password", {
                        method: "POST",
                        body: {
                            currentPassword: dialog.querySelector("#pw-current").value,
                            newPassword: dialog.querySelector("#pw-new").value
                        }
                    });
                    message.innerHTML = '<div class="alert alert--success" role="status">Password changed.</div>';
                    dialog.querySelector("#password-form").reset();
                    setTimeout(() => dialog.close(), 1200);
                } catch (e) {
                    showError(message, e.message);
                }
            });
        }
        dialog.querySelector("#pw-message").innerHTML = "";
        dialog.showModal();
    }

    /**
     * Renders a scan result: score, risk level, a meter that shows how much each
     * warning sign contributed, the itemised list of reasons and advice.
     */
    function renderResult(container, scan, { showReportLink = true } = {}) {
        const warnings = scan.findings.filter(f => f.points > 0);
        const notes = scan.findings.filter(f => f.points === 0);
        const rawTotal = warnings.reduce((sum, f) => sum + f.points, 0);
        const scale = rawTotal > 0 ? scan.riskScore / rawTotal : 0;

        const segments = warnings.map(f =>
            '<span class="meter__seg" style="width:' + (f.points * scale).toFixed(2) + '%" title="' +
            esc(f.title + " (+" + f.points + ")") + '"></span>').join("");

        const summary = warnings.length === 0
            ? "No warning signs found."
            : warnings.length + (warnings.length === 1 ? " warning sign found." : " warning signs found.");

        const ledger = warnings.length === 0
            ? '<p class="ledger__empty">None of the detection rules matched.</p>'
            : '<ol class="ledger">' + warnings.map(f =>
                "<li>" +
                '<span class="ledger__points sev-' + esc(f.severity) + '">+' + f.points + "</span>" +
                '<div><div class="ledger__title">' + esc(f.title) + '</div><p class="ledger__detail">' + esc(f.detail) + "</p></div>" +
                "</li>").join("") +
            '<li class="ledger__total"><span class="ledger__points">' + scan.riskScore + "</span>" +
            '<div><div class="ledger__title">Risk score</div><p class="ledger__detail">' +
            (rawTotal > 100 ? "The warning signs add up to " + rawTotal + " points; the score is capped at 100." :
                "Sum of the points above, on a scale of 0 to 100.") + "</p></div></li></ol>";

        const notesHtml = notes.length === 0 ? "" :
            '<section class="panel"><div class="panel__head"><h2>Other checks</h2></div><ul class="notes">' +
            notes.map(f => "<li><strong>" + esc(f.title) + ".</strong> " + esc(f.detail) + "</li>").join("") +
            "</ul></section>";

        const tips = scan.recommendations.map(t => "<li>" + esc(t) + "</li>").join("");

        container.innerHTML =
            '<section class="verdict verdict--' + esc(scan.riskLevel) + '" aria-live="polite">' +
            '<div class="verdict__score"><div class="verdict__number">' + scan.riskScore + "<small>/100</small></div>" +
            '<div class="verdict__level">' + esc(scan.riskLabel) + "</div></div>" +
            "<div>" +
            '<p class="verdict__target">' + esc(scan.target) + "</p>" +
            '<p class="verdict__summary">' + summary + "</p>" +
            '<div class="meter" role="img" aria-label="Risk score ' + scan.riskScore + ' out of 100">' +
            '<div class="meter__track"><span class="meter__band meter__band--safe"></span>' +
            '<span class="meter__band meter__band--suspicious"></span><span class="meter__band meter__band--high"></span>' +
            '<div class="meter__fill">' + segments + "</div></div>" +
            '<div class="meter__ticks"><span style="left:0">0</span><span style="left:30%">30</span>' +
            '<span style="left:60%">60</span><span style="left:100%">100</span></div></div>' +
            "</div></section>" +
            '<section class="panel"><div class="panel__head"><h2>Why this score</h2></div>' + ledger + "</section>" +
            notesHtml +
            '<section class="panel"><div class="panel__head"><h2>What to do</h2></div><ul class="tips">' + tips + "</ul>" +
            '<p class="disclaimer">This is a rule-based risk assessment, not proof that something is safe or malicious. ' +
            "PhishShield only reads the text - links are never opened.</p>" +
            (showReportLink && scan.id ? '<div class="btn-row" style="margin-top:16px"><a class="btn btn--secondary" href="/report.html?id=' +
                encodeURIComponent(scan.id) + '">Open full report</a></div>' : "") +
            "</section>";
    }

    function setBusy(button, busy, busyText) {
        if (busy) {
            button.dataset.label = button.textContent;
            button.textContent = busyText || "Checking...";
            button.disabled = true;
        } else {
            button.textContent = button.dataset.label || button.textContent;
            button.disabled = false;
        }
    }

    return { api, esc, init, formatDate, levelBadge, typeLabel, showError, renderResult, setBusy,
        get user() { return currentUser; } };
})();
