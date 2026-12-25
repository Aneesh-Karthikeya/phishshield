"use strict";

(async () => {
    const user = await PS.init("quiz");
    if (!user) return;

    const CHANNELS = { EMAIL: "Email", SMS: "Text message", WEBSITE: "Website" };
    const ANSWERS = { PHISHING: "Phishing", LEGITIMATE: "Genuine" };

    const start = document.getElementById("start");
    const startButton = document.getElementById("start-button");
    const form = document.getElementById("quiz-form");
    const list = document.getElementById("questions");
    const progress = document.getElementById("progress");
    const submit = document.getElementById("submit");
    const results = document.getElementById("results");
    const message = document.getElementById("message");
    const attempts = document.getElementById("attempts");

    let questions = [];
    const answers = new Map();

    function specimen(q) {
        let meta;
        if (q.channel === "WEBSITE") {
            meta = '<div class="specimen__meta"><div>' + PS.esc(q.sender) + "</div>" +
                (q.subject ? '<div class="muted">' + PS.esc(q.subject) + "</div>" : "") + "</div>";
        } else {
            meta = '<div class="specimen__meta"><div><span>From</span><span class="mono">' + PS.esc(q.sender) + "</span></div>" +
                (q.subject ? "<div><span>Subject</span>" + PS.esc(q.subject) + "</div>" : "") + "</div>";
        }
        return '<div class="specimen specimen--' + PS.esc(q.channel) + '">' + meta +
            '<div class="specimen__body">' + PS.esc(q.message) + "</div></div>";
    }

    async function loadAttempts() {
        try {
            const rows = await PS.api("/api/quiz/attempts");
            attempts.innerHTML = rows.length === 0
                ? '<p class="muted">No attempts yet.</p>'
                : '<ul class="rule-list">' + rows.slice(0, 8).map(a =>
                    "<li><span>" + PS.esc(PS.formatDate(a.createdAt)) + '</span><span class="count">' +
                    a.score + "/" + a.total + " (" + a.percent + "%)</span></li>").join("") + "</ul>";
        } catch (e) {
            attempts.innerHTML = '<p class="muted">' + PS.esc(e.message) + "</p>";
        }
    }

    function updateProgress() {
        progress.textContent = answers.size + " of " + questions.length + " answered";
        submit.disabled = answers.size !== questions.length;
    }

    async function startQuiz() {
        message.innerHTML = "";
        PS.setBusy(startButton, true, "Loading...");
        try {
            questions = await PS.api("/api/quiz/questions?count=10");
        } catch (e) {
            PS.showError(message, e.message);
            PS.setBusy(startButton, false);
            return;
        }
        PS.setBusy(startButton, false);
        if (questions.length === 0) {
            PS.showError(message, "There are no quiz questions yet.");
            return;
        }
        answers.clear();
        list.innerHTML = questions.map((q, i) =>
            '<li class="quiz-item" data-id="' + q.id + '">' +
            '<div class="quiz-item__head"><h3>Message ' + (i + 1) + " of " + questions.length + "</h3>" +
            '<span class="channel">' + PS.esc(CHANNELS[q.channel] || q.channel) + "</span></div>" +
            specimen(q) +
            '<div class="choice" role="group" aria-label="Your answer for message ' + (i + 1) + '">' +
            '<button type="button" data-answer="PHISHING" aria-pressed="false">Phishing</button>' +
            '<button type="button" data-answer="LEGITIMATE" aria-pressed="false">Genuine</button></div>' +
            "</li>").join("");
        start.hidden = true;
        results.hidden = true;
        form.hidden = false;
        updateProgress();
        window.scrollTo({ top: 0 });
    }

    list.addEventListener("click", (event) => {
        const button = event.target.closest("button[data-answer]");
        if (!button) return;
        const item = button.closest(".quiz-item");
        item.querySelectorAll("button[data-answer]").forEach(b => b.setAttribute("aria-pressed", String(b === button)));
        answers.set(Number(item.dataset.id), button.dataset.answer);
        updateProgress();
    });

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.innerHTML = "";
        if (answers.size !== questions.length) {
            PS.showError(message, "Please answer every message before submitting.");
            return;
        }
        PS.setBusy(submit, true, "Checking...");
        try {
            const payload = { answers: questions.map(q => ({ questionId: q.id, answer: answers.get(q.id) })) };
            const r = await PS.api("/api/quiz/submit", { method: "POST", body: payload });
            showResults(r);
        } catch (e) {
            PS.showError(message, e.message);
        } finally {
            PS.setBusy(submit, false);
        }
    });

    function showResults(r) {
        form.hidden = true;
        results.hidden = false;
        results.innerHTML =
            '<section class="panel"><div class="page-head__row"><div>' +
            '<div class="score-line">' + r.score + "/" + r.total + "</div>" +
            '<p style="margin-top:6px">' + PS.esc(r.verdict) + "</p></div>" +
            '<button type="button" class="btn" id="again">Take another quiz</button></div></section>' +
            '<ol class="quiz-list" style="margin-top:18px">' + r.results.map((q, i) =>
                '<li class="quiz-item"><div class="quiz-item__head"><h3>Message ' + (i + 1) + "</h3>" +
                '<span class="channel">' + PS.esc(CHANNELS[q.channel] || q.channel) + "</span></div>" +
                specimen(q) +
                '<div class="review ' + (q.correct ? "review--right" : "review--wrong") + '">' +
                "<strong>" + (q.correct ? "Correct" : "Not quite") + " - this message is " +
                PS.esc(ANSWERS[q.correctAnswer].toLowerCase()) + ".</strong>" +
                (q.correct ? "" : '<span class="muted">You answered ' + PS.esc(ANSWERS[q.yourAnswer]) + ". </span>") +
                "<p>" + PS.esc(q.explanation) + "</p>" +
                (q.clues.length ? "<ul>" + q.clues.map(c => "<li>" + PS.esc(c) + "</li>").join("") + "</ul>" : "") +
                "</div></li>").join("") + "</ol>";
        document.getElementById("again").addEventListener("click", startQuiz);
        window.scrollTo({ top: 0 });
        loadAttempts();
    }

    startButton.addEventListener("click", startQuiz);
    loadAttempts();
})();
