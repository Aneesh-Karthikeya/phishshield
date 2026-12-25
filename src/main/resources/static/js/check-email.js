"use strict";

const EMAIL_EXAMPLES = {
    netflix: {
        sender: '"Netflix Billing" <billing@netflix-account-update.com>',
        replyTo: "",
        subject: "Your membership is on hold",
        body: "Dear Customer,\n\nWe were unable to process your last payment. Please update your billing information " +
            "within 24 hours or your account will be suspended.\n\nUpdate now: http://netflix-account-update.com/billing\n\nThe Netflix Team"
    },
    paypal: {
        sender: '"PayPal Service" <service@paypal-secure-mail.com>',
        replyTo: "helpdesk.verify2026@gmail.com",
        subject: "URGENT: Unusual activity on your PayPal account",
        body: '<p>Dear valued customer,</p>\n<p>We detected unauthorized activity. Verify your account immediately or it ' +
            'will be permanently closed!!!</p>\n<p><a href="http://185.22.14.9/paypal/login">https://www.paypal.com/verify</a></p>\n' +
            "<p>Open the attached PayPal_Statement.html for details.</p>"
    },
    sms: {
        sender: "",
        replyTo: "",
        subject: "",
        body: "SBI: Dear customer your YONO account will be BLOCKED today. Update your PAN card immediately to continue: " +
            "http://sbi-kyc-update.in/login"
    },
    google: {
        sender: "Google <no-reply@accounts.google.com>",
        replyTo: "",
        subject: "Security alert",
        body: "New sign-in to your Google Account\n\nWe noticed a new sign-in to your Google Account on a Windows device. " +
            "If this was you, you don't need to do anything. If not, we'll help you secure your account.\n\n" +
            "You can also see security activity at\nhttps://myaccount.google.com/notifications"
    }
};

(async () => {
    const user = await PS.init("email");
    if (!user) return;

    const form = document.getElementById("email-form");
    const fields = ["sender", "replyTo", "subject", "body"].reduce((acc, id) => {
        acc[id] = document.getElementById(id);
        return acc;
    }, {});
    const count = document.getElementById("count");
    const button = document.getElementById("submit");
    const message = document.getElementById("message");
    const result = document.getElementById("result");

    const updateCount = () => { count.textContent = fields.body.value.length.toLocaleString(); };
    fields.body.addEventListener("input", updateCount);

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.innerHTML = "";
        const payload = {
            sender: fields.sender.value.trim(),
            replyTo: fields.replyTo.value.trim(),
            subject: fields.subject.value.trim(),
            body: fields.body.value
        };
        if (!payload.body.trim()) {
            PS.showError(message, "Please paste the email message.");
            fields.body.focus();
            return;
        }
        PS.setBusy(button, true, "Analysing...");
        try {
            const scan = await PS.api("/api/scan/email", { method: "POST", body: payload });
            PS.renderResult(result, scan);
            result.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (e) {
            result.innerHTML = "";
            PS.showError(message, e.message);
        } finally {
            PS.setBusy(button, false);
        }
    });

    document.getElementById("clear").addEventListener("click", () => {
        form.reset();
        message.innerHTML = "";
        result.innerHTML = "";
        updateCount();
    });

    document.querySelectorAll(".chip[data-example]").forEach(chip => {
        chip.addEventListener("click", () => {
            const example = EMAIL_EXAMPLES[chip.dataset.example];
            Object.keys(fields).forEach(key => { fields[key].value = example[key]; });
            updateCount();
            form.requestSubmit();
        });
    });
})();
