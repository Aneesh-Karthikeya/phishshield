"use strict";

(async () => {
    const user = await PS.init("link");
    if (!user) return;

    const result = document.getElementById("result");
    const tabs = { url: document.getElementById("tab-url"), qr: document.getElementById("tab-qr") };
    const panels = { url: document.getElementById("panel-url"), qr: document.getElementById("panel-qr") };

    function selectTab(name) {
        Object.keys(tabs).forEach(key => {
            tabs[key].setAttribute("aria-selected", String(key === name));
            panels[key].hidden = key !== name;
        });
        result.innerHTML = "";
    }
    tabs.url.addEventListener("click", () => selectTab("url"));
    tabs.qr.addEventListener("click", () => selectTab("qr"));

    // ---------------------------------------------------------- link
    const urlForm = document.getElementById("url-form");
    const urlInput = document.getElementById("url");
    const urlButton = document.getElementById("url-submit");
    const urlMessage = document.getElementById("url-message");

    urlForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        urlMessage.innerHTML = "";
        const url = urlInput.value.trim();
        if (!url) {
            PS.showError(urlMessage, "Please enter a link to check.");
            urlInput.focus();
            return;
        }
        PS.setBusy(urlButton, true);
        try {
            const scan = await PS.api("/api/scan/url", { method: "POST", body: { url } });
            PS.renderResult(result, scan);
            result.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (e) {
            result.innerHTML = "";
            PS.showError(urlMessage, e.message);
        } finally {
            PS.setBusy(urlButton, false);
        }
    });

    document.querySelectorAll(".chip[data-url]").forEach(chip => {
        chip.addEventListener("click", () => {
            urlInput.value = chip.dataset.url;
            urlForm.requestSubmit();
        });
    });

    // Allow /check-link.html?url=... (used by "check again" links)
    const preset = new URLSearchParams(window.location.search).get("url");
    if (preset) {
        urlInput.value = preset;
    }

    // ---------------------------------------------------------- QR code
    const fileInput = document.getElementById("qr-file");
    const dropzone = document.getElementById("dropzone");
    const preview = document.getElementById("qr-preview");
    const qrImage = document.getElementById("qr-image");
    const qrName = document.getElementById("qr-name");
    const qrButton = document.getElementById("qr-submit");
    const qrMessage = document.getElementById("qr-message");
    let selectedFile = null;

    function pickFile(file) {
        qrMessage.innerHTML = "";
        result.innerHTML = "";
        if (!file) return;
        const okType = /^image\/(png|jpe?g|gif|bmp|x-ms-bmp)$/.test(file.type) || /\.(png|jpe?g|gif|bmp)$/i.test(file.name);
        if (!okType) {
            PS.showError(qrMessage, "Please choose a PNG, JPG, GIF or BMP image.");
            return;
        }
        if (file.size > 5 * 1024 * 1024) {
            PS.showError(qrMessage, "The image is too large. Please choose a file under 5 MB.");
            return;
        }
        selectedFile = file;
        if (qrImage.src) URL.revokeObjectURL(qrImage.src);
        qrImage.src = URL.createObjectURL(file);
        qrName.textContent = file.name;
        preview.hidden = false;
    }

    fileInput.addEventListener("change", () => pickFile(fileInput.files[0]));
    ["dragenter", "dragover"].forEach(type => dropzone.addEventListener(type, (e) => {
        e.preventDefault();
        dropzone.classList.add("is-over");
    }));
    ["dragleave", "drop"].forEach(type => dropzone.addEventListener(type, (e) => {
        e.preventDefault();
        dropzone.classList.remove("is-over");
    }));
    dropzone.addEventListener("drop", (e) => pickFile(e.dataTransfer.files[0]));

    document.getElementById("qr-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        qrMessage.innerHTML = "";
        if (!selectedFile) {
            PS.showError(qrMessage, "Please choose a QR code image first.");
            return;
        }
        const form = new FormData();
        form.append("file", selectedFile);
        PS.setBusy(qrButton, true, "Scanning...");
        try {
            const scan = await PS.api("/api/scan/qr", { method: "POST", body: form });
            PS.renderResult(result, scan);
            result.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (e) {
            result.innerHTML = "";
            PS.showError(qrMessage, e.message);
        } finally {
            PS.setBusy(qrButton, false);
        }
    });
})();
