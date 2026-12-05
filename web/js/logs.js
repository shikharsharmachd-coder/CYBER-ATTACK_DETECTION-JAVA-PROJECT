// =====================================================================
//  Network logs page, three tabs: browse records, add one record, import CSV
// =====================================================================
setupTabs();

// ---------------- 1. Add one record ----------------
const logForm = document.getElementById("logForm");
const logResult = document.getElementById("logResult");

logForm.addEventListener("submit", (event) => {
    event.preventDefault();

    const values = Object.fromEntries(new FormData(logForm));
    if (!values.source_ip.trim()) {
        toast("Source IP is required.", "error");
        logForm.source_ip.focus();
        return;
    }

    withButton(document.getElementById("logSubmit"), async () => {
        const result = await postForm("/api/logs", values);
        showSingleResult(result);
        loadLogs();
        refreshAlertCount();
    });
});

logForm.addEventListener("reset", () => logResult.replaceChildren());

function showSingleResult(result) {
    if (!result.suspicious) {
        logResult.replaceChildren(el("div", { class: "result-box ok" },
            el("h3", { text: "Record #" + result.log_id + " looks normal" }),
            el("p", { class: "muted", text: "No detection rule matched this record." })));
        return;
    }
    logResult.replaceChildren(el("div", { class: "result-box bad" },
        el("h3", { text: "Record #" + result.log_id + " is suspicious: " + result.detections.length + " rule(s) matched" }),
        el("ul", {}, result.detections.map(d => el("li", {},
            severityBadge(d.severity),
            el("b", { text: d.threat }),
            el("span", { class: "muted", text: d.message + "  (+" + d.risk_points + " risk)" }))))));
}

// ---------------- 2. CSV import ----------------
const fileInput = document.getElementById("csvFile");
const dropzone = document.getElementById("dropzone");
const dropText = document.getElementById("dropText");
const uploadButton = document.getElementById("uploadButton");
const csvResult = document.getElementById("csvResult");
let chosenFile = null;

function chooseFile(file) {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".csv")) {
        toast("Please choose a .csv file.", "error");
        return;
    }
    if (file.size > 2 * 1024 * 1024) {
        toast("The file is larger than 2 MB.", "error");
        return;
    }
    chosenFile = file;
    dropText.replaceChildren(el("span", { class: "file-name", text: file.name }),
        " (" + fmt.bytes(file.size) + ")");
    uploadButton.disabled = false;
}

fileInput.addEventListener("change", () => chooseFile(fileInput.files[0]));

dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragging"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragging"));
dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragging");
    chooseFile(e.dataTransfer.files[0]);
});

uploadButton.addEventListener("click", async () => {
    if (!chosenFile) return;
    await withButton(uploadButton, async () => {
        const result = await uploadCsvText(await chosenFile.text());
        showCsvResult(result);
        chosenFile = null;
        fileInput.value = "";
        dropText.textContent = "Drop a CSV file here or click to choose";
        loadLogs();
        refreshAlertCount();
    });
    uploadButton.disabled = !chosenFile;   // nothing left to upload
});

document.getElementById("demoButton").addEventListener("click", (event) => {
    withButton(event.currentTarget, async () => {
        showCsvResult(await loadDemoData());
        loadLogs();
        refreshAlertCount();
    });
});

function showCsvResult(r) {
    const threats = Object.entries(r.threats);
    csvResult.replaceChildren(el("div", { class: "result-box " + (r.suspicious ? "bad" : "ok") },
        el("h3", { text: `${fmt.number(r.processed)} records analysed, ${fmt.number(r.suspicious)} suspicious`
            + (r.skipped ? `, ${r.skipped} skipped` : "") }),
        threats.length
            ? el("div", { class: "chips" }, threats.map(([name, count]) =>
                el("span", { class: "chip" }, name, el("b", { text: "×" + count }))))
            : el("p", { class: "muted", text: "No threats found in this file." }),
        r.errors.length
            ? el("div", { class: "errors" }, r.errors.map(e => el("div", { text: e })),
                r.skipped > r.errors.length ? el("div", { text: `...and ${r.skipped - r.errors.length} more` }) : null)
            : null));
}

// ---------------- 3. Log browser ----------------
const state = {
    page: 1,
    pageSize: 25,
    days: 0,
    filter: "all",
    ip: new URLSearchParams(location.search).get("ip") || ""   // from "View logs" on the IPs page
};

const ipSearch = document.getElementById("ipSearch");
ipSearch.value = state.ip;

async function loadLogs() {
    const params = new URLSearchParams({
        page: state.page, pageSize: state.pageSize, days: state.days,
        filter: state.filter, ip: state.ip
    });

    let data;
    try {
        data = await api("/api/logs?" + params);
    } catch (error) {
        toast(error.message, "error");
        return;
    }

    const tbody = document.getElementById("logRows");
    const pages = Math.max(1, Math.ceil(data.total / data.pageSize));

    document.getElementById("logCount").textContent = fmt.number(data.total) + " records";
    document.getElementById("pageInfo").textContent = data.total ? `${data.page} / ${pages}` : "";
    document.getElementById("prevPage").disabled = data.page <= 1;
    document.getElementById("nextPage").disabled = data.page >= pages;

    if (data.logs.length === 0) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 4, class: "table-empty", text: "No records match these filters." })));
        return;
    }

    tbody.replaceChildren(...data.logs.flatMap(logRow));
}

/** One table row, plus a hidden detail row that opens on click. */
function logRow(log) {
    const detail = el("tr", { class: "detail hidden" },
        el("td", { colspan: 4 },
            el("dl", { class: "detail-grid" },
                item("Record ID", "#" + log.log_id),
                item("Exact time", log.event_time),
                item("Event", fmt.title(log.event_type)),
                item("Protocol / port", log.protocol + " / " + (log.destination_port ?? "-")),
                item("Bytes", fmt.bytes(log.bytes_transferred)),
                item("Severity", fmt.title(log.severity)),
                item("Risk points", log.risk_points),
                item("User agent", log.user_agent || "-"),
                el("div", { class: "wide" }, el("dt", { text: "Request / payload" }),
                    el("dd", {}, el("code", { text: log.request_data || "-" }))),
                el("div", { class: "wide" }, el("dt", { text: "Detection result" }),
                    el("dd", { text: log.detection_result || "-" })))));

    const row = el("tr", {
        class: "clickable", tabindex: 0, "aria-expanded": "false",
        onclick: toggle, onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } }
    },
        el("td", { class: "time", text: fmt.dateTime(log.event_time) }),
        el("td", { class: "ip", text: log.source_ip }),
        el("td", { class: "hide-sm muted", text: fmt.title(log.event_type) }),
        el("td", {}, log.is_suspicious
            ? el("div", { class: "clip", title: log.detection_result }, severityBadge(log.severity, log.detection_result))
            : el("span", { class: "sev sev-SAFE" }, el("i"), "Normal")));

    function toggle() {
        const open = detail.classList.toggle("hidden");
        row.setAttribute("aria-expanded", String(!open));
    }
    return [row, detail];
}

function item(label, value) {
    return el("div", {}, el("dt", { text: label }), el("dd", { text: value }));
}

// filters
document.querySelectorAll("[data-filter]").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", "false"));
        button.setAttribute("aria-pressed", "true");
        state.filter = button.dataset.filter;
        state.page = 1;
        loadLogs();
    });
});
document.getElementById("daysFilter").addEventListener("change", (e) => { state.days = e.target.value; state.page = 1; loadLogs(); });
document.getElementById("pageSize").addEventListener("change", (e) => { state.pageSize = e.target.value; state.page = 1; loadLogs(); });

let searchTimer;
ipSearch.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
        const value = ipSearch.value.trim();
        if (!/^[0-9a-fA-F.:]*$/.test(value)) return;     // only IP characters
        state.ip = value;
        state.page = 1;
        loadLogs();
    }, 300);
});

document.getElementById("prevPage").addEventListener("click", () => { state.page--; loadLogs(); });
document.getElementById("nextPage").addEventListener("click", () => { state.page++; loadLogs(); });

loadLogs();
