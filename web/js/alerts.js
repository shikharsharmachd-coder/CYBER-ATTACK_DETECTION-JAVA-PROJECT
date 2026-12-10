// =====================================================================
//  Alerts & attack history page
//  All alerts are loaded once; the filters work in the browser.
// =====================================================================
let allAlerts = [];
let blacklisted = new Set();
let statusFilter = "OPEN";

async function loadAlerts() {
    try {
        const [alerts, ips] = await Promise.all([api("/api/alerts?status=ALL"), api("/api/ips")]);
        allAlerts = alerts;
        blacklisted = new Set(ips.blacklist.map(b => b.ip_address));
    } catch (error) {
        toast(error.message, "error");
        return;
    }

    // counts next to the status buttons
    const open = allAlerts.filter(a => a.status === "OPEN").length;
    document.getElementById("countOPEN").textContent = open;
    document.getElementById("countRESOLVED").textContent = allAlerts.length - open;
    document.getElementById("countALL").textContent = allAlerts.length;

    render();
}

function render() {
    const severity = document.getElementById("severityFilter").value;
    const ip = document.getElementById("ipSearch").value.trim();

    const rows = allAlerts.filter(a =>
        (statusFilter === "ALL" || a.status === statusFilter)
        && (!severity || a.severity === severity)
        && (!ip || a.ip_address.startsWith(ip)));

    const tbody = document.getElementById("alertRows");

    if (rows.length === 0) {
        const text = statusFilter === "OPEN" && allAlerts.length > 0 && !severity && !ip
            ? "No open alerts. Everything has been resolved."
            : "No alerts match these filters.";
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 5, class: "table-empty", text })));
        return;
    }

    tbody.replaceChildren(...rows.flatMap(alertRows));
}

/** One alert = a summary row + a hidden detail row that opens on click. */
function alertRows(a) {
    const isBlocked = blacklisted.has(a.ip_address);

    const actions = el("div", { class: "actions" });
    if (a.status === "OPEN") {
        actions.append(el("button", {
            class: "btn btn-ghost btn-sm", type: "button", "data-busy": "Saving...",
            onclick: (e) => { e.stopPropagation(); resolve(a, e.currentTarget); }
        }, "Resolve"));
    } else {
        actions.append(severityBadge("RESOLVED", "Resolved"));
    }
    if (isBlocked) {
        // the IP is already on the blacklist, so there is nothing to block: say so
        const label = severityBadge("BLOCKED", "Blocked");
        label.title = a.ip_address + " is already on the blacklist";
        actions.append(label);
    } else if (a.status === "OPEN") {
        actions.append(el("button", {
            class: "btn btn-danger-text btn-sm", type: "button", "data-busy": "Blocking...",
            onclick: (e) => { e.stopPropagation(); block(a, e.currentTarget); }
        }, "Block"));
    }

    const detail = el("tr", { class: "detail hidden" },
        el("td", { colspan: 5 },
            el("dl", { class: "detail-grid" },
                item("Alert ID", "#" + a.alert_id),
                item("Source IP", a.ip_address + (isBlocked ? "  (blacklisted)" : "")),
                item("First seen", fmt.dateTime(a.first_seen)),
                item("Last seen", fmt.dateTime(a.last_seen)),
                item("Events", a.occurrences),
                item("Rule", a.rule_code),
                item("Status", a.status === "RESOLVED"
                    ? "Resolved by " + (a.resolved_by || "?") + ", " + fmt.dateTime(a.resolved_at)
                    : "Open"),
                el("div", {}, el("dt", { text: "Records" }),
                    el("dd", {}, el("a", { href: "/app/logs?ip=" + encodeURIComponent(a.ip_address), text: "View this IP's records" }))),
                el("div", { class: "wide" }, el("dt", { text: "Triggering request" }),
                    el("dd", {}, el("code", { text: a.request_data || "-" }))))));

    const row = el("tr", {
        class: "clickable", tabindex: 0, "aria-expanded": "false",
        onclick: toggle, onkeydown: (e) => { if (e.target === row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggle(); } }
    },
        el("td", {}, severityBadge(a.severity)),
        el("td", {},
            el("div", { text: a.threat_type }),
            el("div", { class: "sub clip" },
                el("span", { class: "mono", text: a.ip_address }), "  ·  " + a.description)),
        el("td", { class: "num hide-sm", text: a.occurrences }),
        el("td", { class: "time hide-sm", text: fmt.ago(a.last_seen), title: a.last_seen }),
        el("td", {}, actions));

    function toggle() {
        const closed = detail.classList.toggle("hidden");
        row.setAttribute("aria-expanded", String(!closed));
    }
    return [row, detail];
}

function item(label, value) {
    return el("div", {}, el("dt", { text: label }), el("dd", { text: value }));
}

async function resolve(alert, button) {
    await withButton(button, async () => {
        await api(`/api/alerts/${alert.alert_id}/resolve`, { method: "POST" });
        toast(`Alert #${alert.alert_id} resolved.`, "success");
        await loadAlerts();
        refreshAlertCount();
    });
}

async function block(alert, button) {
    if (!confirm(`Add ${alert.ip_address} to the blacklist?\nAll future activity from it will raise a critical alert.`)) return;
    await withButton(button, async () => {
        await postForm("/api/ips/block", { ip: alert.ip_address, reason: alert.threat_type + " (alert #" + alert.alert_id + ")" });
        toast(`${alert.ip_address} added to the blacklist.`, "success");
        await loadAlerts();
    });
}

document.querySelectorAll("[data-status]").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll("[data-status]").forEach(b => b.setAttribute("aria-pressed", "false"));
        button.setAttribute("aria-pressed", "true");
        statusFilter = button.dataset.status;
        render();
    });
});
document.getElementById("severityFilter").addEventListener("change", render);
document.getElementById("ipSearch").addEventListener("input", render);

loadAlerts();
