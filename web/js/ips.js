// =====================================================================
//  IP addresses page, two tabs: flagged IPs (by risk score) and the blacklist
// =====================================================================
let data = { suspicious: [], blacklist: [] };

setupTabs();

async function loadIps() {
    try {
        data = await api("/api/ips");
    } catch (error) {
        toast(error.message, "error");
        return;
    }
    document.getElementById("flaggedCount").textContent = data.suspicious.length;
    document.getElementById("blacklistCount").textContent = data.blacklist.length;
    renderIps();
    renderBlacklist();
}

function renderIps() {
    const search = document.getElementById("ipSearch").value.trim();
    const rows = data.suspicious.filter(ip => !search || ip.ip_address.startsWith(search));
    const tbody = document.getElementById("ipRows");
    const max = Math.max(100, ...data.suspicious.map(i => i.risk_score));

    if (rows.length === 0) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 5, class: "table-empty",
            text: data.suspicious.length ? "No IP matches your search." : "No suspicious IPs yet." })));
        return;
    }

    tbody.replaceChildren(...rows.map(ip => el("tr", {},
        el("td", {},
            el("div", { class: "ip", text: ip.ip_address }),
            el("div", { class: "sub clip", text: (ip.blacklisted ? "Blacklisted · " : "") + (ip.threats || "-"), title: ip.threats || "" })),
        el("td", {},
            el("div", { class: "risk" },
                el("div", { class: "track" }, el("div", { class: "fill lvl-" + ip.risk_level, style: `width:${ip.risk_score / max * 100}%` })),
                el("span", { class: "score", text: ip.risk_score })),
            el("div", { class: "sub" }, severityBadge(ip.risk_level))),
        el("td", { class: "num hide-sm", text: ip.open_alerts }),
        el("td", { class: "time hide-sm", text: fmt.ago(ip.last_seen), title: ip.last_seen }),
        el("td", {}, el("div", { class: "actions" },
            el("a", { class: "btn btn-text btn-sm", href: "/app/logs?ip=" + encodeURIComponent(ip.ip_address) }, "Records"),
            ip.blacklisted
                ? el("button", { class: "btn btn-text btn-sm", type: "button", "data-busy": "...", onclick: (e) => unblock(ip.ip_address, e.currentTarget) }, "Unblock")
                : el("button", { class: "btn btn-danger-text btn-sm", type: "button", "data-busy": "...", onclick: (e) => block(ip.ip_address, ip.threats || "Suspicious activity", e.currentTarget) }, "Block")))
    )));
}

function renderBlacklist() {
    const tbody = document.getElementById("blacklistRows");
    if (data.blacklist.length === 0) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 4, class: "table-empty", text: "The blacklist is empty." })));
        return;
    }
    tbody.replaceChildren(...data.blacklist.map(b => el("tr", {},
        el("td", { class: "ip", text: b.ip_address }),
        el("td", {}, el("div", { class: "clip", text: b.reason || "-", title: b.reason || "" })),
        el("td", { class: "time hide-sm", text: fmt.dateTime(b.added_at) + (b.added_by ? " · " + b.added_by : "") }),
        el("td", {}, el("div", { class: "actions" },
            el("button", { class: "btn btn-text btn-sm", type: "button", "data-busy": "...", onclick: (e) => unblock(b.ip_address, e.currentTarget) }, "Unblock"))))));
}

async function block(ip, reason, button) {
    if (!confirm(`Add ${ip} to the blacklist?`)) return;
    await withButton(button, async () => {
        await postForm("/api/ips/block", { ip, reason });
        toast(ip + " added to the blacklist.", "success");
        await loadIps();
    });
}

async function unblock(ip, button) {
    if (!confirm(`Remove ${ip} from the blacklist?`)) return;
    await withButton(button, async () => {
        await postForm("/api/ips/unblock", { ip });
        toast(ip + " removed from the blacklist.", "success");
        await loadIps();
    });
}

document.getElementById("blockForm").addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const ip = form.ip.value.trim();
    if (!ip) {
        toast("Enter an IP address.", "error");
        return;
    }
    withButton(document.getElementById("blockButton"), async () => {
        await postForm("/api/ips/block", { ip, reason: form.reason.value.trim() });
        toast(ip + " added to the blacklist.", "success");
        form.reset();
        await loadIps();
    });
});

document.getElementById("ipSearch").addEventListener("input", renderIps);

loadIps();
