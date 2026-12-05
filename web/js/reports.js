// =====================================================================
//  Security reports page
// =====================================================================
let days = 7;

const PERIOD_TEXT = {
    0: "All recorded activity",
    1: "Activity since midnight today",
    7: "Activity in the last 7 days",
    30: "Activity in the last 30 days",
    90: "Activity in the last 90 days"
};

async function loadReport() {
    document.getElementById("exportLink").href = "/api/reports/export?days=" + days;
    document.getElementById("reportPeriod").textContent =
        PERIOD_TEXT[days] + " · generated " + new Date().toLocaleString("en-GB");

    let report;
    try {
        report = await api("/api/reports?days=" + days);
    } catch (error) {
        toast(error.message, "error");
        return;
    }

    renderSummary(report.summary, report.alert_summary);
    renderDaily(report.daily);
    renderSeverity(report.by_severity);
    renderEventTypes(report.by_event_type);
    renderThreats(report.by_type);
    renderTopIps(report.top_ips);
}

function renderSummary(s, a) {
    const rate = s.total_events ? (s.suspicious_events / s.total_events * 100).toFixed(1) : "0";
    document.getElementById("summary").replaceChildren(
        numberBlock("Records analysed", fmt.number(s.total_events), fmt.number(s.unique_ips) + " different IP addresses"),
        numberBlock("Suspicious records", fmt.number(s.suspicious_events), rate + "% of records"),
        numberBlock("Alerts raised", fmt.number(a.total_alerts),
            fmt.number(a.open_alerts) + " open, " + fmt.number(a.resolved_alerts) + " resolved"),
        numberBlock("Flagged IPs", fmt.number(s.flagged_ips), "Sent a suspicious record"));
}

function renderDaily(daily) {
    const box = document.getElementById("dailyChart");

    // fixed periods show every day (even empty ones); "all time" shows days that have data
    let dayList;
    if (days === 0) {
        dayList = daily.map(d => d.day);
    } else {
        dayList = lastDays(days === 1 ? 1 : days);
    }

    if (dayList.length === 0) {
        box.replaceChildren(el("p", { class: "muted", text: "No records in this period." }));
        return;
    }

    const byDay = {};
    for (const row of daily) byDay[row.day] = row;

    // keep labels readable on long periods
    const step = Math.ceil(dayList.length / 15);

    barChart(box, {
        labels: dayList.map((d, i) => (i % step === 0 ? shortDay(d) : "")),
        tooltipTitles: dayList.map(shortDay),
        series: [
            { name: "All records", color: "var(--series-total)", values: dayList.map(d => byDay[d]?.total || 0) },
            { name: "Suspicious", color: "var(--series-suspicious)", values: dayList.map(d => byDay[d]?.suspicious || 0) }
        ]
    });
}

function renderSeverity(rows) {
    const box = document.getElementById("severityBar");
    const counts = {};
    for (const r of rows) counts[r.severity] = r.alerts;
    const total = rows.reduce((s, r) => s + r.alerts, 0);

    if (total === 0) {
        box.replaceChildren(el("p", { class: "muted", text: "No alerts in this period." }));
        return;
    }
    segmentBar(box, ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(sev => ({
        label: fmt.title(sev), value: counts[sev] || 0, color: SEVERITY_COLORS[sev]
    })));
}

function renderEventTypes(rows) {
    const tbody = document.getElementById("eventTypeRows");
    if (rows.length === 0) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 3, class: "table-empty", text: "No records in this period." })));
        return;
    }
    tbody.replaceChildren(...rows.map(r => el("tr", {},
        el("td", { text: fmt.title(r.event_type) }),
        el("td", { class: "num", text: fmt.number(r.total) }),
        el("td", { class: "num", text: fmt.number(r.suspicious) }))));
}

function renderThreats(rows) {
    const box = document.getElementById("threatBars");
    if (rows.length === 0) {
        box.replaceChildren(el("p", { class: "muted", text: "No threats in this period." }));
        return;
    }
    hBars(box, rows.map(r => ({
        label: r.threat_type,
        value: r.occurrences,
        detail: [{ label: "Alerts", value: fmt.number(r.alerts) }, { label: "Severity", value: fmt.title(r.severity) }]
    })), "Attack events");
}

function renderTopIps(ips) {
    const tbody = document.getElementById("topIpRows");
    if (ips.length === 0) {
        tbody.replaceChildren(el("tr", {}, el("td", { colspan: 3, class: "table-empty", text: "No suspicious IPs." })));
        return;
    }
    const max = Math.max(100, ...ips.map(i => i.risk_score));
    tbody.replaceChildren(...ips.map(ip => el("tr", {},
        el("td", { class: "ip", text: ip.ip_address }),
        el("td", {}, el("div", { class: "risk", title: fmt.title(ip.risk_level) + " risk" },
            el("div", { class: "track" }, el("div", { class: "fill lvl-" + ip.risk_level, style: `width:${ip.risk_score / max * 100}%` })),
            el("span", { class: "score", text: ip.risk_score }))),
        el("td", { class: "num", text: ip.suspicious_events }))));
}

async function loadHistory() {
    const tbody = document.getElementById("historyRows");
    try {
        const rows = await api("/api/auth/history");
        if (rows.length === 0) {
            tbody.replaceChildren(el("tr", {}, el("td", { colspan: 4, class: "table-empty", text: "No sign-in attempts yet." })));
            return;
        }
        tbody.replaceChildren(...rows.slice(0, 8).map(h => el("tr", {},
            el("td", { class: "time", text: fmt.dateTime(h.attempted_at) }),
            el("td", { class: "mono", text: h.username }),
            el("td", { class: "ip hide-sm", text: h.ip_address }),
            el("td", { title: h.message }, h.success
                ? severityBadge("RESOLVED", "Success")
                : severityBadge("HIGH", "Failed")))));
    } catch (error) {
        toast(error.message, "error");
    }
}

document.querySelectorAll("[data-days]").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll("[data-days]").forEach(b => b.setAttribute("aria-pressed", "false"));
        button.setAttribute("aria-pressed", "true");
        days = Number(button.dataset.days);
        loadReport();
    });
});

loadReport();
loadHistory();
