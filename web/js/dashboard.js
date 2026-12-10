// =====================================================================
//  Dashboard page: three key numbers, a 7-day chart and the open
//  alerts that need attention. (Threat types and risky IPs are on
//  the Reports page, so this screen stays calm.)
// =====================================================================

async function loadDashboard() {
    let data, session;
    try {
        [data, session] = await Promise.all([api("/api/reports/dashboard"), api("/api/auth/session")]);
    } catch (error) {
        toast(error.message, "error");
        return;
    }

    const c = data.counts;
    const empty = c.total_events === 0;
    document.getElementById("emptyState").classList.toggle("hidden", !empty);
    document.getElementById("content").classList.toggle("hidden", empty);

    renderHeader(c, session);
    if (empty) return;

    renderNumbers(c);
    renderActivity(data.daily);
    renderAlerts(data.recent_alerts);
}

function renderHeader(c, session) {
    // pick a random greeting each time the dashboard loads
    const greetings = [
        "Welcome back", "Hello", "Hi there", "Good to see you",
        "Stay sharp", "Systems are watching", "Ready when you are", "Let's keep things secure"
    ];
    const pick = greetings[Math.floor(Math.random() * greetings.length)];
    const name = session.username || "";
    document.getElementById("greeting").textContent = pick + (name ? ", " + name : "");

    let line;
    if (c.total_events === 0) line = "Nothing has been analysed yet.";
    else if (c.open_alerts === 0) line = "All clear. Every alert has been resolved.";
    else line = c.open_alerts + " open alert" + (c.open_alerts === 1 ? "" : "s")
        + (c.critical_open ? ", " + c.critical_open + " of them critical." : ", none critical.");
    document.getElementById("summaryLine").textContent = line;
}

function renderNumbers(c) {
    const percent = c.total_events ? Math.round(c.suspicious_events / c.total_events * 100) : 0;

    document.getElementById("numbers").replaceChildren(
        numberBlock("Open alerts", fmt.number(c.open_alerts),
            c.critical_open > 0 ? el("b", { text: c.critical_open + " critical" }) : "None critical"),
        numberBlock("Suspicious records", fmt.number(c.suspicious_events),
            percent + "% of " + fmt.number(c.total_events) + " analysed"),
        numberBlock("Flagged IP addresses", fmt.number(c.flagged_ips),
            fmt.number(c.blacklisted_ips) + " on the blacklist"));
}

function renderActivity(daily) {
    // fill in days with no records so the chart always shows 7 days
    const byDay = {};
    for (const row of daily) byDay[row.day] = row;
    const days = lastDays(7);

    barChart(document.getElementById("activityChart"), {
        height: 260,
        labels: days.map(d => shortDay(d)),
        series: [
            { name: "All records", color: "var(--series-total)", values: days.map(d => byDay[d]?.total || 0) },
            { name: "Suspicious", color: "var(--series-suspicious)", values: days.map(d => byDay[d]?.suspicious || 0) }
        ]
    });
}

function renderAlerts(alerts) {
    const list = document.getElementById("recentAlerts");
    if (alerts.length === 0) {
        list.replaceChildren(el("li", { class: "muted", text: "Nothing needs attention right now." }));
        return;
    }
    list.replaceChildren(...alerts.slice(0, 5).map(a => el("li", {},
        severityBadge(a.severity),
        el("div", { class: "grow" },
            el("b", { text: a.threat_type + (a.occurrences > 1 ? "  ×" + a.occurrences : "") }),
            el("span", {}, el("span", { class: "mono", style: "display:inline", text: a.ip_address }), "  ·  " + a.description)),
        el("span", { class: "meta", text: fmt.ago(a.last_seen) }))));
}

document.getElementById("demoButton").addEventListener("click", (event) => {
    withButton(event.currentTarget, async () => {
        const result = await loadDemoData();
        toast(`Demo loaded: ${result.processed} records analysed, ${result.suspicious} suspicious.`, "success");
        await loadDashboard();
        refreshAlertCount();
    });
});

loadDashboard();
