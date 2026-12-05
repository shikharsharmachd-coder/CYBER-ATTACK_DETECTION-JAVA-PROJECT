// =====================================================================
//  CyberGuard console - shared code used by every page under /app
//  (API calls, sidebar, small DOM helpers, charts, toasts)
// =====================================================================

// ---------------------------------------------------------------------
// API helpers
// The session lives in an HttpOnly cookie, so fetch sends it automatically.
// ---------------------------------------------------------------------
async function api(path, options = {}) {
    let response;
    try {
        response = await fetch(path, options);
    } catch (error) {
        throw new Error("Cannot reach the server. Is the Java backend running?");
    }

    if (response.status === 401) {
        window.location.href = "/login";            // session expired
        throw new Error("Session expired");
    }

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(data.error || "Request failed (" + response.status + ")");
    }
    return data;
}

function postForm(path, values) {
    return api(path, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(values)
    });
}

function uploadCsvText(text) {
    return api("/api/logs/upload", {
        method: "POST",
        headers: { "Content-Type": "text/csv" },
        body: text
    });
}

/** Loads the sample attack file that ships with the project and analyses it. */
async function loadDemoData() {
    const response = await fetch("/samples/demo_attacks.csv");
    if (!response.ok) throw new Error("Demo file not found");
    return uploadCsvText(await response.text());
}

// ---------------------------------------------------------------------
// DOM helper.  el("td", { class: "ip", text: log.source_ip })
// Always uses textContent, never innerHTML, so data from logs (which may
// contain <script> attacks!) is shown as text and never runs.
// ---------------------------------------------------------------------
function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);

    for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? "" : value);
    }

    for (const child of children.flat(Infinity)) {
        if (child === null || child === undefined || child === false) continue;
        node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
}

/** Inline SVG icon from a path string (static, trusted markup). */
function icon(paths) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths.split("|")) {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("d", d);
        svg.append(path);
    }
    return svg;
}

const ICONS = {
    shield: "M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6l7-3z|M9 12l2 2 4-4",
    dashboard: "M4 4h7v7H4z|M13 4h7v4h-7z|M13 10h7v10h-7z|M4 13h7v7H4z",
    logs: "M4 6h16|M4 12h16|M4 18h10",
    alerts: "M12 3a6 6 0 0 0-6 6v4l-2 3h16l-2-3V9a6 6 0 0 0-6-6z|M10 19a2 2 0 0 0 4 0",
    ips: "M12 21s-7-5.5-7-11a7 7 0 0 1 14 0c0 5.5-7 11-7 11z|M12 10h.01",
    reports: "M5 20V10|M12 20V4|M19 20v-7",
    rules: "M4 7h10|M18 7h2|M4 17h4|M12 17h8|M16 5v4|M10 15v4",
    logout: "M15 4h4v16h-4|M10 8l-4 4 4 4|M6 12h10",
    menu: "M4 6h16|M4 12h16|M4 18h16",
    upload: "M12 16V4|M7 9l5-5 5 5|M4 20h16",
    spark: "M12 3v4|M12 17v4|M3 12h4|M17 12h4|M6 6l2.5 2.5|M15.5 15.5L18 18|M6 18l2.5-2.5|M15.5 8.5L18 6"
};

// ---------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------
const fmt = {
    number(n) { return Number(n || 0).toLocaleString("en-IN"); },

    /** "2026-12-05 21:56:57" -> "05 Dec, 21:56" */
    dateTime(text) {
        if (!text) return "-";
        const d = new Date(text.replace(" ", "T"));
        if (isNaN(d)) return text;
        return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short" }) + ", "
            + d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
    },

    /** "3 min ago" */
    ago(text) {
        if (!text) return "-";
        const seconds = (Date.now() - new Date(text.replace(" ", "T"))) / 1000;
        if (seconds < 60) return "just now";
        if (seconds < 3600) return Math.floor(seconds / 60) + " min ago";
        if (seconds < 86400) return Math.floor(seconds / 3600) + " h ago";
        return Math.floor(seconds / 86400) + " d ago";
    },

    bytes(n) {
        n = Number(n || 0);
        if (n < 1024) return n + " B";
        if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
        if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
        return (n / 1073741824).toFixed(2) + " GB";
    },

    title(code) {
        return String(code || "").toLowerCase().replace(/_/g, " ").replace(/^\w/, c => c.toUpperCase());
    }
};

/** A coloured dot plus a word, e.g.  ● Critical  (colour is never the only signal). */
function severityBadge(severity, text) {
    return el("span", { class: "sev sev-" + severity }, el("i"), el("span", { text: text || fmt.title(severity) }));
}

function statusBadge(status) {
    return severityBadge(status);
}

/** One big number inside a ".numbers" panel. */
function numberBlock(label, value, sub) {
    return el("div", { class: "number" },
        el("div", { class: "label", text: label }),
        el("div", { class: "value", text: value }),
        el("div", { class: "sub" }, sub || ""));
}

/**
 * Simple tabs. Buttons:  <button data-tab="browse">  Panels:  <section id="tab-browse">
 * The chosen tab is kept in the address (#browse) so a refresh stays on it.
 */
function setupTabs(onChange) {
    const buttons = document.querySelectorAll("[data-tab]");
    function show(name) {
        buttons.forEach(b => {
            const active = b.dataset.tab === name;
            b.setAttribute("aria-selected", String(active));
            document.getElementById("tab-" + b.dataset.tab).classList.toggle("hidden", !active);
        });
        if (onChange) onChange(name);
    }
    buttons.forEach(b => b.addEventListener("click", () => {
        history.replaceState(null, "", "#" + b.dataset.tab);
        show(b.dataset.tab);
    }));
    const fromHash = location.hash.slice(1);
    show([...buttons].some(b => b.dataset.tab === fromHash) ? fromHash : buttons[0].dataset.tab);
    return show;
}

const SEVERITY_COLORS = {
    CRITICAL: "var(--critical)", HIGH: "var(--high)", MEDIUM: "var(--medium)", LOW: "var(--low)"
};

// ---------------------------------------------------------------------
// Toast messages
// ---------------------------------------------------------------------
function toast(message, type = "info") {
    let root = document.getElementById("toast-root");
    if (!root) {
        root = el("div", { id: "toast-root", role: "status", "aria-live": "polite" });
        document.body.append(root);
    }
    const node = el("div", { class: "toast " + type, text: message });
    root.append(node);
    setTimeout(() => node.remove(), 4500);
}

/** Runs an async action with a spinner on the button and an error toast. */
async function withButton(button, action) {
    const old = Array.from(button.childNodes);
    button.disabled = true;
    button.replaceChildren(el("span", { class: "spinner", "aria-hidden": "true" }),
        button.dataset.busy || "Working...");
    try {
        return await action();
    } catch (error) {
        toast(error.message, "error");
    } finally {
        button.disabled = false;
        button.replaceChildren(...old);
    }
}

// ---------------------------------------------------------------------
// Sidebar (built here once, so every page shares the same navigation)
// ---------------------------------------------------------------------
const PAGES = [
    { id: "dashboard", href: "/app/dashboard", label: "Dashboard", icon: "dashboard" },
    { id: "logs", href: "/app/logs", label: "Network logs", icon: "logs" },
    { id: "alerts", href: "/app/alerts", label: "Alerts", icon: "alerts" },
    { id: "ips", href: "/app/ips", label: "IP addresses", icon: "ips" },
    { id: "reports", href: "/app/reports", label: "Reports", icon: "reports" },
    { id: "rules", href: "/app/rules", label: "Rules", icon: "rules" }
];

function buildShell() {
    const current = document.body.dataset.page;
    const sidebar = document.getElementById("sidebar");

    const nav = el("nav", { class: "side-nav", "aria-label": "Console" },
        PAGES.map(page => el("a", {
            class: "side-link", href: page.href, id: "nav-" + page.id,
            "aria-current": page.id === current ? "page" : null
        }, icon(ICONS[page.icon]), el("span", { text: page.label }))));

    const userName = el("b", { text: "Administrator" });
    const avatar = el("span", { class: "avatar", text: "A" });

    sidebar.append(
        el("a", { class: "logo", href: "/app/dashboard" },
            el("span", { class: "logo-mark" }, icon(ICONS.shield)), "CyberGuard"),
        nav,
        themeButton(true),                       // from theme.js: sun/moon + "Light mode"
        el("div", { class: "side-user" },
            avatar,
            el("div", { class: "who" }, userName, el("span", { text: "Administrator" })),
            el("button", { class: "icon-btn", type: "button", title: "Sign out", "aria-label": "Sign out", onclick: logout },
                icon(ICONS.logout)))
    );

    // mobile top bar with a menu button
    const mobileBar = el("div", { class: "mobile-bar" },
        el("a", { class: "logo", href: "/app/dashboard" },
            el("span", { class: "logo-mark" }, icon(ICONS.shield)), "CyberGuard"),
        el("div", { class: "mobile-actions" },
            themeButton(false),
            el("button", {
                class: "icon-btn", type: "button", "aria-label": "Open menu",
                onclick: () => sidebar.classList.toggle("open")
            }, icon(ICONS.menu))));
    document.querySelector(".app").prepend(mobileBar);

    // who is logged in?
    api("/api/auth/session").then(session => {
        userName.textContent = session.full_name || session.username;
        avatar.textContent = (session.full_name || session.username || "A").charAt(0).toUpperCase();
    }).catch(() => {});

    refreshAlertCount();
}

/** Number of open alerts next to "Alerts" in the sidebar. */
async function refreshAlertCount() {
    try {
        const alerts = await api("/api/alerts?status=OPEN");
        const link = document.getElementById("nav-alerts");
        link.querySelector(".count")?.remove();
        if (alerts.length > 0) {
            link.append(el("span", { class: "count", text: alerts.length > 99 ? "99+" : alerts.length, title: "Open alerts" }));
        }
    } catch (error) { /* ignore */ }
}

async function logout() {
    try {
        await fetch("/api/auth/logout", { method: "POST" });
    } finally {
        window.location.href = "/login";
    }
}

// ---------------------------------------------------------------------
// Charts (plain SVG + HTML, no chart library)
// ---------------------------------------------------------------------
const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
}

// one shared hover tooltip
let tooltipNode = null;
function showTooltip(event, title, rows) {
    if (!tooltipNode) {
        tooltipNode = el("div", { class: "tooltip", role: "tooltip" });
        document.body.append(tooltipNode);
    }
    tooltipNode.replaceChildren(
        el("b", { text: title }),
        ...rows.map(r => el("div", { class: "row" },
            el("span", {}, r.color ? el("i", { style: "background:" + r.color }) : null, r.label),
            el("em", { text: r.value })))
    );
    tooltipNode.style.display = "block";
    const box = tooltipNode.getBoundingClientRect();
    let x = event.clientX + 14;
    let y = event.clientY - box.height - 10;
    if (x + box.width > window.innerWidth - 8) x = event.clientX - box.width - 14;
    if (y < 8) y = event.clientY + 16;
    tooltipNode.style.left = x + "px";
    tooltipNode.style.top = y + "px";
}
function hideTooltip() {
    if (tooltipNode) tooltipNode.style.display = "none";
}

/** Rectangle with 4px rounded TOP corners, anchored to the baseline. */
function barPath(x, y, w, h) {
    const r = Math.min(4, w / 2, h);
    return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
}

/** A "nice" axis maximum: 3 -> 4, 7 -> 8, 113 -> 120 ... */
function niceMax(value) {
    if (value <= 4) return 4;
    if (value <= 8) return 8;
    // every step divides by 4, so the 4 grid lines get whole numbers
    const power = Math.pow(10, Math.floor(Math.log10(value)));
    const steps = [1.2, 1.6, 2, 2.4, 4, 6, 8, 12];
    for (const s of steps) {
        if (s * power >= value) return s * power;
    }
    return 10 * power;
}

/**
 * Grouped bar chart.
 *   labels: ["Mon", "Tue", ...]
 *   series: [{ name, color, values: [..] }, ...]
 *   tooltipTitles: optional longer labels for the tooltip
 */
function barChart(container, { labels, series, height = 240, tooltipTitles }) {

    function draw() {
        container.replaceChildren();
        const width = Math.max(container.clientWidth, 280);
        const pad = { top: 10, right: 8, bottom: 26, left: 40 };
        const plotW = width - pad.left - pad.right;
        const plotH = height - pad.top - pad.bottom;

        const maxValue = niceMax(Math.max(1, ...series.flatMap(s => s.values)));
        const svg = svgEl("svg", { height, viewBox: `0 0 ${width} ${height}`, role: "img",
            "aria-label": series.map(s => s.name).join(" and ") + " per day" });

        // grid lines + y labels
        for (let i = 0; i <= 4; i++) {
            const value = maxValue * i / 4;
            const y = pad.top + plotH - plotH * i / 4;
            svg.append(svgEl("line", { class: "grid-line", x1: pad.left, x2: width - pad.right, y1: y, y2: y }));
            const t = svgEl("text", { class: "axis-text", x: pad.left - 8, y: y + 4, "text-anchor": "end" });
            t.textContent = Number.isInteger(value) ? fmt.number(value) : value.toFixed(1);
            svg.append(t);
        }

        const groupW = plotW / labels.length;
        const gap = 2;                                    // 2px surface gap between bars
        const barW = Math.min(22, (groupW * 0.62 - gap * (series.length - 1)) / series.length);
        const groupInner = barW * series.length + gap * (series.length - 1);

        labels.forEach((label, i) => {
            const gx = pad.left + groupW * i + (groupW - groupInner) / 2;

            series.forEach((s, j) => {
                const v = s.values[i] || 0;
                const h = plotH * v / maxValue;
                if (h > 0) {
                    svg.append(svgEl("path", {
                        d: barPath(gx + j * (barW + gap), pad.top + plotH - h, barW, h),
                        fill: s.color
                    }));
                }
            });

            const t = svgEl("text", { class: "axis-text", x: pad.left + groupW * i + groupW / 2, y: height - 6, "text-anchor": "middle" });
            // narrow bars: show only the day number ("29 Nov" -> "29")
            t.textContent = groupW < 52 ? String(label).split(" ")[0] : label;
            svg.append(t);

            // invisible hit area (bigger than the bars) for the tooltip
            const hit = svgEl("rect", { class: "hit", x: pad.left + groupW * i, y: pad.top, width: groupW, height: plotH });
            hit.addEventListener("mousemove", e => showTooltip(e, (tooltipTitles || labels)[i],
                series.map(s => ({ label: s.name, value: fmt.number(s.values[i]), color: s.color }))));
            hit.addEventListener("mouseleave", hideTooltip);
            svg.append(hit);
        });

        container.append(svg);

        // the same numbers as a table, for screen readers
        container.append(el("table", { class: "sr-only" },
            el("tr", {}, el("th", { text: "Day" }), series.map(s => el("th", { text: s.name }))),
            labels.map((l, i) => el("tr", {}, el("td", { text: (tooltipTitles || labels)[i] }),
                series.map(s => el("td", { text: s.values[i] || 0 }))))));
    }

    draw();
    container._redraw = draw;      // remembered so a window resize redraws the latest data
}

// one resize listener for all charts on the page
let resizeTimer;
window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
        document.querySelectorAll(".chart").forEach(chart => chart._redraw && chart._redraw());
    }, 150);
});

/** Horizontal bars, one row per item: [{ label, value, detail, color }] */
function hBars(container, items, valueLabel = "Count") {
    container.replaceChildren();
    const max = Math.max(1, ...items.map(i => i.value));
    container.append(el("div", { class: "hbars" }, items.map(item => {
        const row = el("div", { class: "hbar" },
            el("span", { class: "name", text: item.label, title: item.label }),
            el("div", { class: "track" },
                el("div", { class: "fill", style: `width:${(item.value / max) * 100}%;${item.color ? "background:" + item.color : ""}` })),
            el("span", { class: "val", text: fmt.number(item.value) }));
        row.addEventListener("mousemove", e => showTooltip(e, item.label,
            [{ label: valueLabel, value: fmt.number(item.value) }].concat(item.detail || [])));
        row.addEventListener("mouseleave", hideTooltip);
        return row;
    })));
}

/** One segmented bar (e.g. alerts by severity) with a legend of numbers below. */
function segmentBar(container, items) {
    container.replaceChildren();
    const total = items.reduce((sum, i) => sum + i.value, 0);
    const bar = el("div", { class: "segbar", role: "img",
        "aria-label": items.map(i => `${i.label}: ${i.value}`).join(", ") });

    for (const item of items) {
        if (!item.value) continue;
        const seg = el("div", { style: `width:${(item.value / total) * 100}%;background:${item.color}` });
        seg.addEventListener("mousemove", e => showTooltip(e, item.label, [
            { label: "Alerts", value: fmt.number(item.value), color: item.color },
            { label: "Share", value: Math.round(item.value / total * 100) + "%" }]));
        seg.addEventListener("mouseleave", hideTooltip);
        bar.append(seg);
    }

    container.append(bar, el("div", { class: "seg-legend" }, items.map(item =>
        el("div", {},
            el("span", { class: "legend" }, el("span", {}, el("i", { style: "background:" + item.color }), item.label)),
            el("b", { text: fmt.number(item.value) })))));
}

/** The last N days as "yyyy-mm-dd" strings (oldest first), to fill gaps in daily data. */
function lastDays(n) {
    const days = [];
    for (let i = n - 1; i >= 0; i--) {
        const d = new Date();
        d.setDate(d.getDate() - i);
        days.push(d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"));
    }
    return days;
}

function shortDay(isoDay) {
    const d = new Date(isoDay + "T00:00");
    return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short" });
}

// build the sidebar as soon as the page loads
document.addEventListener("DOMContentLoaded", buildShell);
