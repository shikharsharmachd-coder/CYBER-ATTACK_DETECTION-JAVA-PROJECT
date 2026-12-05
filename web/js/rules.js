// =====================================================================
//  Detection rules page: one row per rule.
//   - the switch turns a rule on/off and saves at once
//   - "Edit" opens the rule's settings (severity, points, limits)
// =====================================================================

async function loadRules() {
    let rules;
    try {
        rules = await api("/api/rules");
    } catch (error) {
        toast(error.message, "error");
        return;
    }
    document.getElementById("ruleList").replaceChildren(...rules.map(ruleRow));
    updateEnabledCount();
}

function updateEnabledCount() {
    document.getElementById("enabledCount").textContent =
        document.querySelectorAll(".rule-row input[name=enabled]:checked").length;
}

function numberField(label, name, value, min, max) {
    const id = "f-" + Math.random().toString(36).slice(2);
    return el("div", { class: "field" },
        el("label", { for: id, text: label }),
        el("input", { class: "input", id, name, type: "number", min, max, value, required: true }));
}

function ruleRow(rule) {
    // ---- the settings form (hidden until "Edit" is clicked) ----
    const severity = el("select", { class: "input", name: "severity", id: "sev-" + rule.rule_code },
        ["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(s =>
            el("option", { value: s, text: fmt.title(s), selected: s === rule.severity })));

    const form = el("form", { class: "rule-edit hidden", novalidate: true },
        el("div", { class: "rule-fields" },
            el("div", { class: "field" }, el("label", { for: "sev-" + rule.rule_code, text: "Severity" }), severity),
            numberField("Risk points", "risk_points", rule.risk_points, 0, 100),
            rule.threshold_value !== null
                ? numberField(rule.threshold_label || "Threshold", "threshold_value", rule.threshold_value, 1,
                    rule.rule_code === "OFF_HOURS_LOGIN" ? 23 : 100000)
                : null,
            rule.time_window !== null
                ? numberField("Time window (minutes)", "time_window", rule.time_window, 1, 1440)
                : null),
        el("div", { class: "form-actions" },
            el("button", { class: "btn btn-sm", type: "submit", "data-busy": "Saving..." }, "Save"),
            el("button", { class: "btn btn-text btn-sm", type: "button", onclick: closeEdit }, "Cancel")));

    // ---- the summary line ----
    const enabled = el("input", { type: "checkbox", name: "enabled", checked: rule.enabled,
        "aria-label": "Enable " + rule.rule_name });
    const editButton = el("button", { class: "btn btn-text btn-sm", type: "button", "aria-expanded": "false", onclick: toggleEdit }, "Edit");
    const sevBadge = severityBadge(rule.severity);
    const points = el("span", { class: "pts", text: "+" + rule.risk_points + " pts" });

    const row = el("li", { class: "rule-row" + (rule.enabled ? "" : " off") },
        el("div", { class: "rule-line" },
            el("div", {}, el("h3", { text: rule.rule_name }), el("p", { text: rule.description })),
            sevBadge,
            points,
            editButton,
            el("label", { class: "switch" }, enabled, el("span", { class: "track" }))),
        form);

    function toggleEdit() {
        const opening = form.classList.contains("hidden");
        form.classList.toggle("hidden", !opening);
        editButton.setAttribute("aria-expanded", String(opening));
        editButton.textContent = opening ? "Close" : "Edit";
    }
    function closeEdit() {
        form.reset();
        if (!form.classList.contains("hidden")) toggleEdit();
    }

    /** Sends the current settings + on/off state to the server. */
    async function save() {
        const values = Object.fromEntries(new FormData(form));
        values.enabled = enabled.checked ? "true" : "false";
        values.rule_code = rule.rule_code;
        await postForm("/api/rules/update", values);
    }

    // switch: save immediately
    enabled.addEventListener("change", async () => {
        row.classList.toggle("off", !enabled.checked);
        updateEnabledCount();
        try {
            await save();
            toast(rule.rule_name + (enabled.checked ? " enabled." : " disabled."), "success");
        } catch (error) {
            enabled.checked = !enabled.checked;          // put it back
            row.classList.toggle("off", !enabled.checked);
            updateEnabledCount();
            toast(error.message, "error");
        }
    });

    // settings form
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (!form.checkValidity()) {
            toast("Please check the numbers - one is out of range.", "error");
            form.reportValidity();
            return;
        }
        withButton(form.querySelector("[type=submit]"), async () => {
            await save();
            toast(rule.rule_name + " updated.", "success");
            await loadRules();                            // redraw the list with the new values
        });
    });

    return row;
}

loadRules();
