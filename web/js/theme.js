// =====================================================================
//  Light / dark theme switch (used on every page)
//   - loaded inside <head>, so the right colours are set before the page shows
//   - the choice is saved in localStorage, so every page remembers it
//   - the colours themselves are in css/base.css ([data-theme="light"])
// =====================================================================
const THEME_KEY = "cg-theme";

const SUN_SVG = '<svg class="sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const MOON_SVG = '<svg class="moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/></svg>';

function savedTheme() {
    try {
        return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
    } catch (error) {
        return "dark";                 // storage blocked (e.g. some private windows)
    }
}

function currentTheme() {
    return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

/** Puts data-theme="dark|light" on <html>; the CSS does the rest. */
function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    document.querySelectorAll(".theme-toggle").forEach(updateThemeButton);
}

function toggleTheme() {
    const next = currentTheme() === "dark" ? "light" : "dark";
    try { localStorage.setItem(THEME_KEY, next); } catch (error) { /* still switch for this page */ }
    applyTheme(next);
}

/** Builds the sun/moon button. withLabel = also show "Light mode" / "Dark mode" text. */
function themeButton(withLabel) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "theme-toggle" + (withLabel ? " with-label" : "");
    button.innerHTML = SUN_SVG + MOON_SVG + (withLabel ? '<span class="theme-label"></span>' : "");
    button.addEventListener("click", toggleTheme);
    updateThemeButton(button);
    return button;
}

/** The button always says what it will switch TO. */
function updateThemeButton(button) {
    const next = currentTheme() === "dark" ? "light" : "dark";
    button.title = "Switch to " + next + " mode";
    button.setAttribute("aria-label", button.title);
    const label = button.querySelector(".theme-label");
    if (label) label.textContent = next === "light" ? "Light mode" : "Dark mode";
}

// 1) set the theme right away
applyTheme(savedTheme());

// 2) pages mark where the button goes with <span data-theme-slot></span>
document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-theme-slot]").forEach(slot =>
        slot.replaceWith(themeButton(slot.dataset.themeSlot === "label")));
});

// 3) if the theme is changed in another tab, follow it here too
window.addEventListener("storage", (event) => {
    if (event.key === THEME_KEY) applyTheme(savedTheme());
});
