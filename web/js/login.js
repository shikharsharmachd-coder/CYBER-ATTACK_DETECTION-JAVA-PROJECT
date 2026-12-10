// =====================================================================
//  Admin login page
// =====================================================================
const form = document.getElementById("loginForm");
const button = document.getElementById("loginButton");
const message = document.getElementById("loginMessage");
const passwordInput = document.getElementById("password");
const toggle = document.getElementById("togglePassword");
const capsWarning = document.getElementById("capsWarning");

// Show / hide the password
toggle.addEventListener("click", () => {
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    toggle.setAttribute("aria-pressed", String(!showing));
    toggle.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    toggle.querySelector(".eye-open").classList.toggle("hidden", !showing);
    toggle.querySelector(".eye-closed").classList.toggle("hidden", showing);
    passwordInput.focus();
});

// Warn when Caps Lock is on (a common reason for "wrong password")
passwordInput.addEventListener("keyup", (event) => {
    capsWarning.classList.toggle("hidden", !event.getModifierState("CapsLock"));
});

function showMessage(text, locked) {
    message.textContent = text;
    message.classList.remove("hidden");
    message.classList.toggle("locked", Boolean(locked));
    form.classList.remove("shake");
    void form.offsetWidth;              // restart the animation
    form.classList.add("shake");
}

function setLoading(loading) {
    button.disabled = loading;
    button.querySelector(".spinner").classList.toggle("hidden", !loading);
    button.querySelector(".label").textContent = loading ? "Signing in..." : "Sign in";
}

form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const username = form.username.value.trim();
    const password = form.password.value;

    if (!username || !password) {
        showMessage("Enter your username and password.");
        return;
    }

    setLoading(true);
    message.classList.add("hidden");

    try {
        const response = await fetch("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ username, password })
        });

        // 404/405 means no Java server answered (e.g. GitHub Pages or Vercel)
        if (response.status === 404 || response.status === 405) {
            showMessage("Login needs the Java server. This online copy is a preview only. " +
                        "Run CyberGuard with run.bat (or GitHub Codespaces) to sign in.");
            return;
        }

        const data = await response.json().catch(() => ({}));

        if (response.ok) {
            // The server set an HttpOnly session cookie - just go to the console
            window.location.href = "/app/dashboard";
            return;
        }

        showMessage(data.error || "Sign in failed.", response.status === 423);
        form.password.value = "";
        form.password.focus();

    } catch (error) {
        showMessage("Cannot reach the server. Is the Java backend running?");
    } finally {
        setLoading(false);
    }
});
