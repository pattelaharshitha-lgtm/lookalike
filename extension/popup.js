
async function updateProtectionButton() {
    const stored = await chrome.storage.local.get("protectionEnabled");

    const enabled = stored.protectionEnabled !== false;
    const button = document.getElementById("protectionToggle");

    button.textContent = enabled ? "Turn OFF" : "Turn ON";
    button.className = enabled ? "protection-on" : "protection-off";
}

async function toggleProtection() {
    const stored = await chrome.storage.local.get("protectionEnabled");

    const enabled = stored.protectionEnabled !== false;

    await chrome.storage.local.set({
        protectionEnabled: !enabled
    });

    await updateProtectionButton();
}

async function loadActivity() {
    const stored = await chrome.storage.local.get("browsingActivity");
    const activities = stored.browsingActivity || [];

    let lowRisk = 0;
    let mediumRisk = 0;
    let highRisk = 0;

    activities.forEach((activity) => {
        if (activity.riskLevel === "Low") {
            lowRisk++;
        } else if (activity.riskLevel === "Medium") {
            mediumRisk++;
        } else if (activity.riskLevel === "High") {
            highRisk++;
        }
    });

    document.getElementById("totalScanned").textContent =
        activities.length;

    document.getElementById("lowRisk").textContent = lowRisk;
    document.getElementById("mediumRisk").textContent = mediumRisk;
    document.getElementById("highRisk").textContent = highRisk;

    const activityList = document.getElementById("activityList");
    activityList.innerHTML = "";

    if (activities.length === 0) {
        activityList.innerHTML =
            '<p class="empty-message">No browsing activity yet.</p>';
        return;
    }

    activities.slice(0, 5).forEach((activity) => {
        const item = document.createElement("div");
        item.className = "activity-item";

        const domain = document.createElement("p");
        domain.className = "domain";
        domain.textContent = activity.hostname || "Unknown website";

        const risk = document.createElement("p");
        risk.className = "risk";

        const riskLevel = activity.riskLevel || "Unknown";
        const riskClass = ["low", "medium", "high"].includes(
            riskLevel.toLowerCase()
        ) ? riskLevel.toLowerCase() : "";

        if (riskClass) {
            risk.classList.add(riskClass);
        }

        risk.textContent =
            riskLevel + " Risk · " +
            (activity.riskScore ?? 0) + "/100";

        item.append(domain, risk);
        activityList.appendChild(item);
    });
}

function openActivityDashboard() {
    chrome.tabs.create({
        url: chrome.runtime.getURL("activity.html")
    });
}

document.getElementById("protectionToggle")
    .addEventListener("click", toggleProtection);

document.getElementById("viewActivity")
    .addEventListener("click", openActivityDashboard);

async function showBackendStatus() {
    const stored = await chrome.storage.local.get("backendOnline");
    document.getElementById("backendStatus").hidden = stored.backendOnline !== false;
}

updateProtectionButton();
loadActivity();
showBackendStatus();

async function showLogin() {
    const { token } = await chrome.storage.local.get("token");
    document.getElementById("loginForm").hidden = Boolean(token);
    document.getElementById("logout").hidden = !token;
}

document.getElementById("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = id => document.getElementById(id).value;
    const message = document.getElementById("loginMessage");
    const server = value("server").replace(/\/+$/, "");
    // Passwords must not travel unencrypted to another computer
    if (!/^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost)(:|$))/.test(server)) {
        message.textContent = "Use an https:// server address.";
        return;
    }
    try {
        const response = await fetch(server + "/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: value("username"), password: value("password") })
        });
        const data = await response.json();
        if (!response.ok) {
            message.textContent = data.detail;
            return;
        }
        await chrome.storage.local.set({ token: data.token, server, backendOnline: true });
        await chrome.action.setBadgeText({ text: "" });
        location.reload();
    } catch {
        message.textContent = "Could not reach the server.";
    }
});

document.getElementById("logout").addEventListener("click", async () => {
    const { token, server } = await chrome.storage.local.get(["token", "server"]);
    await fetch(server + "/auth/logout", { method: "POST", headers: { Authorization: "Bearer " + token } })
        .catch(() => {});
    // Do not leave one user's history for the next person
    await chrome.storage.local.remove(["token", "browsingActivity"]);
    location.reload();
});

showLogin();

function openAlertsPage() {
    chrome.tabs.create({
        url: chrome.runtime.getURL("alerts.html")
    });
}
document.getElementById("viewAlerts")
    .addEventListener("click", openAlertsPage);