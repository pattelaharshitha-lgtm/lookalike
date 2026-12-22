
let activities = [];

async function loadAlerts() {
    const stored = await chrome.storage.local.get("browsingActivity");

    activities = (stored.browsingActivity || []).filter(activity =>
        activity.riskLevel === "Medium" ||
        activity.riskLevel === "High"
    );

    updateStatistics();
    displayAlerts();
}

function updateStatistics() {
    const medium = activities.filter(
        activity => activity.riskLevel === "Medium"
    ).length;

    const high = activities.filter(
        activity => activity.riskLevel === "High"
    ).length;

    document.getElementById("totalAlerts").textContent =
        activities.length;

    document.getElementById("mediumAlerts").textContent = medium;

    document.getElementById("highAlerts").textContent = high;
}

function displayAlerts() {
    const container = document.getElementById("alertsContainer");

    container.innerHTML = "";

    if (activities.length === 0) {
        container.innerHTML =
            '<p class="empty-message">No security alerts detected yet.</p>';
        return;
    }

    activities.forEach(activity => {
        const card = document.createElement("div");
        card.className = "alert-card " +
            activity.riskLevel.toLowerCase();

        const header = document.createElement("div");
        header.className = "alert-header";

        const domain = document.createElement("p");
        domain.className = "alert-domain";
        domain.textContent = activity.hostname || "Unknown website";

        const score = document.createElement("p");
        score.className = "alert-score";
        score.textContent = (activity.riskScore ?? 0) + "/100";

        header.append(domain, score);

        const level = document.createElement("span");
        level.className = "alert-level " +
            activity.riskLevel.toLowerCase();

        level.textContent = activity.riskLevel + " Risk";

        const details = document.createElement("div");
        details.className = "alert-details";

        const indicators = Array.isArray(activity.indicators)
            ? activity.indicators.join(", ")
            : "None";

        const reasons = Array.isArray(activity.reasons)
            ? activity.reasons.join("; ")
            : "No additional details";

        const date = new Date(activity.timestamp);
        const formattedDate = isNaN(date.getTime())
            ? "Unknown"
            : date.toLocaleString();

        details.textContent =
            "Indicators: " + indicators +
            " | Reasons: " + reasons +
            " | Detected: " + formattedDate;

        card.append(header, level, details);
        container.appendChild(card);
    });
}

loadAlerts();
