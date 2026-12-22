
let activities = [];

async function loadActivities() {
    const stored = await chrome.storage.local.get("browsingActivity");

    activities = stored.browsingActivity || [];

    updateStatistics();
    displayActivities();
}

function updateStatistics() {
    document.getElementById("totalScans").textContent = activities.length;

    document.getElementById("lowCount").textContent =
        activities.filter(a => a.riskLevel === "Low").length;

    document.getElementById("mediumCount").textContent =
        activities.filter(a => a.riskLevel === "Medium").length;

    document.getElementById("highCount").textContent =
        activities.filter(a => a.riskLevel === "High").length;
}

function displayActivities() {
    const container = document.getElementById("activityContainer");

    const search = document.getElementById("searchInput")
        .value.toLowerCase();

    const filter = document.getElementById("riskFilter").value;

    const filtered = activities.filter(activity => {
        const matchesSearch =
            (activity.hostname || "").toLowerCase().includes(search);

        const matchesRisk =
            filter === "All" || activity.riskLevel === filter;

        return matchesSearch && matchesRisk;
    });

    container.innerHTML = "";

    if (filtered.length === 0) {
        container.innerHTML =
            '<p class="empty-message">No matching browsing activity found.</p>';
        return;
    }

    const table = document.createElement("table");
    table.className = "activity-table";

    const thead = document.createElement("thead");
    const heading = document.createElement("tr");

    ["Website", "Risk Level", "Score", "Indicators", "Date & Time"]
        .forEach(title => {
            const th = document.createElement("th");
            th.textContent = title;
            heading.appendChild(th);
        });

    thead.appendChild(heading);

    const tbody = document.createElement("tbody");

    filtered.forEach(activity => {
        const row = document.createElement("tr");

        const website = document.createElement("td");
        website.textContent = activity.hostname || "Unknown";

        const risk = document.createElement("td");
        risk.textContent = activity.riskLevel || "Unknown";
        risk.className =
            "risk-label " + (activity.riskLevel || "").toLowerCase();

        const score = document.createElement("td");
        score.textContent = (activity.riskScore ?? 0) + "/100";

        const indicators = document.createElement("td");
        indicators.textContent =
            Array.isArray(activity.indicators) &&
            activity.indicators.length
                ? activity.indicators.join(", ")
                : "None";

        const date = document.createElement("td");
        const parsedDate = new Date(activity.timestamp);

        date.textContent = isNaN(parsedDate.getTime())
            ? "Unknown"
            : parsedDate.toLocaleString();

        row.append(website, risk, score, indicators, date);
        tbody.appendChild(row);
    });

    table.append(thead, tbody);
    container.appendChild(table);
}

document.getElementById("searchInput")
    .addEventListener("input", displayActivities);

document.getElementById("riskFilter")
    .addEventListener("change", displayActivities);

document.getElementById("clearHistory")
    .addEventListener("click", async () => {
        const confirmed = confirm(
            "Are you sure you want to clear all browsing activity?"
        );

        if (!confirmed) return;

        await chrome.storage.local.set({
            browsingActivity: []
        });

        // Also clear this user's copy on the server
        const { token, server } = await chrome.storage.local.get(["token", "server"]);
        fetch(server + "/scans?source=extension", { method: "DELETE", headers: { Authorization: "Bearer " + token } })
            .then(response => { if (!response.ok) throw new Error(); })
            .catch(() => alert("Cleared in the browser only. The backend could not clear its copy."));

        activities = [];
        updateStatistics();
        displayActivities();
    });

loadActivities();
