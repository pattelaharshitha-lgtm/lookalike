
async function showWarning(tabId, analysis) {
    await chrome.scripting.executeScript({
        target: {
            tabId: tabId,
            frameIds: [0]
        },
        func: (riskScore, hostname, reasons) => {
            const existing = document.getElementById("lookalike-warning-host");

            if (existing) {
                existing.remove();
            }

            const host = document.createElement("div");
            host.id = "lookalike-warning-host";

            const shadow = host.attachShadow({ mode: "open" });

            const style = document.createElement("style");
            style.textContent = `
                .warning {
                    position: fixed;
                    top: 20px;
                    right: 20px;
                    z-index: 2147483647;
                    width: 340px;
                    padding: 22px;
                    background: #fff5f2;
                    color: #74251d;
                    border: 2px solid #d9534f;
                    border-radius: 14px;
                    box-shadow: 0 8px 30px rgba(0,0,0,0.25);
                    font-family: Arial, sans-serif;
                }

                h2 {
                    margin: 0 0 12px;
                    font-size: 19px;
                }

                p {
                    font-size: 14px;
                    line-height: 1.5;
                    overflow-wrap: anywhere;
                }

                button {
                    background: #a8322b;
                    color: white;
                    border: none;
                    padding: 10px 18px;
                    border-radius: 7px;
                    cursor: pointer;
                    font-weight: bold;
                }
            `;

            const box = document.createElement("div");
            box.className = "warning";

            const heading = document.createElement("h2");
            heading.textContent = "⚠ LOOKALIKE Warning";

            const message = document.createElement("p");
            message.textContent =
                "This website has suspicious URL indicators. Be careful before entering personal information.";

            const domain = document.createElement("p");
            domain.textContent = "Website: " + hostname;

            const score = document.createElement("p");
            score.textContent = "Risk Score: " + riskScore + "/100";

            const reasonTitle = document.createElement("p");
            reasonTitle.textContent = "Detected indicators:";

            const reasonList = document.createElement("ul");

            reasons.forEach((reason) => {
                const item = document.createElement("li");
                item.textContent = reason;
                reasonList.appendChild(item);
            });

            const closeButton = document.createElement("button");
            closeButton.textContent = "Dismiss";

            closeButton.addEventListener("click", () => {
                host.remove();
            });

            box.append(
                heading,
                message,
                domain,
                score,
                reasonTitle,
                reasonList,
                closeButton
            );

            shadow.append(style, box);
            document.documentElement.appendChild(host);
        },
        args: [
            analysis.risk_score,
            analysis.hostname,
            analysis.reasons || []
        ]
    });
}

const LOCAL_HOSTS = ["127.0.0.1", "localhost", "[::1]"];

async function setBackendStatus(online) {
    await chrome.storage.local.set({ backendOnline: online });
    await chrome.action.setBadgeText({ text: online ? "" : "!" });
}

const recentScans = new Map();
let saveQueue = Promise.resolve();

chrome.webNavigation.onCompleted.addListener(async (details) => {
    const settings = await chrome.storage.local.get("protectionEnabled");

    if (settings.protectionEnabled === false) {
        console.log("LOOKALIKE protection is OFF. Scanning paused.");
        return;
    }
    if (details.frameId !== 0) {
        return;
    }

    // Query strings and fragments often carry tokens, so they are never sent or stored
    let url = details.url;

    if (!url.startsWith("http://") && !url.startsWith("https://")) {
        return;
    }

    const parsed = new URL(url);
    // The LOOKALIKE frontend and API run here; scanning them raises false warnings
    if (LOCAL_HOSTS.includes(parsed.hostname)) {
        return;
    }
    url = parsed.origin + parsed.pathname;

    const { token, server } = await chrome.storage.local.get(["token", "server"]);
    if (!token) {
        return; // nothing is sent until the user logs in
    }

    const key = details.tabId + " " + url;
    if (Date.now() - (recentScans.get(key) || 0) < 30000) {
        return;
    }
    recentScans.set(key, Date.now());

    try {
        const response = await fetch(server + "/scan-url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token
            },
            body: JSON.stringify({ url: url, source: "extension" }),
            signal: AbortSignal.timeout(8000)
        });

        if (response.status === 401) {
            await chrome.storage.local.set({ token: "" });
            await chrome.action.setBadgeText({ text: "!" });
            return;
        }

        if (!response.ok) {
            throw new Error("Backend request failed: " + response.status);
        }

        const result = await response.json();
        const analysis = result.analysis;

        await setBackendStatus(true);

        const activity = {
            url: url,
            hostname: analysis.hostname,
            riskScore: analysis.risk_score,
            riskLevel: analysis.risk_level,
            indicators: analysis.indicators,
            reasons: analysis.reasons,
            timestamp: new Date().toISOString()
        };

        saveQueue = saveQueue.catch(() => {}).then(async () => {
            const stored = await chrome.storage.local.get("browsingActivity");
            const activities = [activity, ...(stored.browsingActivity || [])];
            await chrome.storage.local.set({ browsingActivity: activities.slice(0, 100) });
        });
        await saveQueue;

        console.log("LOOKALIKE scan completed:", activity);

        if (analysis.risk_score >= 25) {
            // Some pages (browser stores, closed tabs) refuse injection
            await showWarning(details.tabId, analysis)
                .catch((error) => console.warn("LOOKALIKE warning not shown:", error.message));
        }

    } catch (error) {
        console.warn("LOOKALIKE scanning error:", error.message);
        recentScans.delete(key); // allow a retry on the next visit
        await setBackendStatus(false).catch(() => {});
    }
});
