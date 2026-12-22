// Port 5500 is the separate dev server; otherwise the API serves this page
const API_URL = location.port === "5500" ? "http://127.0.0.1:8000" : location.origin;
const token = sessionStorage.getItem("lookalike_token");
if (!token) location.replace("login.html");

async function apiFetch(url, options = {}) {
    const res = await fetch(url, { ...options, headers: { ...options.headers, Authorization: "Bearer " + token } });
    if (res.status === 401) {
        sessionStorage.clear();
        location.replace("login.html");
    }
    return res;
}

const statusTag = document.getElementById("apiStatus");
if (statusTag) {
    const install = document.createElement("a");
    install.href = "install.html";
    install.textContent = "Get extension";
    const logout = document.createElement("button");
    logout.type = "button";
    logout.className = "btn";
    logout.textContent = "Log out";
    logout.addEventListener("click", async () => {
        await apiFetch(API_URL + "/auth/logout", { method: "POST" }).catch(() => {});
        sessionStorage.clear();
        location.replace("login.html");
    });
    statusTag.after(install, logout);
}
const SCAN_LOG_KEY = "lookalike_scans";

// Mobile sidebar toggle
const menuBtn = document.getElementById("menuBtn");
const sidebar = document.querySelector(".sidebar");
if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () {
        sidebar.classList.toggle("open");
    });
}

// Top search bar jumps to URL Scanner with ?url= if typed
const topSearchForm = document.getElementById("topSearchForm");
const topSearchInput = document.getElementById("topSearchInput");
if (topSearchForm && topSearchInput) {
    topSearchForm.addEventListener("submit", function (e) {
        const val = topSearchInput.value.trim();
        if (!val) {
            e.preventDefault();
            window.location.href = "url-scan.html";
        }
    });
}

// Pre-fill scanner input if ?url= is passed in query string
const urlInput = document.getElementById("urlInput");
if (urlInput) {
    const params = new URLSearchParams(window.location.search);
    const qUrl = params.get("url");
    if (qUrl && !urlInput.value) {
        urlInput.value = qUrl;
    }
}

// Live URL Scanner on url-scan.html
const urlScanForm = document.getElementById("urlScanForm");
if (urlScanForm) {
    const scanBtn = document.getElementById("scanBtn");
    const scanStatus = document.getElementById("scanStatus");
    const resultPanel = document.getElementById("resultPanel");

    urlScanForm.addEventListener("submit", async function (e) {
        e.preventDefault();

        const rawUrl = urlInput.value.trim();
        if (!rawUrl) {
            showStatus(scanStatus, "Please enter a URL to scan.", "status-error");
            return;
        }

        scanBtn.disabled = true;
        scanBtn.textContent = "Scanning...";
        resultPanel.classList.add("hidden");
        showStatus(scanStatus, "Scanning URL...", "status-loading");

        try {
            const res = await apiFetch(API_URL + "/scan-url", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: rawUrl })
            });

            const data = await res.json();

            if (!res.ok) {
                const errMsg = data.detail || "Unable to scan URL.";
                showStatus(scanStatus, errMsg, "status-error");
                return;
            }

            scanStatus.classList.add("hidden");
            showResult(data);
            saveScan(data);

        } catch (err) {
            showStatus(
                scanStatus,
                "Could not connect to FastAPI backend at " + API_URL,
                "status-error"
            );
        } finally {
            scanBtn.disabled = false;
            scanBtn.textContent = "Scan URL";
        }
    });
}

function showResult(data) {
    const panel = document.getElementById("resultPanel");
    const info = data.analysis || {};

    document.getElementById("resUrl").textContent = data.submitted_url || "";
    document.getElementById("resHostname").textContent = info.hostname || "N/A";
    document.getElementById("resStatus").textContent =
        data.saved === false ? "Completed (not saved)" : (data.scan_status || "Completed");
    document.getElementById("resScore").textContent = info.risk_score ?? 0;

    const badge = document.getElementById("resBadge");
    const level = info.risk_level || "Low";
    badge.textContent = level;
    badge.className = "risk-badge";

    if (level.toLowerCase() === "high") {
        badge.classList.add("risk-high");
    } else if (level.toLowerCase() === "medium") {
        badge.classList.add("risk-medium");
    } else {
        badge.classList.add("risk-low");
    }

    fillList("resIndicators", info.indicators, "No suspicious indicators detected.");
    fillList("resReasons", info.reasons, "No warning reasons flagged.");

    document.getElementById("resDisclaimer").textContent =
        data.disclaimer || "Indicator scores assist triage and do not constitute proof of malice.";

    panel.classList.remove("hidden");
}

function fillList(id, items, emptyText) {
    const ul = document.getElementById(id);
    ul.innerHTML = "";

    if (!items || items.length === 0) {
        const li = document.createElement("li");
        li.textContent = emptyText;
        ul.appendChild(li);
        return;
    }

    items.forEach(function (txt) {
        const li = document.createElement("li");
        li.textContent = txt;
        ul.appendChild(li);
    });
}

function showStatus(el, msg, cls) {
    el.textContent = msg;
    el.className = "status-msg " + cls;
    el.classList.remove("hidden");
}

// Session scan history helpers
function getSavedScans() {
    try {
        const raw = sessionStorage.getItem(SCAN_LOG_KEY);
        return raw ? JSON.parse(raw) : [];
    } catch (e) {
        return [];
    }
}

function saveScan(data) {
    const info = data.analysis || {};
    const list = getSavedScans();
    const now = new Date();
    const timeStr = now.toTimeString().slice(0, 8);

    list.unshift({
        time: timeStr,
        target: info.hostname || data.submitted_url || "URL",
        level: info.risk_level || "Low",
        score: info.risk_score ?? 0,
        note: (info.indicators && info.indicators.length)
            ? info.indicators.join(", ")
            : (data.scan_status || "Scanned"),
        preview: false
    });

    try {
        sessionStorage.setItem(SCAN_LOG_KEY, JSON.stringify(list.slice(0, 30)));
    } catch (e) {
        // Ignore storage quota issues
    }
}

// Dashboard uses the backend database as its source of truth.
const activityBody = document.getElementById("activityBody");
if (activityBody) {
    let activeFilter = "all";
    let dashboardScans = [];

    function updateDashboard(scans) {
        dashboardScans = scans;
        const highCount = scans.filter(x => (x.level || "").toLowerCase() === "high").length;
        const medCount = scans.filter(x => (x.level || "").toLowerCase() === "medium").length;
        const lowCount = scans.length - highCount - medCount;
        const total = scans.length;

        setText("statScanned", total);
        setText("statHigh", highCount);
        setText("statMed", medCount);
        setText("statLow", lowCount);

        const pLow = total ? Math.round((lowCount / total) * 100) : 0;
        const pMed = total ? Math.round((medCount / total) * 100) : 0;
        const pHigh = total ? Math.round((highCount / total) * 100) : 0;
        setText("pctLow", pLow + "%");
        setText("pctMed", pMed + "%");
        setText("pctHigh", pHigh + "%");
        setWidth("barLow", pLow + "%");
        setWidth("barMed", pMed + "%");
        setWidth("barHigh", pHigh + "%");
        drawChart(scans);
        renderRows(scans, activeFilter);
    }

    document.querySelectorAll(".tab-btn").forEach(function (btn) {
        btn.addEventListener("click", function () {
            document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            activeFilter = btn.getAttribute("data-filter") || "all";
            renderRows(dashboardScans, activeFilter);
        });
    });

    async function loadDashboardScans() {
        try {
            const response = await apiFetch(API_URL + "/scans?limit=500");
            if (!response.ok) throw new Error("Could not load scan history.");
            const data = await response.json();
            const scans = (data.scans || []).map(row => ({
                time: row.scanned_at ? new Date(row.scanned_at).toLocaleString() : "--",
                target: row.hostname || row.url || "Unknown URL",
                level: row.risk_level || "Low",
                score: Number(row.risk_score) || 0,
                note: row.indicators || "No indicators recorded",
                preview: false
            }));
            updateDashboard(scans);
            setText("dashboardDataStatus", "Live database history");
        } catch (error) {
            const local = getSavedScans();
            updateDashboard(local);
            setText("dashboardDataStatus", "Backend unavailable — showing this session only");
        }
    }

    loadDashboardScans();
}

function renderRows(rows, filter) {
    activityBody.innerHTML = "";

    const filtered = rows.filter(function (r) {
        if (filter === "all") return true;
        return (r.level || "").toLowerCase() === filter;
    });

    if (filtered.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.textContent = "No entries match this filter.";
        tr.appendChild(td);
        activityBody.appendChild(tr);
        return;
    }

    filtered.forEach(function (r) {
        const tr = document.createElement("tr");

        const tdTime = document.createElement("td");
        tdTime.textContent = r.time || "--";

        const tdTarget = document.createElement("td");
        tdTarget.textContent = r.target || "";
        if (r.preview) {
            const tag = document.createElement("span");
            tag.className = "preview-pill";
            tag.textContent = "Preview";
            tdTarget.appendChild(tag);
        }

        const tdLevel = document.createElement("td");
        const badge = document.createElement("span");
        const lv = (r.level || "Low").toLowerCase();
        badge.className = "badge-risk " + (lv === "high" ? "risk-high" : lv === "medium" ? "risk-medium" : "risk-low");
        badge.textContent = (r.level || "Low").toUpperCase();
        tdLevel.appendChild(badge);

        const tdScore = document.createElement("td");
        tdScore.textContent = (r.score ?? 0) + " / 100";

        const tdNote = document.createElement("td");
        tdNote.textContent = r.note || "";

        tr.appendChild(tdTime);
        tr.appendChild(tdTarget);
        tr.appendChild(tdLevel);
        tr.appendChild(tdScore);
        tr.appendChild(tdNote);

        activityBody.appendChild(tr);
    });
}

function drawChart(scans) {
    const line = document.getElementById("chartLine");
    const dots = document.getElementById("chartDots");
    const empty = document.getElementById("chartEmpty");
    if (!line || !dots || !empty) return;

    dots.innerHTML = "";
    if (!scans.length) {
        line.setAttribute("points", "");
        empty.style.display = "block";
        return;
    }

    empty.style.display = "none";
    const recent = scans.slice(0, 8).reverse();
    const stepX = recent.length > 1 ? 360 / (recent.length - 1) : 0;

    const pts = recent.map(function (s, idx) {
        const score = Math.max(0, Math.min(100, Number(s.score) || 0));
        const x = recent.length > 1 ? 30 + idx * stepX : 210;
        const y = 125 - (score / 100) * 100;

        const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        c.setAttribute("cx", x);
        c.setAttribute("cy", y);
        c.setAttribute("r", "4");
        c.setAttribute("fill", "#0284C7");
        dots.appendChild(c);

        return x + "," + y;
    });

    line.setAttribute("points", pts.join(" "));
}

function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
}

function setWidth(id, w) {
    const el = document.getElementById(id);
    if (el) el.style.width = w;
}

// Domain Search & Report forms
async function callApi(path, options) {
    let res;
    try {
        res = await apiFetch(API_URL + path, options);
    } catch (e) {
        throw new Error("Could not connect to FastAPI backend at " + API_URL);
    }
    const data = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error(data.detail || "Request failed (" + res.status + ").");
    return data;
}

function postJson(body) {
    return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
}

const domainForm = document.getElementById("domainForm");
if (domainForm) {
    const status = document.getElementById("domainStatus");
    const output = document.createElement("div");
    status.after(output);
    domainForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        const button = document.getElementById("domainBtn");
        button.disabled = true;
        output.innerHTML = "";
        showStatus(status, "Generating variations...", "status-loading");
        try {
            const data = await callApi("/search-domain", postJson({ domain: document.getElementById("domainInput").value }));
            showStatus(status, data.total_variations + " possible variations of " + data.official_domain +
                " (showing 50 closest). These are not verified threats." + (data.saved ? "" : " Not saved: database unavailable."), "status-info");
            const detail = document.createElement("pre");
            detail.style.whiteSpace = "pre-wrap";
            const list = document.createElement("ul");
            function addButton(parent, label, run) {
                const b = document.createElement("button");
                b.type = "button";
                b.className = "btn";
                b.textContent = label;
                b.addEventListener("click", async function () {
                    detail.textContent = "Loading...";
                    try { detail.textContent = await run(); } catch (err) { detail.textContent = err.message; }
                });
                parent.appendChild(b);
            }
            data.variations.slice(0, 50).forEach(function (name) {
                const li = document.createElement("li");
                li.textContent = name + " (" + Math.round(data.similarity[name] * 100) + "% similar) ";
                addButton(li, "DNS", async function () {
                    const d = await callApi("/dns/" + name);
                    return name + ": " + d.status + "\n" + d.records.map(function (r) { return r.type + " " + r.value; }).join("\n");
                });
                addButton(li, "Certificates", async function () {
                    const c = await callApi("/certificates/" + name);
                    return c.records.length + " certificate records for " + name + ". " + c.note + "\n" +
                        c.records.map(function (r) { return r.status.toUpperCase() + " | " + r.names + " | " + r.issuer + " | " + r.not_before + " to " + r.not_after; }).join("\n");
                });
                list.appendChild(li);
            });
            output.append(detail, list);
        } catch (err) {
            showStatus(status, err.message, "status-error");
        } finally {
            button.disabled = false;
        }
    });
}

const reportForm = document.getElementById("reportForm");
if (reportForm) {
    reportForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        const status = document.getElementById("reportStatus");
        const button = reportForm.querySelector("button[type=submit]");
        button.disabled = true;
        showStatus(status, "Submitting...", "status-loading");
        try {
            const data = await callApi("/reports", postJson({
                url: document.getElementById("suspiciousUrl").value,
                impersonated_domain: document.getElementById("impersonatedDomain").value,
                reason: document.getElementById("reportReason").value
            }));
            showStatus(status, data.message + " (Report #" + data.report_id + ")", "status-info");
            reportForm.reset();
        } catch (err) {
            showStatus(status, err.message, "status-error");
        } finally {
            button.disabled = false;
        }
    });
}


// Show the actual backend/database connection state on each page.
const apiStatusTag = document.getElementById("apiStatus");
if (apiStatusTag) {
    fetch(API_URL + "/health")
        .then(response => response.ok ? response.json() : Promise.reject())
        .then(data => {
            apiStatusTag.textContent = data.database === "connected"
                ? "FastAPI: Connected · MySQL: Connected"
                : "FastAPI: Running · MySQL: Unavailable";
        })
        .catch(() => {
            apiStatusTag.textContent = "FastAPI: Not connected";
        });
}

const splash = document.getElementById("splash");
if (splash) {
    setTimeout(function () {
        splash.classList.add("hide");
    }, 1100);

    splash.addEventListener("click", function () {
        splash.classList.add("hide");
    });
}