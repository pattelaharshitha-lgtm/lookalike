// Runs background.js against a fake chrome API and a real or unreachable backend.
// node backend/tests/test_extension.js   (API must be running on port 8000)
const fs = require("fs"), vm = require("vm"), path = require("path"), assert = require("assert");
const source = fs.readFileSync(path.join(__dirname, "../../extension/background.js"), "utf8");

let token;

async function logIn() {
    const post = p => fetch("http://127.0.0.1:8000/auth/" + p, { method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "ext_tester", password: "test-password" }) });
    await post("register");
    token = (await (await post("login")).json()).token;
}

function load(fetchImpl) {
    const store = { server: "http://127.0.0.1:8000", token }, seen = { warnings: 0, badge: "" };
    let listener;
    const chrome = {
        storage: { local: { get: async k => Object.fromEntries([].concat(k).map(n => [n, store[n]])), set: async o => Object.assign(store, o) } },
        scripting: { executeScript: async () => { seen.warnings++; } },
        action: { setBadgeText: async o => { seen.badge = o.text; } },
        webNavigation: { onCompleted: { addListener: f => { listener = f; } } }
    };
    vm.runInNewContext(source, { chrome, fetch: fetchImpl, URL, AbortSignal, console: { log() {}, warn() {} } });
    return { store, seen, visit: url => listener({ url, tabId: 1, frameId: 0 }) };
}

(async () => {
    await logIn();
    const live = load(fetch);
    await live.visit("http://192.168.1.1/login?token=secret");
    assert.strictEqual(live.store.browsingActivity.length, 1);
    assert.ok(!live.store.browsingActivity[0].url.includes("secret"));
    assert.strictEqual(live.seen.warnings, 1);
    await live.visit("http://127.0.0.1:5500/index.html");
    assert.strictEqual(live.store.browsingActivity.length, 1);

    const down = load(async () => { throw new Error("offline"); });
    await down.visit("https://example.com/");
    assert.strictEqual(down.store.backendOnline, false);
    assert.strictEqual(down.seen.badge, "!");
    console.log("extension tests passed");
})().catch(e => { console.error(e); process.exit(1); });
