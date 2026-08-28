const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {spawnSync} = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const STATIC_JS = path.join(ROOT, "console", "static", "js");
const PROFILE_IP = "192.0.2.10";

const device = {
    ip: PROFILE_IP,
    hostname: "offline-agent.example.invalid",
    display_name: "Offline agent",
    device_type: "computer",
    device_type_source: "agent",
    is_online: 0,
    agent_available: 0,
    agent_version: "1.0",
    agent_last_seen: "2026-08-27T12:00:00Z",
    iperf_available: 0,
    management_url: "",
};

const storage = {
    summary: {
        drive_count: 2,
        capacity_bytes: 7300000000000,
        health_state: "healthy",
        health_reason_code: "no_known_issue",
        health_reason: "No known physical-drive health issue was detected.",
    },
    physical_drives: [
        {
            model: "Synthetic HDD",
            protocol: "sata",
            media_type: "hdd",
            capacity_bytes: 4000000000000,
            health_state: "healthy",
            health_reason: "No known physical-drive health issue was detected.",
            temperature_c: 35,
            power_on_hours: 1200,
        },
        {
            model: "Synthetic NVMe",
            protocol: "nvme",
            media_type: "ssd",
            capacity_bytes: 3300000000000,
            health_state: "healthy",
            health_reason: "No known physical-drive health issue was detected.",
            temperature_c: 48,
            power_on_hours: 400,
        },
    ],
    collection: {status: "success"},
};

const storageUnavailable = {
    summary: {
        drive_count: 0,
        capacity_bytes: 0,
        health_state: "unknown",
        health_reason_code: "collection_unavailable",
        health_reason: "Physical-drive health is unavailable.",
    },
    physical_drives: [],
    collection: {
        status: "permission_denied",
        reason: "Physical-drive health requires additional agent permission.",
    },
};

const scriptNames = [
    "core.js",
    "identity-editor.js",
    "device-profile.js",
    "device-types.js",
    "hardware.js",
    "docker.js",
    "devices.js",
    "health.js",
    "network.js",
];

function identityEditorMarkup() {
    return `
      <section id="identityEditor" hidden>
        <p id="identityEditorTarget">Select a device to edit.</p>
        <span id="identitySourceBadge">Unknown</span>
        <input id="identityDisplayName">
        <select id="identityDeviceType"><option value="computer">PC</option></select>
        <select id="identityConnectionMethod"><option value="automatic">No parent</option></select>
        <select id="identityConnectionParent"><option value="">Select infrastructure device</option></select>
        <input id="identityManagementUrl">
        <textarea id="identityNotes"></textarea>
        <p id="identityEditorMessage"></p>
        <button id="cancelIdentityBtn">Cancel</button>
        <button id="saveIdentityBtn">Save identity</button>
      </section>`;
}

function page(scenario) {
    const scripts = scriptNames
        .map(name => fs.readFileSync(path.join(STATIC_JS, name), "utf8"))
        .map(source => source.replaceAll("</script", "<\\/script"))
        .map(source => `<script>${source}</script>`)
        .join("");

    return `<!doctype html>
      <html><body>
        <select id="deviceSelect"></select>
        <div id="output"></div><div id="status"></div>
        <button id="scanBtn"></button><button id="refreshAgentBtn"></button>
        <button id="pingBtn"></button><button id="portsBtn"></button>
        <button id="iperfBtn"></button><button id="iperfReverseBtn"></button>
        <button id="resultsBtn"></button><button id="editIdentityBtn"></button>
        <span id="onlineCount"></span><span id="agentCount"></span>
        <span id="iperfCount"></span><span id="lastRefresh"></span>
        <div id="heroName"></div><div id="heroSubtitle"></div>
        <div id="heroTypeIcon"></div><div id="heroStatus"></div>
        <div id="heroQuickActions"></div><div id="classificationSourceBadge"></div>
        <div id="tab-overview" class="tab-panel"></div>
        <div id="tab-storage" class="tab-panel"></div>
        <div id="tab-network" class="tab-panel"></div>
        <div id="tab-performance" class="tab-panel"></div>
        <div id="tab-hardware" class="tab-panel"></div>
        <div id="tab-services" class="tab-panel"></div>
        <div id="tab-docker" class="tab-panel"></div>
        <div id="tab-history" class="tab-panel"></div>
        <div id="healthGreeting"></div><div id="healthStatus"><span class="health-status-label"></span></div>
        <div id="healthSummary"></div><div id="healthScore"></div>
        <div id="healthScoreBlock"></div><div id="dockerCount"></div>
        <div id="healthChecks"></div>
        ${identityEditorMarkup()}
        <pre id="result"></pre>
        <script>
          window.requests = [];
          window.errors = [];
          window.addEventListener("error", event => window.errors.push(event.message));
          window.addEventListener("unhandledrejection", event => window.errors.push(String(event.reason)));
          window.loadTelemetry = async () => {};
          window.drawTelemetryChart = () => {};
          window.drawHardwareHistoryCharts = () => {};
          window.bindRangeButtons = () => {};
          window.refreshTopology = () => {};
          window.fetch = async (url, options = {}) => {
            window.requests.push({url: String(url), method: options.method || "GET"});
            const path = new URL(url, window.location.href).pathname;
            const body = path === "/api/devices"
              ? {devices: [${JSON.stringify(device)}], infrastructure: [], scan: {running: false, last_error: ""}}
              : path === "/api/relationships"
                ? {relationships: [], unresolved_relationships: []}
                : path === "/api/results"
                  ? {results: []}
                  : path === "/api/docker/${PROFILE_IP}"
                    ? {available: false, error: "Fixture"}
                    : path === "/api/device/${PROFILE_IP}/storage"
                      ? {ok: true, storage: ${JSON.stringify(scenario === "storage-unknown" ? storageUnavailable : storage)}}
                    : path === "/api/health"
                      ? {greeting: "Good afternoon", score: 82, status: "Attention", summary: "Your network may need some attention.", counts: {containers_running: 1}, checks: [{id: "agents", state: "warning", message: "1 managed BEACN agent is offline.", details: {agents_offline: 1}}]}
                      : {ok: true, device: ${JSON.stringify(device)}, agent: ${JSON.stringify({
                        disks: [{
                          mountpoint: "/",
                          device: "/dev/synthetic-volume",
                          filesystem: "ext4",
                          total_bytes: 1000000000000,
                          used_bytes: 250000000000,
                          free_bytes: 750000000000,
                          percent: 25,
                        }],
                      })}};
            return {
              ok: true,
              headers: {get: name => name === "content-type" ? "application/json" : ""},
              async json() { return body; },
              async text() { return JSON.stringify(body); },
            };
          };
        </script>
        ${scripts}
        <script>
          const loadCount = Number(sessionStorage.getItem("health-navigation-loads") || 0) + 1;
          sessionStorage.setItem("health-navigation-loads", String(loadCount));
          window.helperCalls = [];
          const profileBootstrap = window.openDashboardDeviceProfile;
          window.openDashboardDeviceProfile = async (...args) => {
            window.helperCalls.push(args);
            return profileBootstrap(...args);
          };

          function record() {
            const profileVisible = document.getElementById("heroName").textContent === "Offline agent";
            const editorVisible = !document.getElementById("identityEditor").hidden;
            const row = document.querySelector("[data-health-target]");
            document.getElementById("result").textContent = JSON.stringify({
              loadCount,
              path: window.location.pathname + window.location.search + window.location.hash,
              selectedIp: document.getElementById("deviceSelect").value,
              profileVisible,
              editorVisible,
              editorTarget: document.getElementById("identityEditorTarget").textContent,
              storageText: document.getElementById("tab-storage").textContent,
              healthDeviceIp: row?.dataset.healthDeviceIp || "",
              methods: window.requests.map(request => request.method),
              errors: window.errors,
              helperCalls: window.helperCalls,
            });
          }

          function poll() {
            const profileReady =
              document.getElementById("heroName").textContent === "Offline agent";
            const healthReady = document.querySelector("[data-health-target]");
            const editorReady = !document.getElementById("identityEditor").hidden;
            const storageReady = document.getElementById("tab-storage").textContent.includes("Physical Drives") &&
              document.getElementById("tab-storage").textContent.includes("Volumes");

            if (${JSON.stringify(scenario)} === "health" && healthReady && !window.healthActivated) {
              window.healthActivated = true;
              healthReady.click();
            }

            if (
              (${JSON.stringify(scenario)} === "health" && profileReady && window.healthActivated && window.helperCalls.length > 0) ||
              (${JSON.stringify(scenario)} === "direct" && profileReady) ||
              (${JSON.stringify(scenario)} === "identity" && editorReady) ||
              (${JSON.stringify(scenario)} === "storage" && storageReady)
            ) {
              record();
              return;
            }
            setTimeout(poll, 10);
          }

          poll();
          setTimeout(() => {
            if (!document.getElementById("result").textContent) record();
          }, 2000);
        </script>
      </body></html>`;
}

async function browserResult(scenario, query = "") {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "beacn-health-browser-"));
    const file = path.join(directory, "fixture.html");
    fs.writeFileSync(file, page(scenario));
    const result = spawnSync("chromium-browser", [
        "--headless", "--no-sandbox", "--disable-gpu",
        "--disable-crash-reporter", "--disable-breakpad",
        "--disable-software-rasterizer", "--disable-dev-shm-usage",
        "--disable-background-timer-throttling",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=5000", "--dump-dom",
        `file://${file}${query ? `?${query.replace(/^\?/, "")}` : ""}`,
    ], {encoding: "utf8"});
    fs.rmSync(directory, {recursive: true, force: true});
    assert.equal(result.status, 0, result.stderr);
    const match = result.stdout.match(/<pre id="result">([^<]+)<\/pre>/);
    assert.ok(match, result.stdout);
    return JSON.parse(match[1].replaceAll("&quot;", '"').replaceAll("&amp;", "&"));
}

test("single offline-agent finding renders the exact profile through Dashboard bootstrap", async () => {
    const result = await browserResult("health");
    assert.equal(result.loadCount, 1);
    assert.equal(result.selectedIp, PROFILE_IP);
    assert.equal(result.profileVisible, true);
    assert.equal(result.editorVisible, false);
    assert.equal(result.healthDeviceIp, PROFILE_IP);
    assert.deepEqual(result.helperCalls, [[PROFILE_IP]]);
    assert.ok(result.methods.every(method => method === "GET"));
});

test("normal direct device URL still renders the selected profile", async () => {
    const result = await browserResult("direct", `?device=${PROFILE_IP}`);
    assert.equal(result.loadCount, 1);
    assert.equal(result.selectedIp, PROFILE_IP);
    assert.equal(result.profileVisible, true);
    assert.equal(result.editorVisible, false);
});

test("direct identity URL still opens the exact canonical editor", async () => {
    const result = await browserResult(
        "identity",
        `?device=${PROFILE_IP}&edit=identity#identityEditor`
    );
    assert.equal(result.loadCount, 1);
    assert.equal(result.selectedIp, PROFILE_IP);
    assert.equal(result.profileVisible, true);
    assert.equal(result.editorVisible, true);
    assert.equal(result.editorTarget, `offline-agent.example.invalid · ${PROFILE_IP}`);
    assert.ok(result.methods.every(method => method === "GET"));
});

test("Storage profile separates physical drives from filesystem volumes", async () => {
    const result = await browserResult("storage", `?device=${PROFILE_IP}`);
    assert.match(result.storageText, /Physical Drives/);
    assert.match(result.storageText, /Synthetic HDD/);
    assert.match(result.storageText, /Synthetic NVMe/);
    assert.match(result.storageText, /Volumes/);
    assert.match(result.storageText, /ext4/);
    assert.deepEqual(result.errors, []);
});

test("Storage profile presents unavailable physical health as Unknown", async () => {
    const result = await browserResult("storage-unknown", `?device=${PROFILE_IP}`);
    assert.match(result.storageText, /Physical Drives/);
    assert.match(result.storageText, /Unknown/);
    assert.match(result.storageText, /additional agent permission/);
    assert.doesNotMatch(result.storageText, /Critical/);
    assert.match(result.storageText, /Volumes/);
    assert.deepEqual(result.errors, []);
});
