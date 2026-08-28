const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(
    "console/static/js/health.js",
    "utf8"
);


class FakeElement {
    constructor(id) {
        this.id = id;
        this.textContent = "";
        this.innerHTML = "";
        this.hidden = false;
        this.style = {setProperty() {}};
        this.listeners = new Map();
        this.children = [];
    }

    set innerHTML(value) {
        this._innerHTML = value;
        this.children = [...String(value).matchAll(
            /<button[\s\S]*?data-health-target="([^"]*)"[\s\S]*?data-health-device-ip="([^"]*)"[\s\S]*?aria-label="([^"]*)"/g
        )].map(match => ({
            dataset: {healthTarget: match[1], healthDeviceIp: match[2]},
            ariaLabel: match[3],
            listeners: new Map(),
            addEventListener(type, listener) {
                this.listeners.set(type, listener);
            },
            click() {
                return this.listeners.get("click")?.();
            },
        }));
    }

    get innerHTML() {
        return this._innerHTML;
    }

    querySelector(selector) {
        if (selector === ".health-status-label") {
            if (!this.statusLabel) {
                this.statusLabel = new FakeElement("healthStatusLabel");
            }
            return this.statusLabel;
        }
        return null;
    }

    addEventListener(type, listener) {
        this.listeners.set(type, listener);
    }
}


function environment(devices = []) {
    const ids = [
        "healthGreeting",
        "healthStatus",
        "healthSummary",
        "healthScore",
        "healthScoreBlock",
        "dockerCount",
        "healthChecks",
    ];
    const elements = new Map(
        ids.map(id => [id, new FakeElement(id)])
    );
    const navigations = [];
    const context = {
        Array,
        Date,
        Math,
        Number,
        String,
        URLSearchParams,
        devices,
        clearInterval() {},
        setInterval() { return 1; },
        esc: value => String(value ?? "")
            .replaceAll("&", "&amp;")
            .replaceAll('"', "&quot;"),
        document: {
            getElementById: id => elements.get(id),
            querySelectorAll: selector => selector === "[data-health-target]"
                ? elements.get("healthChecks").children
                : [],
        },
        window: {
            location: {
                assign: target => navigations.push(target),
                href: "",
            },
            setInterval() { return 1; },
        },
        console,
    };
    vm.createContext(context);
    vm.runInContext(SOURCE, context);
    return {context, elements, navigations};
}


function device(ip, fields = {}) {
    return {
        ip,
        hostname: `${ip}.example.invalid`,
        is_online: 1,
        agent_available: 1,
        agent_version: "1.0",
        agent_last_seen: "2026-08-27T12:00:00Z",
        ...fields,
    };
}


test("a single offline agent targets the exact device profile", async () => {
    const affected = device("192.0.2.10", {
        display_name: "Offline agent",
        is_online: 0,
        agent_available: 0,
    });
    const {context, elements, navigations} = environment([
        affected,
        device("192.0.2.11"),
    ]);
    const check = {
        id: "agents",
        state: "warning",
        message: "1 managed BEACN agent is offline.",
        details: {agents_offline: 1},
    };

    const target = context.healthFindingNavigation(check);
    assert.equal(target.href, "/?device=192.0.2.10");
    assert.equal(target.label, "Open Offline agent device profile");

    context.renderHealthChecks([check]);
    const row = elements.get("healthChecks").children[0];
    assert.match(elements.get("healthChecks").innerHTML, /<button/);
    assert.equal(row.dataset.healthTarget, "/?device=192.0.2.10");
    assert.equal(row.dataset.healthDeviceIp, "192.0.2.10");

    let fetchCalls = 0;
    context.fetch = async () => {
        fetchCalls += 1;
        throw new Error("navigation must not write");
    };
    await row.click();

    assert.deepEqual(navigations, ["/?device=192.0.2.10"]);
    assert.equal(fetchCalls, 0);
});


test("aggregate offline findings stay non-clickable without a filtered view", () => {
    const {context, elements, navigations} = environment([
        device("192.0.2.20", {is_online: 0}),
        device("192.0.2.21", {is_online: 0}),
    ]);
    const check = {
        id: "devices",
        state: "info",
        message: "2 discovered devices are currently offline.",
        details: {devices_offline: 2},
    };

    assert.equal(context.healthFindingNavigation(check), null);
    context.renderHealthChecks([check]);
    assert.doesNotMatch(elements.get("healthChecks").innerHTML, /<button/);
    assert.match(
        elements.get("healthChecks").innerHTML,
        /2 discovered devices are currently offline\./
    );
    assert.deepEqual(navigations, []);
});


test("informational findings remain non-actionable and health content is unchanged", async () => {
    const {context, elements} = environment([
        device("192.0.2.30"),
    ]);
    context.fetch = async () => ({
        async json() {
            return {
                greeting: "Good afternoon",
                score: 82,
                status: "Attention",
                summary: "Your network may need some attention.",
                counts: {containers_running: 1},
                checks: [{
                    id: "discovery",
                    state: "ok",
                    message: "Discovery completed. 1 device found in 2s.",
                    details: {},
                }, {
                    id: "docker",
                    state: "ok",
                    message: "Docker is healthy with 1 of 1 containers running.",
                    details: {},
                }],
            };
        },
    });

    await context.refreshHealth();

    assert.equal(elements.get("healthScore").textContent, 82);
    assert.equal(elements.get("healthStatus").statusLabel.textContent, "Attention");
    assert.equal(
        elements.get("healthSummary").textContent,
        "Your network may need some attention."
    );
    assert.doesNotMatch(elements.get("healthChecks").innerHTML, /<button/);
    assert.match(
        elements.get("healthChecks").innerHTML,
        /Discovery completed\. 1 device found in 2s\./
    );
    assert.match(
        elements.get("healthChecks").innerHTML,
        /Docker is healthy with 1 of 1 containers running\./
    );
});


test("actionable findings use a native button for keyboard activation", () => {
    const {context, elements} = environment([
        device("192.0.2.40", {is_online: 0}),
    ]);
    context.renderHealthChecks([{
        id: "devices",
        state: "info",
        message: "1 discovered device is currently offline.",
        details: {devices_offline: 1},
    }]);

    const html = elements.get("healthChecks").innerHTML;
    assert.match(html, /<button/);
    assert.match(html, /type="button"/);
    assert.match(
        html,
        /aria-label="Open 192\.0\.2\.40\.example\.invalid device profile"/
    );
});


test("health navigation hands the exact device to the Dashboard profile bootstrap", async () => {
    const {context, elements, navigations} = environment([
        device("192.0.2.50", {is_online: 0, agent_available: 0}),
    ]);
    const opened = [];
    context.window.openDashboardDeviceProfile = async ip => {
        opened.push(ip);
        return true;
    };

    context.renderHealthChecks([{
        id: "agents",
        state: "warning",
        message: "1 managed BEACN agent is offline.",
        details: {agents_offline: 1},
    }]);

    await elements.get("healthChecks").children[0].click();

    assert.deepEqual(opened, ["192.0.2.50"]);
    assert.deepEqual(navigations, []);
});
