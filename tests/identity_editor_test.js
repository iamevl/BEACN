const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(
    "console/static/js/identity-editor.js",
    "utf8"
);

class FakeElement {
    constructor(id) {
        this.id = id;
        this.hidden = false;
        this.disabled = false;
        this.value = "";
        this.textContent = "";
        this._innerHTML = "";
        this.options = [];
        this.listeners = new Map();
    }

    set innerHTML(value) {
        this._innerHTML = value;
        this.options = [...String(value).matchAll(/<option value="([^"]*)"/g)]
            .map(match => ({value: match[1]}));
    }

    get innerHTML() {
        return this._innerHTML;
    }

    addEventListener(type, listener) {
        this.listeners.set(type, listener);
    }

    async click() {
        return this.listeners.get("click")?.();
    }

    dispatch(type, event = {}) {
        return this.listeners.get(type)?.(event);
    }

    focus() {
        this.focused = true;
    }

    scrollIntoView() {}
}

function editorEnvironment() {
    const ids = [
        "identityEditor",
        "identityDisplayName",
        "identityDeviceType",
        "identityConnectionMethod",
        "identityConnectionParent",
        "identityManagementUrl",
        "identityNotes",
        "identityEditorTarget",
        "identitySourceBadge",
        "identityEditorMessage",
        "cancelIdentityBtn",
        "saveIdentityBtn",
    ];
    const elements = new Map(ids.map(id => [id, new FakeElement(id)]));
    const events = [];
    const storage = [];
    const context = {
        Array,
        Date,
        String,
        encodeURIComponent,
        console,
        esc: value => String(value ?? ""),
        deviceTypeDetails: type => ({icon: "", label: type}),
        CustomEvent: class CustomEvent {
            constructor(type) { this.type = type; }
        },
        document: {
            getElementById: id => elements.get(id),
        },
        window: {
            dispatchEvent: event => events.push(event.type),
            localStorage: {setItem: (key, value) => storage.push([key, value])},
        },
    };
    vm.createContext(context);
    vm.runInContext(SOURCE, context);
    return {context, elements, events, storage};
}

function sampleDevices() {
    return [
        {
            ip: "192.0.2.240",
            hostname: "unplaced.example.invalid",
            display_name: "Unplaced camera",
            device_type: "camera",
            connection_method: "automatic",
        },
        {
            ip: "192.0.2.1",
            hostname: "router.example.invalid",
            display_name: "Primary router",
            device_type: "router",
        },
    ];
}

test("in-context identity editor opens and cancels without a write", async () => {
    const {context, elements} = editorEnvironment();
    let fetchCalls = 0;
    context.mountIdentityEditor({
        getDevices: sampleDevices,
        getInfrastructure: () => [],
    });

    context.fetch = async () => {
        fetchCalls += 1;
        throw new Error("opening must not fetch");
    };

    await context.requestIdentityEditorForDevice(sampleDevices()[0]);
    assert.equal(fetchCalls, 0);
    assert.equal(elements.get("identityEditor").hidden, false);
    assert.equal(elements.get("identityEditorTarget").textContent, "unplaced.example.invalid · 192.0.2.240");
    assert.equal(elements.get("identityDisplayName").focused, true);

    await elements.get("cancelIdentityBtn").click();
    assert.equal(fetchCalls, 0);
    assert.equal(elements.get("identityEditor").hidden, true);
});

test("identity save uses the canonical endpoint and emits refresh state", async () => {
    const {context, elements, events, storage} = editorEnvironment();
    let saved;
    const device = sampleDevices()[0];
    const fetchCalls = [];
    context.mountIdentityEditor({
        getDevices: sampleDevices,
        getInfrastructure: () => [],
        onSaved: detail => { saved = detail; },
    });
    context.fetch = async (url, options) => {
        fetchCalls.push({url, options});
        return {
            ok: true,
            async json() { return {ok: true}; },
        };
    };

    await context.requestIdentityEditorForDevice(device);
    elements.get("identityDisplayName").value = "Assigned camera";
    elements.get("identityDeviceType").value = "camera";
    elements.get("identityConnectionMethod").value = "wired";
    elements.get("identityConnectionParent").value = "device:192.0.2.1";
    await elements.get("saveIdentityBtn").click();

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "/api/device/192.0.2.240/identity");
    assert.equal(JSON.parse(fetchCalls[0].options.body).connection_parent_ip, "192.0.2.1");
    assert.equal(saved.device, device);
    assert.equal(elements.get("identityEditor").hidden, true);
    assert.deepEqual(events, ["topology:updated"]);
    assert.equal(storage.length, 1);
});

test("editor source has one explicit identity persistence path and no open-time write", () => {
    assert.equal((SOURCE.match(/\/api\/device\/\$\{encodeURIComponent\(device\.ip\)\}\/identity/g) || []).length, 1);
    const openBlock = SOURCE.slice(
        SOURCE.indexOf("async function openIdentityEditorForDevice"),
        SOURCE.indexOf("async function saveIdentity")
    );
    assert.doesNotMatch(openBlock, /fetch\(/);
    assert.match(SOURCE, /cancelIdentityBtn/);
    assert.match(SOURCE, /topology:updated/);
});
