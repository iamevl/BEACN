"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const TREE_SOURCE = fs.readFileSync(
    "console/static/js/topology-tree.js",
    "utf8"
);
const VIEW_SOURCE = fs.readFileSync(
    "console/static/js/topology-view-model.js",
    "utf8"
);
const TOPOLOGY_SOURCE = fs.readFileSync(
    "console/static/js/topology.js",
    "utf8"
);
const DEVICE_TYPES_SOURCE = fs.readFileSync(
    "console/static/js/device-types.js",
    "utf8"
);
const DEVICE_SOURCE = fs.readFileSync(
    "console/static/js/devices.js",
    "utf8"
);
const PROFILE_SOURCE = fs.readFileSync(
    "console/static/js/device-profile.js",
    "utf8"
);
const PAGE_SOURCE = fs.readFileSync(
    "console/static/js/topology-page.js",
    "utf8"
);
const DASHBOARD_SOURCE = fs.readFileSync(
    "console/static/js/dashboard-topology.js",
    "utf8"
);
const NETWORK_SOURCE = fs.readFileSync(
    "console/static/js/network.js",
    "utf8"
);
const IDENTITY_SOURCE = fs.readFileSync(
    "console/static/js/identity-editor.js",
    "utf8"
);
const PAGE_TEMPLATE = fs.readFileSync(
    "console/templates/topology.html",
    "utf8"
);
const DASHBOARD_TEMPLATE = fs.readFileSync(
    "console/templates/index.html",
    "utf8"
);
const CSS_SOURCE = fs.readFileSync(
    "console/static/css/app.css",
    "utf8"
);

function device(number, deviceType, extra = {}) {
    const ip = `192.0.2.${number}`;
    return {
        id: `device-${number}`,
        ip,
        hostname: `host-${number}.example.invalid`,
        display_name: `Example Device ${number}`,
        device_type: deviceType,
        is_online: 1,
        ...extra,
    };
}

function infrastructure(id, type) {
    return {
        id,
        ref: `infra:${id}`,
        name: `Example ${id}`,
        infrastructure_type: type,
        interfaces: [],
    };
}

function identity(item) {
    const kind = item.infrastructure_type
        ? "infrastructure"
        : "device";
    const ref = kind === "infrastructure"
        ? item.ref
        : `device:${item.ip}`;
    return {kind, id: item.id, ref};
}

function relationship(subject, parent, transport = "wired", extra = {}) {
    const left = identity(subject);
    const right = identity(parent);
    return {
        resolved: true,
        resolution_status: "resolved",
        subject_id: left.id,
        subject_kind: left.kind,
        subject_ref: left.ref,
        parent_id: right.id,
        parent_kind: right.kind,
        parent_ref: right.ref,
        transport,
        confidence: 100,
        reason: "synthetic_canonical_relationship",
        provider: "manual",
        ...extra,
    };
}

function payload(relationships = [], unresolved = []) {
    return {
        available: true,
        relationships,
        unresolved_relationships: unresolved,
    };
}

function authoritativePayload(relationships = [], unplaced = []) {
    return {
        available: true,
        relationships: relationships.map(item => ({
            subject_ref: item.subject_ref || identity(item.subject).ref,
            parent_ref: item.parent_ref || identity(item.parent).ref,
            transport: item.transport || "wired",
        })),
        unplaced: unplaced.map(item => ({
            ref: `device:${item.ip}`,
            id: item.id,
            kind: "device",
            type: item.device_type,
            ip: item.ip,
            name: item.display_name || item.hostname || item.ip,
            placement: "unplaced",
        })),
        unresolved_relationships: unplaced.map(item => ({
            ref: `device:${item.ip}`,
            id: item.id,
            object_kind: "device",
            resolution_status: "no_authoritative_parent",
        })),
    };
}

function unresolved(item, status) {
    const subject = identity(item);
    return {
        id: subject.id,
        object_kind: subject.kind,
        ref: subject.ref,
        resolved: false,
        resolution_status: status,
        resolution_diagnostics: [{code: status}],
    };
}

function environment(inventory = [], infra = [], canonical = payload()) {
    const context = {
        window: {},
        devices: inventory,
        infrastructure: infra,
        canonicalRelationships: canonical,
        topologySortDevices(items) {
            return [...items].sort((a, b) =>
                a.ip.localeCompare(b.ip)
            );
        },
        topologySyntheticRouter() {
            return {
                id: "synthetic-router",
                ip: "",
                device_type: "router",
                synthetic: true,
            };
        },
        topologyDeviceName(item) {
            return item.display_name || item.hostname || item.ip;
        },
        deviceTypeDetails(type) {
            return {label: type, colour: "#000000"};
        },
        activeDeviceTypeFilter: null,
        Array,
        Boolean,
        encodeURIComponent,
        Map,
        Math,
        Number,
        Set,
        String,
        URLSearchParams,
    };
    vm.createContext(context);
    vm.runInContext(TREE_SOURCE, context);
    vm.runInContext(VIEW_SOURCE, context);
    return context;
}

function topologyPageEnvironment() {
    const ids = [
        "topologyPageSummary",
        "topologyStage",
        "topologyDeviceCount",
        "topologyPlacementConsistency",
        "topologyRelationships",
        "topologyLastUpdated",
        "topologyRefresh",
    ];
    const elements = new Map(ids.map(id => [id, {
        id,
        innerHTML: "",
        textContent: "",
        setAttribute() {},
        removeAttribute() {},
    }]));
    const context = {
        window: {
            addEventListener() {},
        },
        document: {
            getElementById(id) {
                return elements.get(id);
            },
            querySelectorAll() {
                return [];
            },
            addEventListener() {},
        },
        esc: value => String(value),
        Map,
        Set,
        Date,
        String,
        Number,
        Array,
        encodeURIComponent,
    };
    vm.createContext(context);
    vm.runInContext(PAGE_SOURCE, context);
    return {context, elements};
}

function hierarchyPageEnvironment(inventory, infra, canonical) {
    const page = topologyPageEnvironment();
    page.context.devices = inventory;
    page.context.infrastructure = infra;
    page.context.canonicalRelationships = canonical;
    page.context.activeDeviceTypeFilter = null;
    vm.runInContext(DEVICE_TYPES_SOURCE, page.context);
    vm.runInContext(TREE_SOURCE, page.context);
    vm.runInContext(VIEW_SOURCE, page.context);
    vm.runInContext(TOPOLOGY_SOURCE, page.context);
    return page;
}

function authoritativePagePayload() {
    const internet = {
        ref: "infra:internet", kind: "infrastructure", type: "internet",
        name: "Internet", placement: "placed", children_refs: ["infra:gateway"],
    };
    const gateway = {
        ref: "infra:gateway", kind: "infrastructure", type: "isp_gateway",
        name: "ISP gateway", placement: "placed", children_refs: ["device:router"],
    };
    const router = {
        ref: "device:router", kind: "device", type: "router", ip: "192.0.2.1",
        name: "Primary router", placement: "placed", online: true,
        children_refs: ["device:wired", "device:wifi", "infra:wap", "infra:switch"],
    };
    const wired = {
        ref: "device:wired", kind: "device", type: "computer", ip: "192.0.2.10",
        name: "Desk PC", placement: "placed", transport: "wired", online: true,
        children_refs: [],
    };
    const wifi = {
        ref: "device:wifi", kind: "device", type: "phone", ip: "192.0.2.11",
        name: "Kitchen phone", placement: "placed", transport: "wireless", online: true,
        children_refs: [],
    };
    const wap = {
        ref: "infra:wap", kind: "infrastructure", type: "access_point",
        name: "Main Bedroom WAP", placement: "placed", children_refs: ["device:client"],
    };
    const client = {
        ref: "device:client", kind: "device", type: "raspberry_pi", ip: "192.0.2.199",
        name: "Deck Volumio", placement: "placed", transport: "wireless", online: true,
        children_refs: [],
    };
    const sw = {
        ref: "infra:switch", kind: "infrastructure", type: "switch",
        name: "Loft Switch", placement: "placed", children_refs: [],
    };
    const unplaced = {
        ref: "device:unplaced", kind: "device", type: "camera", ip: "192.0.2.240",
        name: "Unplaced camera", placement: "unplaced", online: false,
        children_refs: [],
    };
    return {
        path: [internet, gateway, router],
        roots: [internet, unplaced],
        nodes: [internet, gateway, router, wired, wifi, wap, client, sw, unplaced],
        relationships: [
            {subject_ref: "device:client", parent_ref: "infra:wap", transport: "wireless"},
            {subject_ref: "device:wired", parent_ref: "device:router", transport: "wired"},
        ],
        unplaced: [unplaced],
        summary: {devices: 6, placed_devices: 5, unplaced_devices: 1},
    };
}

function tree(context) {
    return context.window.buildTopologyTree(
        context.devices,
        context.infrastructure,
        context.canonicalRelationships
    );
}

test("canonical infrastructure hierarchy supports arbitrary depth", () => {
    const router = device(1, "router");
    const internet = infrastructure("internet", "internet");
    const gateway = infrastructure("gateway", "isp_gateway");
    const distribution = infrastructure("distribution", "switch");
    const access = infrastructure("access", "access_point");
    const relationships = [
        relationship(gateway, internet, "virtual"),
        relationship(router, gateway),
        relationship(distribution, router),
        relationship(access, distribution),
    ];
    const context = environment(
        [router],
        [internet, gateway, distribution, access],
        payload(relationships)
    );
    const result = tree(context);

    assert.equal(result.root.ref, internet.ref);
    assert.equal(result.getNode(access.ref).depth, 4);
    assert.equal(
        result.getNode("infrastructure:access").parent.ref,
        distribution.ref
    );
});

test("manual device to infrastructure uses canonical metadata directly", () => {
    const endpoint = device(10, "nas");
    const parent = infrastructure("switch", "switch");
    const winner = relationship(endpoint, parent, "wired", {
        confidence: 73,
        reason: "server_selected_reason",
        provider: "generic",
    });
    const result = tree(environment(
        [endpoint],
        [parent],
        payload([winner])
    ));
    const node = result.getNode(`device:${endpoint.ip}`);

    assert.equal(node.parent.ref, parent.ref);
    assert.equal(node.transport, "wired");
    assert.equal(node.relationship.source, "generic");
    assert.equal(node.relationship.confidence, 73);
    assert.equal(node.relationship.locked, false);
    assert.equal(node.relationship.reason, "server_selected_reason");
    assert.equal(node.relationship.resolution_status, "resolved");
});

test("device refresh feeds the legacy tree its rich relationship contract", () => {
    assert.match(
        DEVICE_SOURCE,
        /fetch\(\s*['"]\/api\/relationships['"]/
    );
    assert.match(
        DEVICE_SOURCE,
        /Array\.isArray\(payload\.unresolved_relationships\)/
    );
    assert.doesNotMatch(
        DEVICE_SOURCE,
        /fetch\(\s*['"]\/api\/topology['"]/
    );
});

test("device Network Profile renders a rich manual relationship", () => {
    const endpoint = device(10, "nas");
    const parent = infrastructure("switch", "switch");
    const context = environment(
        [endpoint],
        [parent],
        payload([relationship(endpoint, parent, "wired")])
    );
    context.esc = value => String(value);
    context.deviceTypeDetails = () => ({icon: "•", colour: "#000000"});
    context.devices = [endpoint];
    context.infrastructure = [parent];
    vm.runInContext(PROFILE_SOURCE, context);

    const html = context.deviceRelationshipInspector(endpoint);
    assert.match(html, /Example switch/);
    assert.match(html, /Wired/);
    assert.match(html, /100%/);
    assert.match(html, /Manual/);
    assert.match(html, /192\.0\.2\.10/);
    assert.doesNotMatch(html, /Root \/ unassigned/);
});

test("topology page hosts the existing hierarchical presentation", () => {
    const router = device(1, "router", {display_name: "Primary router"});
    const wired = device(10, "computer", {display_name: "Desk PC"});
    const wireless = device(11, "phone", {display_name: "Kitchen phone"});
    const client = device(12, "raspberry_pi", {display_name: "Deck Volumio"});
    const unplaced = device(240, "camera", {display_name: "Unplaced camera", is_online: 0});
    const internet = infrastructure("internet", "internet");
    const gateway = infrastructure("gateway", "isp_gateway");
    const wap = infrastructure("wap", "access_point");
    const sw = infrastructure("switch", "switch");
    wap.name = "Main Bedroom WAP";
    sw.name = "Loft Switch";
    const canonical = payload([
        relationship(gateway, internet, "virtual"),
        relationship(router, gateway, "wired"),
        relationship(wired, router, "wired"),
        relationship(wireless, router, "wireless"),
        relationship(wap, router, "wired"),
        relationship(sw, router, "wired"),
        relationship(client, wap, "wireless"),
    ]);
    const {context, elements} = hierarchyPageEnvironment(
        [router, wired, wireless, client, unplaced],
        [internet, gateway, wap, sw],
        canonical
    );
    context.refreshTopology();
    const html = elements.get("topologyStage").innerHTML;

    assert.match(html, /Example internet/);
    assert.match(html, /ISP Gateway/);
    assert.match(html, /Primary router/);
    assert.match(html, /Wired/);
    assert.match(html, /Direct router Wi-Fi/);
    assert.match(html, /Main Bedroom WAP/);
    assert.match(html, /Loft Switch/);
    assert.match(html, /Deck Volumio/);
    assert.match(html, /Unassigned devices/);
    assert.match(html, /Unplaced camera/);
});

test("generic inference does not place a device in the product Map", () => {
    const router = device(1, "router");
    const switchObject = infrastructure("switch", "switch");
    const inferred = device(2, "nas", {display_name: "Inferred NAS"});
    const richWinner = relationship(inferred, switchObject, "wired", {
        provider: "generic",
        confidence: 65,
        reason: "strong_wired_endpoint",
    });
    const context = environment(
        [router, inferred],
        [switchObject],
        authoritativePayload([], [inferred])
    );
    const model = context.buildTopologyModel();
    const inferredNode = model.tree.getNode(`device:${inferred.ip}`);

    assert.equal(richWinner.provider, "generic");
    assert.equal(inferredNode.parent, null);
    assert.equal(model.unassigned.some(item => item.id === inferred.id), true);
    assert.equal(
        model.columns.some(column =>
            column.direct.some(item => item.id === inferred.id)
        ),
        false
    );
});

test("authoritative manual assignment moves a device into its branch", () => {
    const router = device(3, "router");
    const endpoint = device(4, "nas", {display_name: "Assigned NAS"});
    const context = environment(
        [router, endpoint],
        [],
        authoritativePayload([], [endpoint])
    );

    context.canonicalRelationships = authoritativePayload([
        {subject: endpoint, parent: router, transport: "wired"},
    ]);
    const model = context.buildTopologyModel();
    const endpointNode = model.tree.getNode(`device:${endpoint.ip}`);

    assert.equal(endpointNode.parent.ref, `device:${router.ip}`);
    assert.equal(model.unassigned.some(item => item.id === endpoint.id), false);
    assert.deepEqual(
        model.columns[0].direct.map(item => item.id),
        [endpoint.id]
    );
});

test("authoritative reparenting moves a device without a stale duplicate", () => {
    const router = device(5, "router");
    const first = device(6, "switch");
    const second = device(7, "switch");
    const endpoint = device(8, "phone");
    const context = environment(
        [router, first, second, endpoint],
        [],
        authoritativePayload([
            {subject: first, parent: router},
            {subject: second, parent: router},
            {subject: endpoint, parent: first},
        ])
    );

    let model = context.buildTopologyModel();
    assert.equal(model.tree.getNode(`device:${endpoint.ip}`).parent.ref, `device:${first.ip}`);

    context.canonicalRelationships = authoritativePayload([
        {subject: first, parent: router},
        {subject: second, parent: router},
        {subject: endpoint, parent: second},
    ]);
    model = context.buildTopologyModel();

    assert.equal(model.tree.getNode(`device:${endpoint.ip}`).parent.ref, `device:${second.ip}`);
    assert.equal(model.unassigned.some(item => item.id === endpoint.id), false);
    assert.equal(
        [...model.tree.nodes.values()].filter(node => node.device?.id === endpoint.id).length,
        1
    );
});

test("reparenting moves a device between switch territories without a stale card", () => {
    const router = device(41, "router");
    const first = device(42, "switch", {display_name: "First switch"});
    const second = device(43, "switch", {display_name: "Second switch"});
    const endpoint = device(44, "computer", {display_name: "Moved endpoint"});
    const page = hierarchyPageEnvironment(
        [router, first, second, endpoint],
        [],
        payload([
            relationship(first, router),
            relationship(second, router),
            relationship(endpoint, first),
        ])
    );

    let model = page.context.buildTopologyModel();
    let firstBranch = model.columns[0].infrastructure.find(
        branch => branch.device.id === first.id
    );
    let secondBranch = model.columns[0].infrastructure.find(
        branch => branch.device.id === second.id
    );
    assert.match(
        page.context.renderInfrastructureColumn(firstBranch),
        /Moved endpoint/
    );
    assert.doesNotMatch(
        page.context.renderInfrastructureColumn(secondBranch),
        /Moved endpoint/
    );

    page.context.canonicalRelationships = payload([
        relationship(first, router),
        relationship(second, router),
        relationship(endpoint, second),
    ]);
    model = page.context.buildTopologyModel();
    firstBranch = model.columns[0].infrastructure.find(
        branch => branch.device.id === first.id
    );
    secondBranch = model.columns[0].infrastructure.find(
        branch => branch.device.id === second.id
    );

    const firstMarkup = page.context.renderInfrastructureColumn(firstBranch);
    const secondMarkup = page.context.renderInfrastructureColumn(secondBranch);
    assert.doesNotMatch(firstMarkup, /Moved endpoint/);
    assert.match(secondMarkup, /Moved endpoint/);
    assert.equal(
        (firstMarkup + secondMarkup).match(/Moved endpoint/g).length,
        1
    );
});

test("authoritative infrastructure hierarchy remains the visual skeleton", () => {
    const router = device(9, "router");
    const internet = infrastructure("internet-skeleton", "internet");
    const gateway = infrastructure("gateway-skeleton", "isp_gateway");
    const switchObject = infrastructure("switch-skeleton", "switch");
    const context = environment(
        [router],
        [internet, gateway, switchObject],
        authoritativePayload([
            {subject: gateway, parent: internet, transport: "virtual"},
            {subject: router, parent: gateway, transport: "wired"},
            {subject: switchObject, parent: router, transport: "wired"},
        ])
    );
    const result = tree(context);

    assert.equal(result.getNode(internet.ref).parent, null);
    assert.equal(result.getNode(gateway.ref).parent.ref, internet.ref);
    assert.equal(result.getNode(router.ip ? `device:${router.ip}` : router.ref).parent.ref, gateway.ref);
    assert.equal(result.getNode(switchObject.ref).parent.ref, `device:${router.ip}`);
});

test("infrastructure children render as downstream branches beside connected devices", () => {
    const router = device(30, "router");
    const rootSwitch = device(31, "switch", {display_name: "Root switch"});
    const rootClient = device(32, "computer", {display_name: "Root client"});
    const childSwitch = device(33, "switch", {display_name: "Child switch"});
    const childClient = device(34, "computer", {display_name: "Child client"});
    const leafSwitch = device(35, "switch", {display_name: "Leaf switch"});
    const leafClient = device(36, "computer", {display_name: "Leaf client"});
    const relationships = [
        relationship(rootSwitch, router),
        relationship(rootClient, rootSwitch),
        relationship(childSwitch, rootSwitch),
        relationship(childClient, childSwitch),
        relationship(leafSwitch, childSwitch),
        relationship(leafClient, leafSwitch),
    ];
    const page = hierarchyPageEnvironment(
        [router, rootSwitch, rootClient, childSwitch, childClient, leafSwitch, leafClient],
        [],
        payload(relationships)
    );
    const context = page.context;
    const model = context.buildTopologyModel();
    const rootBranch = model.columns[0].infrastructure[0];
    const childBranch = rootBranch.infrastructure[0];
    const leafBranch = childBranch.infrastructure[0];

    assert.deepEqual(
        Array.from(rootBranch.clients, item => item.id),
        [rootClient.id]
    );
    assert.deepEqual(
        Array.from(childBranch.clients, item => item.id),
        [childClient.id]
    );
    assert.deepEqual(
        Array.from(leafBranch.clients, item => item.id),
        [leafClient.id]
    );
    assert.equal(rootBranch.infrastructure[0].device.id, childSwitch.id);
    assert.equal(childBranch.infrastructure[0].device.id, leafSwitch.id);

    const rootMarkup = context.renderInfrastructureColumn(rootBranch);
    const childMarkup = context.renderInfrastructureColumn(childBranch);
    assert.match(
        rootMarkup,
        /Root switch connections[\s\S]*topology-infrastructure-downstream-group[\s\S]*Child switch[\s\S]*topology-infrastructure-connected-devices[\s\S]*Direct devices[\s\S]*Root client/
    );
    assert.match(
        childMarkup,
        /Child switch connections[\s\S]*topology-infrastructure-downstream-group[\s\S]*Leaf switch[\s\S]*topology-infrastructure-connected-devices[\s\S]*Direct devices[\s\S]*Child client/
    );
    const rootConnectedGroup = rootMarkup.indexOf(
        'class="topology-infrastructure-connected-devices"'
    );
    assert.ok(rootConnectedGroup > rootMarkup.indexOf("Child switch"));
    assert.equal(
        rootMarkup.slice(0, rootConnectedGroup).includes("Root client"),
        false
    );
    assert.equal(
        rootMarkup.slice(rootConnectedGroup).includes("Root client"),
        true
    );
    assert.equal(
        (rootMarkup.match(/class="topology-infrastructure-connected-devices"/g) || []).length,
        3
    );
    assert.equal(
        (rootMarkup.match(/class="topology-infrastructure-downstream-group"/g) || []).length,
        2
    );
});

test("wireless access-point backhaul remains a dedicated presentation branch", () => {
    const router = device(37, "router");
    const parentWap = device(38, "access_point", {display_name: "Parent WAP"});
    const childWap = device(39, "access_point", {display_name: "Child WAP"});
    const client = device(40, "tablet");
    const page = hierarchyPageEnvironment(
        [router, parentWap, childWap, client],
        [],
        payload([
            relationship(parentWap, router, "wired"),
            relationship(childWap, parentWap, "wireless"),
            relationship(client, childWap, "wireless"),
        ])
    );
    const context = page.context;
    const model = context.buildTopologyModel();
    const parentColumn = model.columns.find(
        column => column.device?.id === parentWap.id
    );
    const childColumn = model.columns.find(
        column => column.device?.id === childWap.id
    );

    assert.equal(parentColumn.infrastructure.length, 0);
    assert.equal(childColumn.infrastructure.length, 0);
    assert.equal(childColumn.wirelessBackhaul, true);
    assert.equal(childColumn.parentIp, parentWap.ip);

    context.refreshTopology();
    const html = context.document
        .getElementById("topologyStage")
        .innerHTML;
    assert.match(html, /topology-backbone-segment-backhaul/);
    assert.match(html, /Parent WAP/);
    assert.match(html, /Child WAP/);
});

test("unparented APs stay Unplaced while assigned APs retain branches", () => {
    const router = device(17, "router");
    const assignedWap = device(18, "access_point", {display_name: "Assigned WAP"});
    const assignedClient = device(19, "tablet");
    const unplacedWap = device(20, "access_point", {display_name: "Unplaced WAP"});
    const unplacedClient = device(21, "phone");
    const context = environment(
        [router, assignedWap, assignedClient, unplacedWap, unplacedClient],
        [],
        authoritativePayload([
            {subject: assignedWap, parent: router, transport: "wired"},
            {subject: assignedClient, parent: assignedWap, transport: "wireless"},
            {subject: unplacedClient, parent: unplacedWap, transport: "wireless"},
        ], [unplacedWap])
    );
    const model = context.buildTopologyModel();
    const columns = model.columns.filter(column => column.kind === "access_point");

    assert.deepEqual(
        Array.from(columns, column => column.device.id),
        [assignedWap.id]
    );
    assert.equal(model.unassigned.some(item => item.id === unplacedWap.id), true);
    assert.equal(model.unassigned.some(item => item.id === assignedWap.id), false);
    assert.deepEqual(
        Array.from(columns[0].clients, item => item.id),
        [assignedClient.id]
    );
    assert.deepEqual(
        Array.from(
            model.detachedAccessPointPlacements[0].clients,
            item => item.id
        ),
        [unplacedClient.id]
    );

    const page = hierarchyPageEnvironment(
        [router, assignedWap, assignedClient, unplacedWap, unplacedClient],
        [],
        authoritativePayload([
            {subject: assignedWap, parent: router, transport: "wired"},
            {subject: assignedClient, parent: assignedWap, transport: "wireless"},
            {subject: unplacedClient, parent: unplacedWap, transport: "wireless"},
        ], [unplacedWap])
    );
    page.context.refreshTopology();
    const html = page.elements.get("topologyStage").innerHTML;
    assert.match(html, /Configured placements/);
    assert.match(html, /Unplaced WAP/);
    assert.match(html, /192\.0\.2\.21/);
    assert.doesNotMatch(html, /data-topology-ap-ip="192\.0\.2\.20"/);
});

test("authoritative counts reconcile across Dashboard, Map and Relationships", () => {
    const router = device(22, "router");
    const assignedWap = device(23, "access_point");
    const assignedClient = device(24, "tablet");
    const unplacedWap = device(25, "access_point");
    const unplacedClient = device(26, "phone");
    const authoritative = authoritativePayload([
        {subject: assignedWap, parent: router, transport: "wired"},
        {subject: assignedClient, parent: assignedWap, transport: "wireless"},
    ], [router, unplacedWap, unplacedClient]);
    authoritative.summary = {
        devices: 5,
        placed_devices: 2,
        unplaced_devices: 3,
    };
    const context = hierarchyPageEnvironment(
        [router, assignedWap, assignedClient, unplacedWap, unplacedClient],
        [],
        authoritative
    );
    const model = context.context.buildTopologyModel();
    const counts = context.context.topologyPagePlacementCounts(authoritative, model);
    const placed = new Set(
        [...model.tree.nodes.values()]
            .filter(node => node.object_kind === "device" && node.parent)
            .map(node => node.ref)
    );
    const unplaced = new Set(model.unassigned.map(item => `device:${item.ip}`));

    assert.equal(counts.authoritative.total, 5);
    assert.equal(counts.authoritative.placed, 2);
    assert.equal(counts.authoritative.unplaced, 3);
    assert.equal(counts.authoritative.listedUnplaced, 3);
    assert.equal(counts.hierarchy.total, 5);
    assert.equal(counts.hierarchy.unplaced, 3);
    assert.equal(counts.mismatch, false);
    assert.equal([...placed].filter(ref => unplaced.has(ref)).length, 0);
});

test("normal Map input contains no rich inference fields or endpoint", () => {
    assert.doesNotMatch(PAGE_SOURCE, /fetch\(["']\/api\/relationships["']/);
    assert.doesNotMatch(TOPOLOGY_SOURCE, /confidence|provider|evidence/);
});

test("relationships and Map Unassigned expose the consolidated workflow", () => {
    const router = device(1, "router", {display_name: "Primary router"});
    const unplaced = device(240, "camera", {display_name: "Unplaced camera"});
    const {context, elements} = hierarchyPageEnvironment(
        [router, unplaced],
        [],
        payload()
    );
    context.refreshTopology();
    const relationships = elements.get("topologyRelationships").innerHTML;
    const map = elements.get("topologyStage").innerHTML;

    assert.match(map, /Unassigned devices/);
    assert.match(map, /Unplaced camera/);
    assert.match(map, /class="topology-unplaced-card"/);
    assert.match(map, /data-topology-edit-ip="192\.0\.2\.240"/);
    assert.match(map, /Edit &amp; assign/);
    assert.doesNotMatch(map, /topology-unassigned-node/);
    assert.match(TOPOLOGY_SOURCE, /window\.requestIdentityEditorForDevice/);
    assert.match(CSS_SOURCE, /\.topology-unplaced-grid[^}]*minmax\(220px/);
    assert.match(CSS_SOURCE, /\.topology-unplaced-card[^}]*padding: 15px/);
    assert.doesNotMatch(relationships, /confidence|provider|evidence|diagnostic/i);
});

test("real topology cards navigate to the canonical device profile", () => {
    const router = device(1, "router", {display_name: "Primary router"});
    const endpoint = device(2, "computer", {display_name: "Kal's Bedroom WAP"});
    const page = hierarchyPageEnvironment(
        [router, endpoint],
        [],
        authoritativePayload([
            {subject: endpoint, parent: router, transport: "wired"},
        ])
    );

    page.context.refreshTopology();
    const html = page.elements.get("topologyStage").innerHTML;

    assert.match(
        html,
        /<a\s+href="\/\?device=192\.0\.2\.2"[^>]*data-topology-navigation="device-profile"/
    );
    assert.match(html, /Kal's Bedroom WAP/);
    assert.match(html, /href="\/\?device=192\.0\.2\.1"/);
});

test("relationship Edit targets the exact child identity editor", () => {
    const {context, elements} = topologyPageEnvironment();

    context.renderAuthoritativeTopology(authoritativePagePayload());
    const html = elements.get("topologyRelationships").innerHTML;

    assert.match(
        html,
        /Deck Volumio[\s\S]*class="topology-inline-action" href="\/\?device=192\.0\.2\.199&edit=identity#identityEditor"/
    );
});

test("identity edit navigation is explicit, canonical and non-mutating", () => {
    const context = environment();
    vm.runInContext(PROFILE_SOURCE, context);

    assert.equal(
        context.deviceProfileNavigationTarget({
            search: "?device=192.0.2.240",
        }),
        "192.0.2.240"
    );
    assert.equal(
        context.deviceProfileEditIdentityTarget({
            search: "?device=192.0.2.240&edit=identity",
        }),
        "192.0.2.240"
    );
    assert.equal(
        context.deviceProfileEditIdentityTarget({
            search: "?device=192.0.2.240",
        }),
        ""
    );
    assert.match(NETWORK_SOURCE, /requestIdentityEditorForDevice/);
    assert.match(NETWORK_SOURCE, /deviceProfileEditIdentityTarget/);
    assert.match(DEVICE_SOURCE, /deviceProfileNavigationTarget/);
    assert.match(DEVICE_SOURCE, /await openRequestedIdentityEditor\(\)/);
    const requestBlock = NETWORK_SOURCE.slice(
        NETWORK_SOURCE.indexOf("async function openRequestedIdentityEditor"),
        NETWORK_SOURCE.indexOf("select.addEventListener")
    );
    assert.doesNotMatch(requestBlock, /fetch\(/);
    assert.match(IDENTITY_SOURCE, /\/api\/device\/\$\{encodeURIComponent\(device\.ip\)\}\/identity/);
});

test("synthetic topology nodes remain presentation-only", () => {
    const page = hierarchyPageEnvironment([], [], payload());
    const html = page.context.topologyDeviceButton({
        synthetic: true,
        ip: "",
        display_name: "Network gateway",
        device_type: "router",
        is_online: 1,
    });

    assert.match(html, /<button/);
    assert.doesNotMatch(html, /href=/);
});

test("topology surfaces report a placement contract discrepancy", () => {
    const {context, elements} = topologyPageEnvironment();
    const authoritative = authoritativePagePayload();

    const consistent = context.topologyPagePlacementCounts(
        authoritative,
        {total: 6, unassigned: [{}]}
    );
    assert.equal(consistent.mismatch, false);

    context.renderTopologyPlacementConsistency(
        authoritative,
        {total: 6, unassigned: []}
    );
    const message = elements.get("topologyPlacementConsistency");
    assert.equal(message.hidden, false);
    assert.match(message.textContent, /authoritative summary reports/);
    assert.match(message.textContent, /hierarchy presents 6 total \/ 0 unplaced/);
});

test("topology refresh and dashboard remain compact and placement-aware", () => {
    assert.match(PAGE_SOURCE, /topology:updated/);
    assert.match(PAGE_SOURCE, /beacn-topology-updated/);
    assert.match(IDENTITY_SOURCE, /topology:updated/);
    assert.match(IDENTITY_SOURCE, /localStorage\.setItem/);
    assert.match(PROFILE_SOURCE, /edit.*identity/);
    assert.doesNotMatch(DASHBOARD_SOURCE, /topologyTree|topologyRelationships|topologyUnplaced|Unassigned/);
    assert.match(DASHBOARD_SOURCE, /totals\.devices/);
    assert.match(DASHBOARD_SOURCE, /totals\.placed_devices/);
    assert.match(DASHBOARD_SOURCE, /totals\.unplaced_devices/);
    assert.match(DASHBOARD_SOURCE, /topologySummary/);
    assert.doesNotMatch(DASHBOARD_TEMPLATE, /dashboardUnassigned|dashboard-unassigned/);
    assert.match(DASHBOARD_TEMPLATE, /id="topologySummary"/);
    assert.match(DASHBOARD_TEMPLATE, /View topology →/);
    assert.match(PAGE_TEMPLATE, /data-topology-view="map"/);
    assert.match(PAGE_TEMPLATE, /data-topology-view="relationships"/);
    assert.doesNotMatch(PAGE_TEMPLATE, /data-topology-view="unplaced"/);
    assert.doesNotMatch(PAGE_TEMPLATE, /topologyUnplaced|Unplaced devices/);
    assert.match(PAGE_TEMPLATE, /id="topologyStage"/);
    assert.match(PAGE_TEMPLATE, /filename='js\/topology\.js'/);
    assert.match(PAGE_TEMPLATE, /filename='js\/topology-view-model\.js'/);
    assert.match(PAGE_TEMPLATE, /class="topology-refresh-button"/);
    assert.match(PAGE_TEMPLATE, /filename='js\/identity-editor\.js'/);
    assert.match(DASHBOARD_TEMPLATE, /include '_identity_editor\.html'/);
    assert.doesNotMatch(PAGE_TEMPLATE, /topology-path-card/);
});

test("direct wired, direct wireless and WAP clients remain presentation branches", () => {
    const router = device(1, "router");
    const wired = device(11, "computer");
    const wireless = device(12, "phone");
    const wap = device(13, "access_point");
    const client = device(14, "tablet");
    const canonical = payload([
        relationship(wired, router, "wired"),
        relationship(wireless, router, "wireless"),
        relationship(wap, router, "wired"),
        relationship(client, wap, "wireless"),
    ]);
    const context = environment(
        [router, wired, wireless, wap, client],
        [],
        canonical
    );
    const model = context.buildTopologyModel();

    assert.deepEqual(
        Array.from(model.columns[0].direct, item => item.id),
        [wired.id]
    );
    assert.deepEqual(
        Array.from(model.columns[1].direct, item => item.id),
        [wireless.id]
    );
    const wapColumn = model.columns.find(
        column => column.kind === "access_point"
    );
    assert.deepEqual(
        Array.from(wapColumn.clients, item => item.id),
        [client.id]
    );
});

test("unplaced access points are only represented as unplaced", () => {
    const router = device(1, "router");
    const assignedWap = device(13, "access_point", {
        display_name: "Assigned WAP",
    });
    const assignedClient = device(14, "tablet");
    const unplacedWap = device(15, "access_point", {
        display_name: "Unplaced WAP",
    });
    const unplacedClient = device(16, "phone");
    const canonical = payload([
        relationship(assignedWap, router, "wired"),
        relationship(assignedClient, assignedWap, "wireless"),
        relationship(unplacedClient, unplacedWap, "wireless"),
    ]);
    const page = hierarchyPageEnvironment(
        [router, assignedWap, assignedClient, unplacedWap, unplacedClient],
        [],
        canonical
    );
    const model = page.context.buildTopologyModel();
    page.context.refreshTopology();
    const html = page.elements.get("topologyStage").innerHTML;
    const accessPointColumns = model.columns.filter(
        column => column.kind === "access_point"
    );
    const unassignedIds = new Set(
        model.unassigned.map(item => item.id)
    );

    assert.deepEqual(
        Array.from(
            accessPointColumns,
            column => column.device.id
        ),
        [assignedWap.id]
    );
    assert.equal(unassignedIds.has(unplacedWap.id), true);
    assert.equal(unassignedIds.has(assignedWap.id), false);
    assert.equal(model.total, 5);
    assert.equal(model.unassigned.length, 1);
    assert.equal(model.total - model.unassigned.length, 4);
    const counts = page.context.topologyPagePlacementCounts({
        summary: {
            devices: 5,
            placed_devices: 4,
            unplaced_devices: 1,
        },
        unplaced: [{ref: `device:${unplacedWap.ip}`}],
    }, model);
    assert.equal(counts.mismatch, false);
    assert.equal(
        accessPointColumns.some(column =>
            unassignedIds.has(column.device.id)
        ),
        false
    );
    assert.match(html, /data-topology-ap-ip="192\.0\.2\.13"/);
    assert.doesNotMatch(html, /data-topology-ap-ip="192\.0\.2\.15"/);
    assert.match(html, /Unplaced WAP/);
});

test("manually reparented descendants follow the authoritative AP", () => {
    const router = device(1, "router");
    const firstWap = device(21, "access_point");
    const secondWap = device(22, "access_point");
    const client = device(23, "tablet");
    const first = [
        relationship(firstWap, router, "wired"),
        relationship(secondWap, router, "wired"),
        relationship(client, firstWap, "wireless"),
    ];
    const context = environment(
        [router, firstWap, secondWap, client],
        [],
        payload(first)
    );
    let model = context.buildTopologyModel();
    let secondColumn = model.columns.find(
        column => column.device?.id === secondWap.id
    );
    assert.deepEqual(
        Array.from(secondColumn.clients, item => item.id),
        []
    );

    context.canonicalRelationships = payload([
        relationship(firstWap, router, "wired"),
        relationship(secondWap, router, "wired"),
        relationship(client, secondWap, "wireless"),
    ]);
    model = context.buildTopologyModel();
    secondColumn = model.columns.find(
        column => column.device?.id === secondWap.id
    );
    assert.deepEqual(
        Array.from(secondColumn.clients, item => item.id),
        [client.id]
    );
});

test("device role never reconstructs an absent canonical relationship", () => {
    const router = device(1, "router");
    const roles = ["nas", "server", "media_tuner", "ups"];
    const endpoints = roles.map((role, index) =>
        device(20 + index, role, {agent_available: 1})
    );
    const result = tree(environment(
        [router, ...endpoints],
        [],
        payload([], endpoints.map(item =>
            unresolved(item, "no_evidence")
        ))
    ));

    endpoints.forEach(item => {
        const node = result.getNode(`device:${item.ip}`);
        assert.equal(node.parent, null);
        assert.equal(node.relationship.resolution_status, "no_evidence");
    });
});

test("all canonical unresolved statuses remain unattached", () => {
    const statuses = [
        "no_evidence",
        "invalid_manual",
        "invalid_parent",
        "ambiguous",
        "graph_rejected",
    ];
    const endpoints = statuses.map((status, index) =>
        device(30 + index, "phone", {status})
    );
    const result = tree(environment(
        endpoints,
        [],
        payload([], endpoints.map((item, index) =>
            unresolved(item, statuses[index])
        ))
    ));

    endpoints.forEach((item, index) => {
        const node = result.getNode(`device:${item.ip}`);
        assert.equal(node.parent, null);
        assert.equal(
            node.relationship.resolution_status,
            statuses[index]
        );
    });
});

test("missing canonical parent fails honestly without substitution", () => {
    const endpoint = device(40, "nas");
    const absent = infrastructure("absent", "switch");
    const result = tree(environment(
        [endpoint],
        [],
        payload([relationship(endpoint, absent)])
    ));

    assert.equal(result.getNode(`device:${endpoint.ip}`).parent, null);
    assert.equal(result.ingestionDiagnostics.length, 1);
    assert.equal(
        result.ingestionDiagnostics[0].code,
        "canonical_participant_missing"
    );
});

test("canonical UUID lookup wins over an incorrect compatibility ref", () => {
    const first = device(50, "phone");
    const second = device(51, "phone");
    const parent = infrastructure("parent", "switch");
    const winner = relationship(first, parent);
    winner.subject_ref = `device:${second.ip}`;
    const result = tree(environment(
        [first, second],
        [parent],
        payload([winner])
    ));

    assert.equal(result.getNode(`device:${first.ip}`).parent.ref, parent.ref);
    assert.equal(result.getNode(`device:${second.ip}`).parent, null);
});

test("compatibility refs remain a fallback when canonical IDs are absent", () => {
    const endpoint = device(60, "phone");
    const parent = infrastructure("parent", "switch");
    const winner = relationship(endpoint, parent, "wireless");
    delete winner.subject_id;
    delete winner.subject_kind;
    delete winner.parent_id;
    delete winner.parent_kind;
    const result = tree(environment(
        [endpoint],
        [parent],
        payload([winner])
    ));

    assert.equal(result.getNode(`device:${endpoint.ip}`).parent.ref, parent.ref);
    assert.equal(result.getNode(`device:${endpoint.ip}`).transport, "wireless");
});

test("canonical and compatibility aliases never duplicate nodes", () => {
    const endpoint = device(70, "phone");
    const parent = infrastructure("parent", "switch");
    const result = tree(environment(
        [endpoint],
        [parent],
        payload([relationship(endpoint, parent)])
    ));

    assert.equal(result.nodes.size, 2);
    assert.equal(result.canonicalNodes.size, 2);
    assert.equal(
        result.getNode(`device:${endpoint.id}`),
        result.getNode(`device:${endpoint.ip}`)
    );
});

test("empty canonical payload leaves every endpoint unresolved", () => {
    const router = device(1, "router");
    const endpoint = device(80, "nas");
    const result = tree(environment(
        [router, endpoint],
        [],
        payload()
    ));

    assert.equal(result.relationshipsAvailable, true);
    assert.equal(result.getNode(`device:${endpoint.ip}`).parent, null);
});

test("unavailable or malformed relationship data never invokes inference", () => {
    const router = device(1, "router");
    const endpoint = device(90, "nas");

    for (const canonical of [
        {available: false},
        {available: true, relationships: {}},
    ]) {
        const result = tree(environment(
            [router, endpoint],
            [],
            canonical
        ));
        const node = result.getNode(`device:${endpoint.ip}`);
        assert.equal(result.relationshipsAvailable, false);
        assert.equal(node.parent, null);
        assert.equal(node.relationship.resolution_status, "unavailable");
    }
});
