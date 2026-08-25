"use strict";

let authoritativeTopology = null;

const topologyPageTypeLabels = {
    internet: "Internet",
    isp_gateway: "ISP gateway",
    router: "Primary router",
    switch: "Switch",
    access_point: "Access point",
    computer: "Computer",
    raspberry_pi: "Raspberry Pi",
    nas: "NAS",
    phone: "Phone",
    tablet: "Tablet",
};

function topologyPageEscape(value) {
    if (typeof esc === "function") return esc(value == null ? "" : String(value));
    return String(value == null ? "" : value).replace(/[&<>"']/g, char => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[char]));
}

function topologyPageNodeLabel(node) {
    return node?.name || node?.ip || "Unknown device";
}

function topologyPageTypeLabel(node) {
    return topologyPageTypeLabels[node?.type] || node?.type || node?.kind || "Unknown";
}

function topologyPageNodeIcon(node) {
    if (node?.type === "internet") return "◉";
    if (node?.type === "isp_gateway") return "◌";
    if (node?.type === "router") return "⌁";
    if (node?.type === "switch") return "⋈";
    if (node?.type === "access_point") return "⌁";
    return node?.kind === "infrastructure" ? "◇" : "•";
}

function topologyPageTransportLabel(transport) {
    const value = String(transport || "").toLowerCase();
    if (value === "wireless") return "Wireless";
    if (value === "wired") return "Wired";
    if (value === "virtual") return "Virtual";
    return "Unknown";
}

function topologyPageAssignUrl(node) {
    return `/?device=${encodeURIComponent(node?.ip || "")}&edit=identity#identityEditor`;
}

function topologyPageNodeCard(node, byRef) {
    const isInfrastructure = node?.kind === "infrastructure";
    const childCount = (node?.children_refs || [])
        .filter(ref => byRef.has(ref)).length;
    const status = !isInfrastructure
        ? `<span class="topology-map-status ${node?.online ? "online" : "offline"}" aria-label="${node?.online ? "Online" : "Offline"}"></span>`
        : "";
    const transport = node?.transport
        ? `<span class="topology-map-transport">${topologyPageEscape(topologyPageTransportLabel(node.transport))}</span>`
        : "";
    const metadata = [
        topologyPageTypeLabel(node),
        node?.ip,
        childCount ? `${childCount} connected` : "",
    ].filter(Boolean).join(" · ");

    return `
      <article class="topology-map-card ${isInfrastructure ? "infrastructure" : "device"}">
        <span class="topology-map-icon" aria-hidden="true">${topologyPageNodeIcon(node)}</span>
        <span class="topology-map-card-copy">
          <strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong>
          <small>${topologyPageEscape(metadata)}</small>
        </span>
        <span class="topology-map-card-meta">${transport}${status}</span>
      </article>`;
}

function topologyPagePlacedChildren(node, byRef, trail = new Set()) {
    const nextTrail = new Set(trail);
    if (node?.ref) nextTrail.add(node.ref);
    return (node?.children_refs || [])
        .map(ref => byRef.get(ref))
        .filter(child => child && !nextTrail.has(child.ref))
        .filter(child => child.kind === "infrastructure" || child.placement === "placed");
}

function topologyPageBranchKind(parent, child) {
    if (child.kind === "infrastructure") {
        if (child.type === "access_point") return "access-points";
        if (child.type === "switch") return "switches";
        if (child.type === "router") return "routers";
        return "infrastructure";
    }
    if (String(child.transport).toLowerCase() === "wireless") {
        return parent?.type === "router" ? "router-wifi" : "wifi-clients";
    }
    if (String(child.transport).toLowerCase() === "wired") return "wired";
    return "placed-devices";
}

function topologyPageBranchLabel(kind) {
    return {
        wired: "Wired",
        "router-wifi": "Router Wi-Fi",
        "wifi-clients": "Wi-Fi clients",
        "access-points": "Access points",
        switches: "Switches",
        routers: "Routers",
        infrastructure: "Infrastructure",
        "placed-devices": "Placed devices",
    }[kind] || "Placed devices";
}

function topologyPageRenderNestedNode(node, byRef, trail = new Set()) {
    const nextTrail = new Set(trail);
    nextTrail.add(node.ref);
    const children = topologyPagePlacedChildren(node, byRef, nextTrail);
    return `
      <div class="topology-map-subtree">
        ${topologyPageNodeCard(node, byRef)}
        ${children.length ? `
          <div class="topology-map-subtree-children">
            ${children.map(child => topologyPageRenderNestedNode(child, byRef, nextTrail)).join("")}
          </div>` : ""}
      </div>`;
}

function topologyPageRenderBranches(parent, children, byRef) {
    const groups = new Map();
    children.forEach(child => {
        const kind = topologyPageBranchKind(parent, child);
        if (!groups.has(kind)) groups.set(kind, []);
        groups.get(kind).push(child);
    });

    if (parent?.type === "router") {
        ["wired", "router-wifi", "access-points", "switches"].forEach(kind => {
            if (!groups.has(kind)) groups.set(kind, []);
        });
    }

    if (!groups.size) return "";
    const orderedGroups = [...groups.entries()].sort(([left], [right]) => {
        const order = ["wired", "router-wifi", "access-points", "switches", "routers", "infrastructure", "wifi-clients", "placed-devices"];
        return order.indexOf(left) - order.indexOf(right);
    });

    return `
      <div class="topology-map-branches" aria-label="${topologyPageEscape(topologyPageNodeLabel(parent))} branches">
        ${orderedGroups.map(([kind, items]) => `
          <section class="topology-map-branch ${items.length ? "has-items" : "empty"}">
            <header class="topology-map-branch-header">
              <span>${topologyPageEscape(topologyPageBranchLabel(kind))}</span>
              <small>${items.length}</small>
            </header>
            <div class="topology-map-branch-content">
              ${items.length
                  ? items.map(item => topologyPageRenderNestedNode(item, byRef)).join("")
                  : '<p class="topology-map-empty-branch">No placed devices</p>'}
            </div>
          </section>`).join("")}
      </div>`;
}

function topologyPageRenderPath(path, byRef) {
    if (!path.length) {
        return '<p class="topology-map-empty">No configured upstream infrastructure path yet.</p>';
    }
    return `
      <div class="topology-map-upstream" aria-label="Configured upstream path">
        ${path.map((node, index) => `
          <div class="topology-map-upstream-item">
            ${topologyPageNodeCard(node, byRef)}
            ${index < path.length - 1 ? '<span class="topology-map-connector" aria-hidden="true">↓</span>' : ''}
          </div>`).join("")}
      </div>`;
}

function topologyPageRenderMap(payload, byRef) {
    const path = (Array.isArray(payload?.path) ? payload.path : [])
        .map(node => byRef.get(node.ref) || node)
        .filter(Boolean);
    const pathRefs = new Set(path.map(node => node.ref));
    const router = path.find(node => node.type === "router") || path[path.length - 1];
    const branchChildren = router
        ? topologyPagePlacedChildren(router, byRef)
            .filter(child => !pathRefs.has(child.ref))
        : [];

    const fallbackInfrastructure = !path.length
        ? (Array.isArray(payload?.roots) ? payload.roots : [])
            .map(node => byRef.get(node.ref) || node)
            .filter(node => node?.kind === "infrastructure")
            .filter(node => node?.placement === "placed" || node?.type === "internet" || node?.type === "isp_gateway")
        : [];

    return `
      <div class="topology-map-canvas">
        ${topologyPageRenderPath(path, byRef)}
        ${router ? `
          <div class="topology-map-primary">
            <span class="topology-map-primary-label">Branches from ${topologyPageEscape(topologyPageNodeLabel(router))}</span>
            ${topologyPageRenderBranches(router, branchChildren, byRef)}
          </div>` : ""}
        ${fallbackInfrastructure.length ? `
          <div class="topology-map-fallback">
            ${fallbackInfrastructure.map(node => topologyPageRenderNestedNode(node, byRef)).join("")}
          </div>` : ""}
        ${!path.length && !fallbackInfrastructure.length
            ? '<p class="topology-map-empty">No placed infrastructure is available for the map yet.</p>'
            : ""}
      </div>`;
}

function topologyPageRelationshipSource(subject) {
    return subject?.kind === "device" ? "Manual" : "Infrastructure";
}

function topologyPageRelationshipEdit(subject) {
    if (subject?.kind !== "device" || !subject?.ip) return "—";
    return `<a class="topology-inline-action" href="${topologyPageAssignUrl(subject)}">Edit</a>`;
}

function topologyPageRenderRelationships(relationships, byRef) {
    if (!relationships.length) return '<p class="topology-page-empty">No authoritative relationships configured yet.</p>';
    return `
      <div class="topology-table-scroll">
        <table class="topology-relationship-table">
          <thead><tr><th>Child</th><th>Parent</th><th>Transport</th><th>Source</th><th><span class="sr-only">Action</span></th></tr></thead>
          <tbody>
            ${relationships.map(item => {
                const subject = byRef.get(item.subject_ref);
                const parent = byRef.get(item.parent_ref);
                return `<tr>
                  <td><strong>${topologyPageEscape(topologyPageNodeLabel(subject))}</strong><small>${topologyPageEscape(subject?.ip || topologyPageTypeLabel(subject))}</small></td>
                  <td>${topologyPageEscape(topologyPageNodeLabel(parent))}</td>
                  <td>${topologyPageEscape(topologyPageTransportLabel(item.transport))}</td>
                  <td><span class="topology-source-pill ${subject?.kind === "device" ? "manual" : "infrastructure"}">${topologyPageEscape(topologyPageRelationshipSource(subject))}</span></td>
                  <td>${topologyPageRelationshipEdit(subject)}</td>
                </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`;
}

function topologyPageRenderUnplaced(unplaced) {
    if (!unplaced.length) return '<p class="topology-page-empty">All discovered devices have an authoritative parent.</p>';
    return unplaced.map(node => `
      <article class="topology-unplaced-card">
        <div class="topology-unplaced-card-heading">
          <span class="topology-map-icon" aria-hidden="true">${topologyPageNodeIcon(node)}</span>
          <div><strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong><small>${topologyPageEscape(topologyPageTypeLabel(node))}</small></div>
        </div>
        <span class="topology-unplaced-ip">${topologyPageEscape(node.ip || "IP unavailable")}</span>
        <a class="topology-assign-action" href="${topologyPageAssignUrl(node)}">Assign <span aria-hidden="true">→</span></a>
      </article>`).join("");
}

function renderAuthoritativeTopology(payload) {
    authoritativeTopology = payload;
    const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
    const byRef = new Map(nodes.map(node => [node.ref, node]));
    const relationships = Array.isArray(payload?.relationships) ? payload.relationships : [];
    const unplaced = Array.isArray(payload?.unplaced) ? payload.unplaced : [];
    const summary = payload?.summary || {};

    document.getElementById("topologyPageSummary").textContent =
        `${summary.devices || 0} devices · ${summary.placed_devices || 0} placed · ${summary.unplaced_devices || 0} unplaced`;
    document.getElementById("topologyUnplacedCount").textContent = String(unplaced.length);
    document.getElementById("topologyMap").innerHTML = topologyPageRenderMap(payload, byRef);
    document.getElementById("topologyRelationships").innerHTML =
        topologyPageRenderRelationships(relationships, byRef);
    document.getElementById("topologyUnplaced").innerHTML =
        topologyPageRenderUnplaced(unplaced);
    const updated = document.getElementById("topologyLastUpdated");
    if (updated) updated.textContent = `Updated ${new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}`;
}

async function loadAuthoritativeTopology() {
    const refresh = document.getElementById("topologyRefresh");
    refresh?.setAttribute("aria-busy", "true");
    try {
        const response = await fetch("/api/topology");
        if (!response.ok) throw new Error("Topology request failed");
        renderAuthoritativeTopology(await response.json());
    } catch (_error) {
        document.getElementById("topologyPageSummary").textContent = "Topology unavailable";
        document.getElementById("topologyMap").innerHTML = '<p class="topology-map-empty">Topology is temporarily unavailable.</p>';
    } finally {
        refresh?.removeAttribute("aria-busy");
    }
}

window.renderAuthoritativeTopology = renderAuthoritativeTopology;
window.loadAuthoritativeTopology = loadAuthoritativeTopology;

document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-topology-view]").forEach(button => {
        button.addEventListener("click", () => {
            const view = button.dataset.topologyView;
            document.querySelectorAll("[data-topology-view]").forEach(item => item.classList.toggle("active", item === button));
            document.querySelectorAll("[data-topology-panel]").forEach(panel => {
                panel.hidden = panel.dataset.topologyPanel !== view;
            });
        });
    });
    document.getElementById("topologyRefresh")?.addEventListener("click", loadAuthoritativeTopology);
    window.addEventListener("topology:updated", loadAuthoritativeTopology);
    window.addEventListener("storage", event => {
        if (event.key === "beacn-topology-updated") loadAuthoritativeTopology();
    });
    loadAuthoritativeTopology();
});
