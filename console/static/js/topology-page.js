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

function topologyPageDeviceProfileUrl(node, editIdentity = false) {
    const ip = String(node?.ip || "").trim();
    if (!ip) return "";

    return `/?device=${encodeURIComponent(ip)}` +
        (editIdentity ? "&edit=identity#identityEditor" : "");
}

function topologyPageAssignUrl(node) {
    return topologyPageDeviceProfileUrl(node, true);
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
          <a class="topology-unplaced-card-link" href="${topologyPageDeviceProfileUrl(node)}">
            <strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong>
            <small>${topologyPageEscape(topologyPageTypeLabel(node))}</small>
          </a>
        </div>
        <span class="topology-unplaced-ip">${topologyPageEscape(node.ip || "IP unavailable")}</span>
        <a class="topology-assign-action" href="${topologyPageAssignUrl(node)}">Assign <span aria-hidden="true">→</span></a>
      </article>`).join("");
}

function topologyPagePlacementCounts(payload, model) {
    const summary = payload?.summary || {};
    const authoritative = {
        total: Number(summary.devices || 0),
        placed: Number(summary.placed_devices || 0),
        unplaced: Number(summary.unplaced_devices || 0),
        listedUnplaced: Array.isArray(payload?.unplaced)
            ? payload.unplaced.length
            : 0,
    };
    const hierarchy = model
        ? {
            total: Number(model.total || 0),
            unplaced: Array.isArray(model.unassigned)
                ? model.unassigned.length
                : 0,
        }
        : null;

    const authoritativeMismatch =
        authoritative.placed + authoritative.unplaced !== authoritative.total ||
        authoritative.listedUnplaced !== authoritative.unplaced;
    /* Keep this comparison presentation-only; the authoritative payload
     * remains the source of placement counts and listed Unplaced objects. */
    const hierarchyMismatch = hierarchy && (
        hierarchy.total !== authoritative.total ||
        hierarchy.unplaced !== authoritative.unplaced
    );

    return {
        authoritative,
        hierarchy,
        mismatch: Boolean(authoritativeMismatch || hierarchyMismatch),
    };
}

function renderTopologyPlacementConsistency(payload, model) {
    const element = document.getElementById("topologyPlacementConsistency");
    if (!element) return;

    const counts = topologyPagePlacementCounts(payload, model);
    if (!counts.mismatch) {
        element.hidden = true;
        element.textContent = "";
        return;
    }

    const {authoritative, hierarchy} = counts;
    const hierarchyText = hierarchy
        ? `${hierarchy.total} total / ${hierarchy.unplaced} unplaced`
        : "unavailable";
    element.hidden = false;
    element.textContent =
        `Placement count discrepancy: authoritative summary reports ` +
        `${authoritative.total} total / ${authoritative.unplaced} unplaced; ` +
        `hierarchy presents ${hierarchyText}. Review relationship data; no ` +
        "topology semantics were changed.";
}

function renderAuthoritativeTopology(payload) {
    authoritativeTopology = payload;
    const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
    const byRef = new Map(nodes.map(node => [node.ref, node]));
    const relationships = Array.isArray(payload?.relationships)
        ? payload.relationships
        : [];
    const unplaced = Array.isArray(payload?.unplaced) ? payload.unplaced : [];
    const summary = payload?.summary || {};

    document.getElementById("topologyPageSummary").textContent =
        `${summary.devices || 0} devices · ${summary.placed_devices || 0} placed · ${summary.unplaced_devices || 0} unplaced`;
    document.getElementById("topologyUnplacedCount").textContent = String(unplaced.length);
    document.getElementById("topologyRelationships").innerHTML =
        topologyPageRenderRelationships(relationships, byRef);
    document.getElementById("topologyUnplaced").innerHTML =
        topologyPageRenderUnplaced(unplaced);

    const model = typeof refreshTopology === "function"
        ? refreshTopology()
        : null;
    const stage = document.getElementById("topologyStage");
    if (!model && stage) {
        stage.textContent = "Loading topology hierarchy…";
    }
    renderTopologyPlacementConsistency(payload, model);

    const updated = document.getElementById("topologyLastUpdated");
    if (updated) updated.textContent = `Updated ${new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}`;
}

async function loadAuthoritativeTopology() {
    const refresh = document.getElementById("topologyRefresh");
    refresh?.setAttribute("aria-busy", "true");
    try {
        const responses = await Promise.all([
            fetch("/api/topology"),
            fetch("/api/devices"),
        ]);
        if (responses.some(response => !response.ok)) {
            throw new Error("Topology request failed");
        }

        const [topologyPayload, devicesPayload] =
            await Promise.all(responses.map(response => response.json()));

        if (!Array.isArray(devicesPayload?.devices) ||
            !Array.isArray(topologyPayload?.relationships) ||
            !Array.isArray(topologyPayload?.unplaced)) {
            throw new Error("Authoritative topology data is invalid");
        }

        devices = devicesPayload.devices;
        infrastructure = Array.isArray(devicesPayload.infrastructure)
            ? devicesPayload.infrastructure
            : [];
        canonicalRelationships = {
            available: true,
            relationships: topologyPayload.relationships,
            unplaced: topologyPayload.unplaced,
            unresolved_relationships: topologyPayload.unplaced,
        };
        renderAuthoritativeTopology(topologyPayload);
    } catch (_error) {
        document.getElementById("topologyPageSummary").textContent = "Topology unavailable";
        document.getElementById("topologyStage").textContent =
            "Topology is temporarily unavailable.";
    } finally {
        refresh?.removeAttribute("aria-busy");
    }
}

window.renderAuthoritativeTopology = renderAuthoritativeTopology;
window.loadAuthoritativeTopology = loadAuthoritativeTopology;
window.topologyPagePlacementCounts = topologyPagePlacementCounts;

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
