"use strict";

let authoritativeTopology = null;

function topologyPageEscape(value) {
    if (typeof esc === "function") return esc(value == null ? "" : String(value));
    return String(value == null ? "" : value).replace(/[&<>"']/g, char => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[char]));
}

function topologyPageNodeLabel(node) {
    return node?.name || node?.ip || "Unknown device";
}

function topologyPageNode(node, byRef, trail = new Set()) {
    if (!node || trail.has(node.ref)) return "";
    const nextTrail = new Set(trail);
    nextTrail.add(node.ref);
    const children = (node.children_refs || []).map(ref => byRef.get(ref)).filter(Boolean);
    return `
      <li class="topology-tree-item">
        <div class="topology-tree-node">
          <span class="topology-tree-icon" aria-hidden="true">${node.kind === "infrastructure" ? "▣" : "●"}</span>
          <span><strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong><small>${topologyPageEscape(node.type || node.kind)}</small></span>
          ${node.transport ? `<em>${topologyPageEscape(node.transport)}</em>` : ""}
        </div>
        ${children.length ? `<ul>${children.map(child => topologyPageNode(child, byRef, nextTrail)).join("")}</ul>` : ""}
      </li>`;
}

function renderAuthoritativeTopology(payload) {
    authoritativeTopology = payload;
    const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
    const byRef = new Map(nodes.map(node => [node.ref, node]));
    const roots = Array.isArray(payload?.roots) ? payload.roots : [];
    const relationships = Array.isArray(payload?.relationships) ? payload.relationships : [];
    const unplaced = Array.isArray(payload?.unplaced) ? payload.unplaced : [];
    const summary = payload?.summary || {};

    document.getElementById("topologyPageSummary").textContent =
        `${summary.devices || 0} devices · ${summary.placed_devices || 0} placed · ${summary.unplaced_devices || 0} unplaced`;
    document.getElementById("topologyUnplacedCount").textContent = String(unplaced.length);

    document.getElementById("topologyPagePath").innerHTML = (payload?.path || []).length
        ? `<div class="topology-page-path">${payload.path.map((node, index) => `
            <span class="topology-page-path-node"><small>${topologyPageEscape(node.type)}</small><strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong></span>
            ${index < payload.path.length - 1 ? '<span aria-hidden="true">→</span>' : ''}`).join("")}</div>`
        : '<p class="muted">No configured upstream infrastructure path yet.</p>';

    document.getElementById("topologyMap").innerHTML = roots.length
        ? `<ul class="topology-tree-root">${roots.map(root => topologyPageNode(root, byRef)).join("")}</ul>`
        : '<p class="muted">No topology objects discovered yet.</p>';

    document.getElementById("topologyRelationships").innerHTML = relationships.length
        ? `<div class="topology-table-scroll"><table><thead><tr><th>Device or object</th><th>Parent</th><th>Transport</th></tr></thead><tbody>${relationships.map(item => {
            const subject = byRef.get(item.subject_ref);
            const parent = byRef.get(item.parent_ref);
            return `<tr><td>${topologyPageEscape(topologyPageNodeLabel(subject))}</td><td>${topologyPageEscape(topologyPageNodeLabel(parent))}</td><td>${topologyPageEscape(item.transport || "Unknown")}</td></tr>`;
        }).join("")}</tbody></table></div>`
        : '<p class="muted">No authoritative relationships configured yet.</p>';

    document.getElementById("topologyUnplaced").innerHTML = unplaced.length
        ? unplaced.map(node => `<article class="topology-unplaced-item"><strong>${topologyPageEscape(topologyPageNodeLabel(node))}</strong><span>${topologyPageEscape(node.type || "unknown")}</span><small>${topologyPageEscape(node.ip || "")}</small></article>`).join("")
        : '<p class="muted">All discovered devices have an authoritative parent.</p>';
}

async function loadAuthoritativeTopology() {
    try {
        const response = await fetch("/api/topology");
        if (!response.ok) throw new Error("Topology request failed");
        renderAuthoritativeTopology(await response.json());
    } catch (_error) {
        document.getElementById("topologyPageSummary").textContent = "Topology unavailable";
        document.getElementById("topologyMap").textContent = "Topology is temporarily unavailable.";
    }
}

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
    loadAuthoritativeTopology();
});
