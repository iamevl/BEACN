"use strict";

function dashboardTopologyLabel(node) {
    return node?.name || node?.ip || "Unknown device";
}


function dashboardTopologyType(node) {
    const labels = {
        internet: "Internet",
        isp_gateway: "ISP gateway",
        router: "Primary router",
    };
    return labels[node?.type] || "Network device";
}


function dashboardTopologyNode(node) {
    return `
        <div class="topology-dashboard-node">
          <span class="topology-dashboard-node-icon" aria-hidden="true">
            ${node?.type === "internet" ? "🌍" : "🛜"}
          </span>
          <span>
            <small>${esc(dashboardTopologyType(node))}</small>
            <strong>${esc(dashboardTopologyLabel(node))}</strong>
          </span>
        </div>
    `;
}


function renderDashboardTopology(payload) {
    const stage = document.getElementById("topologyStage");
    const count = document.getElementById("topologyDeviceCount");
    const summary = document.getElementById("topologyPlacementSummary");
    if (!stage) return;

    const topologyPath = Array.isArray(payload?.path) ? payload.path : [];
    const totals = payload?.summary || {};

    if (count) {
        count.textContent = `${Number(totals.online_devices || 0)} online`;
    }
    if (summary) {
        summary.textContent = `${Number(totals.placed_devices || 0)} placed · ` +
            `${Number(totals.unplaced_devices || 0)} unplaced`;
    }

    stage.innerHTML = `
      <div class="topology-dashboard-path" aria-label="Network path">
        ${topologyPath.length
            ? topologyPath.map((node, index) => `
                ${dashboardTopologyNode(node)}
                ${index < topologyPath.length - 1
                    ? '<span class="topology-dashboard-arrow" aria-hidden="true">→</span>'
                    : ''}
              `).join("")
            : '<div class="topology-dashboard-empty">No configured infrastructure path yet.</div>'}
        <span class="topology-dashboard-online-count">
          ${esc(`${Number(totals.online_devices || 0)} online devices`)}
        </span>
      </div>
    `;
}


async function refreshDashboardTopology() {
    try {
        const response = await fetch("/api/topology");
        if (!response.ok) throw new Error(`Topology API returned ${response.status}`);
        renderDashboardTopology(await response.json());
    } catch (error) {
        const stage = document.getElementById("topologyStage");
        if (stage) {
            stage.innerHTML = '<div class="topology-dashboard-empty">Topology is temporarily unavailable.</div>';
        }
    }
}


window.refreshDashboardTopology = refreshDashboardTopology;
