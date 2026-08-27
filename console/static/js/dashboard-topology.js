"use strict";

function renderDashboardTopology(payload) {
    const stage = document.getElementById("topologySummary");
    const count = document.getElementById("topologyDeviceCount");
    if (!stage) return;

    const totals = payload?.summary || {};
    const devices = Number(totals.devices || 0);
    const online = Number(totals.online_devices || 0);
    const placed = Number(totals.placed_devices || 0);
    const unplaced = Number(totals.unplaced_devices || 0);

    if (count) {
        count.textContent = `${devices} devices · ${online} online`;
    }
    stage.innerHTML = `
      <div class="topology-dashboard-summary-metrics">
        <strong>${esc(`${placed} placed`)}</strong>
        <span>${esc(`${unplaced} unplaced`)}</span>
      </div>
    `;
}


async function refreshDashboardTopology() {
    try {
        const response = await fetch("/api/topology");
        if (!response.ok) throw new Error(`Topology API returned ${response.status}`);
        renderDashboardTopology(await response.json());
    } catch (error) {
        const stage = document.getElementById("topologySummary");
        if (stage) {
            stage.innerHTML = '<div class="topology-dashboard-empty">Topology is temporarily unavailable.</div>';
        }
    }
}


window.refreshDashboardTopology = refreshDashboardTopology;

document.addEventListener("DOMContentLoaded", () => {
    refreshDashboardTopology();
});

window.addEventListener("topology:updated", refreshDashboardTopology);
