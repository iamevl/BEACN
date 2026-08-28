"use strict";

let beacnIdentityEditorController = null;
let beacnPendingIdentityDevice = null;


function mountIdentityEditor(options = {}) {
    if (!document.getElementById("identityEditor")) {
        return null;
    }

    if (beacnIdentityEditorController) {
        beacnIdentityEditorController.configure(options);
        return beacnIdentityEditorController;
    }

    const identityEditor = document.getElementById("identityEditor");
    const identityDisplayName = document.getElementById("identityDisplayName");
    const identityDeviceType = document.getElementById("identityDeviceType");
    const identityConnectionMethod = document.getElementById("identityConnectionMethod");
    const identityConnectionParent = document.getElementById("identityConnectionParent");
    const identityManagementUrl = document.getElementById("identityManagementUrl");
    const identityNotes = document.getElementById("identityNotes");
    const identityEditorTarget = document.getElementById("identityEditorTarget");
    const identitySourceBadge = document.getElementById("identitySourceBadge");
    const identityEditorMessage = document.getElementById("identityEditorMessage");
    const saveButton = document.getElementById("saveIdentityBtn");

    let context = {};
    let activeDevice = null;

    function configure(nextOptions = {}) {
        context = {...context, ...nextOptions};
    }

    function getDevices() {
        return typeof context.getDevices === "function"
            ? context.getDevices() || []
            : [];
    }

    function getInfrastructure() {
        return typeof context.getInfrastructure === "function"
            ? context.getInfrastructure() || []
            : [];
    }

    function setStatus(message) {
        if (typeof context.setStatus === "function") {
            context.setStatus(message);
        }
    }

    function escape(value) {
        return typeof esc === "function"
            ? esc(value)
            : String(value ?? "").replace(/[&<>"']/g, character => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#039;",
            }[character]));
    }

    function deviceName(device) {
        return device?.display_name || device?.hostname || device?.ip || "Unknown device";
    }

    function closeIdentityEditor() {
        activeDevice = null;
        identityEditor.hidden = true;
        identityEditorMessage.textContent = "";
    }

    function infrastructureDevicesForIdentity() {
        return getDevices()
            .filter(device =>
                ["router", "switch", "access_point"].includes(device.device_type)
            )
            .sort((left, right) =>
                deviceName(left).localeCompare(deviceName(right))
            );
    }

    function renderIdentityConnectionParents(selectedParent = "") {
        const currentDevice = activeDevice;
        const discoveredInfrastructure = infrastructureDevicesForIdentity()
            .filter(device => device.ip !== currentDevice?.ip);
        const manualInfrastructure = [...getInfrastructure()]
            .filter(item => item.infrastructure_type !== "internet")
            .sort((left, right) =>
                String(left.name || "").localeCompare(String(right.name || ""))
            );

        identityConnectionParent.innerHTML = `
          <option value="">Select infrastructure</option>
          ${manualInfrastructure.length ? `
            <optgroup label="Manual infrastructure">
              ${manualInfrastructure.map(item => {
                  const details = [item.manufacturer, item.model, item.location]
                      .filter(Boolean).join(" · ");
                  return `
                    <option value="${escape(item.ref)}">
                      🏗️ ${escape(item.name)}${details ? ` · ${escape(details)}` : ""}
                    </option>`;
              }).join("")}
            </optgroup>` : ""}
          ${discoveredInfrastructure.length ? `
            <optgroup label="Discovered infrastructure">
              ${discoveredInfrastructure.map(device => {
                  const presentation = typeof deviceTypeDetails === "function"
                      ? deviceTypeDetails(device.device_type || "unknown")
                      : {icon: "", label: device.device_type || "unknown"};
                  return `
                    <option value="device:${escape(device.ip)}">
                      ${presentation.icon || ""} ${escape(deviceName(device))}
                      · ${escape(presentation.label)} · ${escape(device.ip)}
                    </option>`;
              }).join("")}
            </optgroup>` : ""}
        `;

        if (selectedParent && Array.from(identityConnectionParent.options)
            .some(option => option.value === selectedParent)) {
            identityConnectionParent.value = selectedParent;
        }
    }

    function updateIdentityConnectionState() {
        const automatic = identityConnectionMethod.value === "automatic";
        identityConnectionParent.disabled = automatic;
        if (automatic) identityConnectionParent.value = "";
    }

    async function openIdentityEditorForDevice(device) {
        if (!device?.ip) return;
        activeDevice = device;

        if (typeof context.onOpen === "function") {
            context.onOpen(device);
        }

        identityDisplayName.value = device.display_name || "";
        identityDeviceType.value = device.device_type || "unknown";
        identityConnectionMethod.value = device.connection_method || "automatic";
        identityManagementUrl.value = device.management_url || "";
        identityNotes.value = device.notes || "";

        const selectedParent = device.connection_parent_ref ||
            (device.connection_parent_ip ? `device:${device.connection_parent_ip}` : "");
        renderIdentityConnectionParents(selectedParent);
        updateIdentityConnectionState();

        identityEditorTarget.textContent = `${device.hostname || device.ip} · ${device.ip}`;
        const source = device.device_type_source || "unknown";
        identitySourceBadge.textContent = source === "manual"
            ? "Manual"
            : source === "agent"
                ? "Agent"
                : source === "classifier"
                    ? "Automatic"
                    : "Unknown";
        identityEditorMessage.textContent = "";
        identityEditor.hidden = false;
        identityEditor.scrollIntoView?.({behavior: "smooth", block: "nearest"});
        identityDisplayName.focus();
    }

    async function saveIdentity() {
        const device = activeDevice;
        if (!device?.ip) return;

        saveButton.disabled = true;
        identityEditorMessage.textContent = "Saving identity…";
        try {
            const response = await fetch(
                `/api/device/${encodeURIComponent(device.ip)}/identity`,
                {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({
                        display_name: identityDisplayName.value.trim(),
                        device_type: identityDeviceType.value,
                        connection_method: identityConnectionMethod.value,
                        connection_parent_ref: identityConnectionParent.value,
                        connection_parent_ip: identityConnectionParent.value.startsWith("device:")
                            ? identityConnectionParent.value.slice("device:".length)
                            : "",
                        management_url: identityManagementUrl.value.trim(),
                        notes: identityNotes.value.trim(),
                    }),
                }
            );
            const payload = await response.json();
            if (!response.ok || !payload.ok) {
                throw new Error(payload.error || "Unable to save identity.");
            }

            closeIdentityEditor();
            setStatus("Manual device identity saved.");
            if (typeof context.onSaved === "function") {
                await context.onSaved({device, payload});
            }
            window.dispatchEvent(new CustomEvent("topology:updated"));
            try {
                window.localStorage.setItem("beacn-topology-updated", String(Date.now()));
            } catch (_error) {
                // Storage may be unavailable; the in-page event still fires.
            }
        } catch (error) {
            identityEditorMessage.textContent = error.message;
        } finally {
            saveButton.disabled = false;
        }
    }

    configure(options);
    identityConnectionMethod.addEventListener("change", updateIdentityConnectionState);
    document.getElementById("cancelIdentityBtn")
        .addEventListener("click", closeIdentityEditor);
    saveButton.addEventListener("click", saveIdentity);
    identityDisplayName.addEventListener("keydown", event => {
        if (event.key === "Enter") {
            event.preventDefault();
            saveIdentity();
        } else if (event.key === "Escape") {
            closeIdentityEditor();
        }
    });

    beacnIdentityEditorController = {
        configure,
        close: closeIdentityEditor,
        open: openIdentityEditorForDevice,
    };
    window.openIdentityEditorForDevice = openIdentityEditorForDevice;
    window.closeIdentityEditor = closeIdentityEditor;
    if (beacnPendingIdentityDevice) {
        const pending = beacnPendingIdentityDevice;
        beacnPendingIdentityDevice = null;
        openIdentityEditorForDevice(pending);
    }
    return beacnIdentityEditorController;
}


function requestIdentityEditorForDevice(device) {
    if (beacnIdentityEditorController) {
        return beacnIdentityEditorController.open(device);
    }
    beacnPendingIdentityDevice = device;
    return null;
}


window.mountIdentityEditor = mountIdentityEditor;
window.requestIdentityEditorForDevice = requestIdentityEditorForDevice;
