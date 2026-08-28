let discoveryElapsedTimer = null;


function formatDiscoveryElapsed(totalSeconds) {

    const safeSeconds = Math.max(
        0,
        Math.floor(Number(totalSeconds) || 0)
    );

    const hours = Math.floor(safeSeconds / 3600);
    const minutes = Math.floor((safeSeconds % 3600) / 60);
    const seconds = safeSeconds % 60;

    const paddedMinutes =
        String(minutes).padStart(2, '0');

    const paddedSeconds =
        String(seconds).padStart(2, '0');

    if (hours > 0) {
        return `${hours}:${paddedMinutes}:${paddedSeconds}`;
    }

    return `${paddedMinutes}:${paddedSeconds}`;
}


function stopDiscoveryElapsedTimer() {

    if (discoveryElapsedTimer !== null) {
        clearInterval(discoveryElapsedTimer);
        discoveryElapsedTimer = null;
    }

}


function startDiscoveryElapsedTimer(startedAt) {

    stopDiscoveryElapsedTimer();

    const elapsedElement =
        document.getElementById('discoveryElapsed');

    const startedAtMilliseconds =
        Date.parse(startedAt);

    if (
        !elapsedElement ||
        Number.isNaN(startedAtMilliseconds)
    ) {
        return;
    }

    const updateElapsed = () => {

        const elapsedSeconds = Math.floor(
            (Date.now() - startedAtMilliseconds) / 1000
        );

        elapsedElement.textContent =
            formatDiscoveryElapsed(elapsedSeconds);

    };

    updateElapsed();

    discoveryElapsedTimer =
        window.setInterval(updateElapsed, 1000);

}


function healthKnownDevices() {

    return typeof devices !== 'undefined' &&
        Array.isArray(devices)
        ? devices
        : [];

}


function healthFlagIsTrue(value) {

    return value === true || value === 1 || value === '1';

}


function healthDeviceIsManaged(device) {

    if (typeof device?.agent_managed === 'boolean') {
        return device.agent_managed;
    }

    return Boolean(
        String(device?.agent_version || '').trim()
    ) || (
        device?.agent_last_seen !== null &&
        device?.agent_last_seen !== undefined
    );

}


function healthDeviceIsOnline(device) {

    return healthFlagIsTrue(device?.is_online);

}


function healthAgentIsOnline(device) {

    return healthFlagIsTrue(device?.agent_available) &&
        healthDeviceIsOnline(device);

}


function healthDeviceProfileTarget(device) {

    const ip = String(device?.ip || '').trim();

    if (!ip) {
        return null;
    }

    const name =
        device?.display_name ||
        device?.hostname ||
        ip;

    return {
        href: `/?device=${encodeURIComponent(ip)}`,
        deviceIp: ip,
        label: `Open ${name} device profile`,
    };

}


function healthFindingNavigation(check) {

    const details = check?.details || {};
    const knownDevices = healthKnownDevices();
    let candidates = [];

    if (
        check?.id === 'agents' &&
        Number(details.agents_offline) === 1
    ) {
        candidates = knownDevices.filter(device =>
            healthDeviceIsManaged(device) &&
            !healthAgentIsOnline(device)
        );
    }

    if (
        check?.id === 'devices' &&
        Number(details.devices_offline) === 1
    ) {
        candidates = knownDevices.filter(device =>
            !healthDeviceIsOnline(device)
        );
    }

    return candidates.length === 1
        ? healthDeviceProfileTarget(candidates[0])
        : null;

}


function navigateHealthFinding(target) {

    if (!target) {
        return;
    }

    const href = typeof target === 'string'
        ? target
        : target.href;

    if (
        target.deviceIp &&
        typeof window.openDashboardDeviceProfile === 'function'
    ) {
        const navigation = window.openDashboardDeviceProfile(
            target.deviceIp
        );
        navigation?.catch?.(error => console.error(error));
        return;
    }

    if (typeof window.location?.assign === 'function') {
        window.location.assign(href);
    } else {
        window.location.href = href;
    }

}


function bindHealthFindingNavigation() {

    document
        .querySelectorAll('[data-health-target]')
        .forEach(row => {
            row.addEventListener(
                'click',
                () => navigateHealthFinding(
                    {
                        href: row.dataset.healthTarget,
                        deviceIp: row.dataset.healthDeviceIp
                    }
                )
            );
        });

}


function renderHealthChecks(checks) {

    let discoveryStartedAt = null;

    const renderedChecks = (Array.isArray(checks) ? checks : [])
        .map(check => {
            const icon =
                check.state === 'ok'
                    ? '✅'
                    : check.state === 'warning'
                        ? '⚠️'
                        : check.state === 'critical'
                            ? '❌'
                            : 'ℹ️';

            const discoveryRunning =
                check.id === 'discovery' &&
                check.state === 'info' &&
                check.details?.running === true;

            if (discoveryRunning) {
                discoveryStartedAt =
                    check.details?.started_at || null;
            }

            const activity = discoveryRunning
                ? `
                    <span
                      class="discovery-spinner"
                      aria-label="Network discovery running"
                    >
                      <img
                        src="/static/branding/logos/beacn-primary-mark.svg"
                        alt=""
                        aria-hidden="true"
                      >
                    </span>
                  `
                : '';

            const message = discoveryRunning
                ? `
                    Discovering network...
                    Elapsed
                    <span id="discoveryElapsed">00:00</span>
                  `
                : esc(check.message);

            const navigation = healthFindingNavigation(check);
            const actionable = Boolean(navigation);
            const tag = actionable ? 'button' : 'div';
            const attributes = actionable
                ? `
                      type="button"
                      data-health-target="${esc(navigation.href)}"
                      data-health-device-ip="${esc(navigation.deviceIp || '')}"
                      aria-label="${esc(navigation.label)}"
                  `
                : '';
            const action = actionable
                ? '<span class="health-check-action" aria-hidden="true">→</span>'
                : '';

            return `
                <${tag}
                    class="health-check health-check-${check.state}${actionable ? ' health-check-actionable' : ''}"
                    ${attributes}
                >
                    <span
                      class="health-check-icon"
                      aria-hidden="true"
                    >
                        ${icon}
                    </span>

                    <span class="health-check-message">
                        ${message}
                    </span>

                    ${activity}
                    ${action}
                </${tag}>
            `;

        })
        .join('');

    document.getElementById('healthChecks').innerHTML =
        renderedChecks;

    bindHealthFindingNavigation();

    return discoveryStartedAt;

}


async function refreshHealth() {

    try {

        const r = await fetch('/api/health');
        const h = await r.json();

        document.getElementById('healthGreeting').textContent =
            h.greeting;

        const healthStatus =
            document.getElementById('healthStatus');

        const healthStatusLabel =
            healthStatus.querySelector('.health-status-label');

        const statusClass = {
            Healthy: 'health-status-green',
            Attention: 'health-status-amber',
            Degraded: 'health-status-amber',
            Critical: 'health-status-red'
        }[h.status] || 'health-status-unknown';

        healthStatus.className =
            `health-status ${statusClass}`;

        healthStatusLabel.textContent =
            h.status;
        document.getElementById('healthSummary').textContent =
            h.summary;

        const score = Math.max(
            0,
            Math.min(100, Number(h.score) || 0)
        );

        const scoreElement =
            document.getElementById('healthScore');

        const scoreBlock =
            document.getElementById('healthScoreBlock');

        /*
         * Continuous health colour:
         *   0   = red
         *   50  = amber
         *   100 = green
         */
        function interpolateColour(start, end, amount) {
            const value = Math.max(0, Math.min(1, amount));

            const channel = index => Math.round(
                start[index] +
                (end[index] - start[index]) * value
            );

            return `rgb(
                ${channel(0)},
                ${channel(1)},
                ${channel(2)}
            )`;
        }

        const red = [255, 114, 114];
        const amber = [246, 200, 95];
        const green = [94, 229, 166];

        const scoreColour = score <= 50
            ? interpolateColour(
                red,
                amber,
                score / 50
            )
            : interpolateColour(
                amber,
                green,
                (score - 50) / 50
            );
        scoreElement.textContent = score;
        scoreBlock.style.setProperty(
            '--health-score-colour',
            scoreColour
        );
        const dockerMetric =
            document.getElementById('dockerCount');

        if (dockerMetric) {
           dockerMetric.textContent =
               h.counts.containers_running;
        }
        const discoveryStartedAt =
            renderHealthChecks(h.checks);

        if (discoveryStartedAt) {
            startDiscoveryElapsedTimer(discoveryStartedAt);
        } else {
            stopDiscoveryElapsedTimer();
        }
    }

    catch (err) {

        stopDiscoveryElapsedTimer();

        console.error(err);

        const status =
            document.getElementById('healthStatus');

        const label =
            status?.querySelector('.health-status-label');

        if (status) {
            status.className =
                'health-status health-status-red';
        }

        if (label) {
            label.textContent = 'Unavailable';
        }

        document.getElementById('healthSummary').textContent =
            'Unable to retrieve network health.';

    }
}
