const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const test = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const CONTROLLER = fs.readFileSync(
  path.join(ROOT, 'console/static/js/management-settings.js'),
  'utf8',
).replaceAll('</script', '<\\/script');

function run() {
  const source = {
    id: '11111111-1111-4111-8111-111111111111',
    participant_kind: 'device',
    participant_id: '22222222-2222-4222-8222-222222222222',
    adapter_type: 'ssh',
    management_address: '192.0.2.200',
    management_port: 22,
    enabled: true,
    credential_id: '33333333-3333-4333-8333-333333333333',
    connection_timeout_seconds: 5,
    capabilities: {
      interface_inventory: true,
      bridge_fdb: true,
      wireless_associations: true,
      neighbours: true,
    },
    credential: {label: 'Asus Router SSH', credential_type: 'username_password'},
    ssh_trusted: true,
    ssh_host_key_algorithm: 'ssh-ed25519',
    ssh_host_key_fingerprint: 'SHA256:synthetic',
    ssh_host_key_trusted_at: '2026-08-13T15:16:09Z',
  };
  const fixture = {source};
  const html = `<!doctype html><html><body>
    <div id="management-sources"></div><div id="management-status"></div>
    <form id="management-credential-form"><input name="credential_id"><input name="label">
      <select name="credential_type"><option value="username_password">Password</option></select>
    </form>
    <div id="management-secret-fields"></div><div id="management-credential-list"></div>
    <details id="management-credential-editor"></details>
    <button id="management-credential-cancel"></button>
    <div id="management-source-form-title"></div><div id="management-source-form-state"></div>
    <form id="management-source-form">
      <input name="source_id"><select name="participant" required></select>
      <select name="adapter_type" required><option value="ssh">SSH</option></select>
      <input name="management_address" required><input name="management_port" type="number">
      <select name="credential_id"><option value="">None</option></select>
      <input name="connection_timeout_seconds" type="number" required>
      <input name="enabled" type="checkbox">
      <input name="capability" type="checkbox" value="interface_inventory">
      <input name="capability" type="checkbox" value="bridge_fdb">
      <input name="capability" type="checkbox" value="wireless_associations">
      <input name="capability" type="checkbox" value="neighbours">
      <button type="submit">Save source</button>
    </form>
    <button id="management-source-cancel"></button><div id="management-source-list"></div>
    <pre id="result"></pre>
    <script>
      const fixture = ${JSON.stringify(fixture)};
      window.requests = [];
      window.fetch = async (url, options = {}) => {
        window.requests.push({url, method: options.method || 'GET'});
        const body = url.endsWith('/csrf') ? {ok: true, csrf_token: 'token'}
          : url.endsWith('/devices') ? {devices: [{id: fixture.source.participant_id,
            hostname: 'Synthetic Router', ip: '192.0.2.200'}]}
          : url.endsWith('/infrastructure') ? {infrastructure: []}
          : url.endsWith('/status') ? {ok: true, encryption_available: true}
          : url.endsWith('/credentials') ? {ok: true, credentials: [fixture.source.credential]}
          : url.endsWith('/sources') ? {ok: true, sources: [fixture.source]}
          : url.endsWith('/interface-inventory') ? {ok: true, interfaces: []}
          : {ok: true};
        return {ok: true, status: 200, json: async () => body};
      };
    </script>
    <script>${CONTROLLER}</script>
    <script>
      let attempts = 0;
      const finish = value => { document.getElementById('result').textContent = JSON.stringify(value); };
      const ready = () => {
        const card = document.querySelector('.management-source-entry');
        if (!card) {
          attempts += 1;
          if (attempts > 100) return finish({error: 'source card did not render'});
          return setTimeout(ready, 10);
        }
        finish({
          html: card.innerHTML,
          buttons: [...card.querySelectorAll('button')].map(button => button.textContent),
          capabilityElements: [...card.querySelectorAll('[data-capability]')]
            .map(element => element.dataset.capability),
          requests: window.requests,
        });
      };
      setTimeout(ready, 0);
    </script>
  </body></html>`;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'beacn-fdb-browser-'));
  const file = path.join(directory, 'fixture.html');
  fs.writeFileSync(file, html);
  const result = spawnSync('chromium-browser', [
    '--headless', '--no-sandbox', '--disable-gpu', '--disable-software-rasterizer',
    '--disable-background-timer-throttling', '--run-all-compositor-stages-before-draw',
    '--virtual-time-budget=5000', '--dump-dom', `file://${file}`,
  ], {encoding: 'utf8'});
  fs.rmSync(directory, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  const match = result.stdout.match(/<pre id="result">([^<]+)<\/pre>/);
  assert.ok(match, result.stdout);
  return JSON.parse(match[1].replaceAll('&quot;', '"').replaceAll('&amp;', '&'));
}

test('normal Management Sources UI hides experimental FDB and compatibility controls', () => {
  const result = run();
  assert.equal(result.error, undefined, JSON.stringify(result));
  assert.deepEqual(result.capabilityElements, ['interface_inventory']);
  assert.doesNotMatch(result.html, /Bridge FDB|Broadcom ARL|ASUS Networkmap|Wireless Associations|Neighbours/i);
  assert.doesNotMatch(result.html, /Probe|Inspect saved FDB|FDB page/i);
  assert.deepEqual(result.requests.map(request => request.method), ['GET', 'GET', 'GET', 'GET', 'GET', 'GET']);
});

test('normal Management Sources UI retains approved controls and hides experimental routes', () => {
  const result = run();
  assert.ok(result.buttons.includes('Edit'));
  assert.ok(result.buttons.includes('Test'));
  assert.ok(result.buttons.includes('Delete'));
  assert.match(result.html, /Interface inventory/i);
  assert.match(result.html, /SSH trust|Trusted|ssh-ed25519|SHA256:synthetic/i);
  assert.doesNotMatch(result.html, /bridge-fdb|broadcom-arl|networkmap|wireless|neighbours/i);
  assert.equal(result.requests.some(request => request.url.includes('/probe/')), false);
  assert.equal(result.requests.some(request => request.url.includes('/collect/')), false);
});
