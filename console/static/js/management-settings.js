(() => {
  'use strict';

  const root = document.getElementById('management-sources');
  if (!root) return;

  const credentialForm = document.getElementById('management-credential-form');
  const sourceForm = document.getElementById('management-source-form');
  const secretFields = document.getElementById('management-secret-fields');
  const credentialList = document.getElementById('management-credential-list');
  const credentialEditor = document.getElementById('management-credential-editor');
  const sourceList = document.getElementById('management-source-list');
  const sourceFormTitle = document.getElementById('management-source-form-title');
  const sourceFormState = document.getElementById('management-source-form-state');
  const status = document.getElementById('management-status');
  let csrfToken = '';
  let credentials = [];
  let sources = [];
  let editingSourceId = '';
  let editingSourceSnapshot = null;
  const participantLabels = new Map();
  const candidates = new Map();
  const fdbDiagnosticMessages = Object.freeze({
    primary_nonzero_unclassified: 'Bridge FDB collection failed before fallback was applicable.',
    fallback_nonzero: 'Bridge FDB JSON mode was unsupported; fallback was attempted and failed.',
    primary_parse_failed: 'Bridge FDB JSON output could not be parsed.',
    fallback_parse_failed: 'Bridge FDB fallback output could not be parsed.',
    persistence_failed: 'Bridge FDB collection could not be saved.',
    timeout: 'Bridge FDB collection timed out.',
    output_too_large: 'Bridge FDB output exceeded its safety limit.',
    authentication_failed: 'Bridge FDB authentication failed.',
    host_identity_changed: 'Bridge FDB host identity verification failed.',
    configuration_invalid: 'Bridge FDB source configuration is invalid.',
    collection_failed: 'Bridge FDB collection failed safely.',
  });
  const fdbCompatibilityMessages = Object.freeze({
    plain_supported: 'Bridge FDB compatibility confirmed.',
    plain_output_incompatible: 'Bridge FDB is available, but its output is not compatible with BEACN.',
    plain_nonzero: 'Plain Bridge FDB compatibility could not be established.',
    probe_timeout: 'Bridge FDB compatibility check timed out.',
    probe_output_too_large: 'Bridge FDB compatibility output exceeded its safety limit.',
    authentication_failed: 'Bridge FDB authentication failed.',
    host_identity_changed: 'Bridge FDB host identity verification failed.',
    configuration_invalid: 'Bridge FDB compatibility source is not configured.',
    probe_failed: 'Bridge FDB compatibility could not be established.',
  });
  const broadcomArlCompatibilityMessages = Object.freeze({
    broadcom_arl_supported: 'Broadcom ARL compatibility confirmed.',
    broadcom_arl_output_incompatible: 'Broadcom ARL is available, but its output is not compatible with BEACN.',
    broadcom_arl_nonzero: 'Broadcom ARL command was not accepted by this device.',
    probe_timeout: 'Broadcom ARL compatibility check timed out.',
    probe_output_too_large: 'Broadcom ARL compatibility output exceeded its safety limit.',
    authentication_failed: 'Broadcom ARL authentication failed.',
    host_identity_changed: 'Broadcom ARL host identity verification failed.',
    configuration_invalid: 'Broadcom ARL compatibility source is not configured.',
    probe_failed: 'Broadcom ARL compatibility probe failed safely.',
  });
  const networkmapWiredCompatibilityMessages = Object.freeze({
    networkmap_wired_supported: 'ASUS Networkmap wired-client compatibility confirmed; no client data was saved.',
    networkmap_wired_supported_with_unknown_fields: 'ASUS Networkmap shape is recognized with unknown fields; no client data was saved.',
    sftp_unavailable: 'The ASUS device did not provide the required SFTP service.',
  });
  const networkmapArtifactMessages = Object.freeze({
    artifact_present: 'The ASUS wired-client Networkmap artifact is present.',
    artifact_absent: 'The ASUS wired-client Networkmap artifact is not present.',
    command_unavailable: 'The ASUS device could not perform the safe artifact check.',
    timeout: 'The ASUS Networkmap artifact check timed out.',
    authentication_failed: 'ASUS Networkmap artifact-check authentication failed.',
    host_identity_changed: 'ASUS Networkmap artifact-check host identity verification failed.',
    configuration_invalid: 'ASUS Networkmap artifact-check source configuration is invalid.',
    probe_failed: 'The ASUS Networkmap artifact check failed safely.',
  });
  const networkmapFileAccessMessages = Object.freeze({
    regular_file_with_read_permission: 'The ASUS Networkmap artifact is a regular file and is reported readable.',
    regular_file_not_readable: 'The ASUS Networkmap artifact is a regular file but is not reported readable.',
    not_regular_or_unavailable: 'The ASUS Networkmap artifact is not reported as a regular file.',
    command_unavailable: 'The ASUS device could not perform the safe file-access check.',
    metadata_check_failed: 'The ASUS Networkmap file-access check failed safely.',
    timeout: 'The ASUS Networkmap file-access check timed out.',
    authentication_failed: 'ASUS Networkmap file-access authentication failed.',
    host_identity_changed: 'ASUS Networkmap file-access host identity verification failed.',
    configuration_invalid: 'ASUS Networkmap file-access source configuration is invalid.',
  });
  const networkmapBoundedMessages = Object.freeze({
    networkmap_wired_supported: 'ASUS Networkmap format recognized; no client data was saved or displayed.',
    networkmap_wired_supported_with_unknown_fields: 'ASUS Networkmap format recognized with unknown fields; no client data was saved or displayed.',
    empty: 'The ASUS Networkmap artifact was empty.',
    malformed: 'The ASUS Networkmap artifact was not valid JSON.',
    unexpected_schema: 'The ASUS Networkmap artifact has an unexpected structure.',
    too_large: 'The ASUS Networkmap artifact exceeded its safety limit.',
    command_unavailable: 'The ASUS device could not perform the bounded format check.',
    read_failed: 'The ASUS Networkmap artifact could not be read safely.',
    timeout: 'The ASUS Networkmap format check timed out.',
    authentication_failed: 'ASUS Networkmap format-check authentication failed.',
    host_identity_changed: 'ASUS Networkmap host identity verification failed.',
    configuration_invalid: 'ASUS Networkmap format-check source configuration is invalid.',
    probe_failed: 'The ASUS Networkmap format check failed safely.',
  });
  const networkmapStructureMessages = Object.freeze({
    networkmap_structure_object_empty: 'ASUS Networkmap structure is an empty object; no client values, keys, or data were displayed or saved.',
    networkmap_structure_object_values_all_objects: 'ASUS Networkmap structure has object values; no client values, keys, or data were displayed or saved.',
    networkmap_structure_object_values_all_arrays: 'ASUS Networkmap structure has array values; no client values, keys, or data were displayed or saved.',
    networkmap_structure_object_values_all_other: 'ASUS Networkmap structure has non-container values; no client values, keys, or data were displayed or saved.',
    networkmap_structure_object_values_mixed: 'ASUS Networkmap structure has mixed value containers; no client values, keys, or data were displayed or saved.',
    networkmap_structure_array_empty: 'ASUS Networkmap structure is an empty array; no client values, keys, or data were displayed or saved.',
    networkmap_structure_array_items_all_objects: 'ASUS Networkmap structure has object items; no client values, keys, or data were displayed or saved.',
    networkmap_structure_array_items_all_arrays: 'ASUS Networkmap structure has array items; no client values, keys, or data were displayed or saved.',
    networkmap_structure_array_items_all_other: 'ASUS Networkmap structure has non-container items; no client values, keys, or data were displayed or saved.',
    networkmap_structure_array_items_mixed: 'ASUS Networkmap structure has mixed item containers; no client values, keys, or data were displayed or saved.',
    networkmap_structure_top_level_other: 'ASUS Networkmap has a non-container top-level JSON value; no client values, keys, or data were displayed or saved.',
    empty: 'The ASUS Networkmap artifact was empty.',
    malformed: 'The ASUS Networkmap artifact was not valid JSON.',
    too_large: 'The ASUS Networkmap artifact exceeded its safety limit.',
    command_unavailable: 'The ASUS device could not perform the structural check.',
    read_failed: 'The ASUS Networkmap structure could not be read safely.',
    timeout: 'The ASUS Networkmap structural check timed out.',
    authentication_failed: 'ASUS Networkmap structural-check authentication failed.',
    host_identity_changed: 'ASUS Networkmap structural-check host identity verification failed.',
    configuration_invalid: 'ASUS Networkmap structural-check source configuration is invalid.',
    probe_failed: 'The ASUS Networkmap structural check failed safely.',
  });

  function fdbStatusText(value) {
    if (!value) return 'No Bridge FDB collected';
    if (value.status === 'failed') {
      return fdbDiagnosticMessages[value.diagnostic] || 'Last Bridge FDB attempt failed safely.';
    }
    return `Last collection: ${value.collected_at} · ${value.item_count} entries`;
  }

  const fieldDefinitions = {
    username_password: [['username', 'Username', 'text'], ['password', 'Password', 'password']],
    ssh_private_key: [['username', 'Username', 'text'], ['private_key', 'Private key', 'textarea'], ['passphrase', 'Passphrase (optional)', 'password']],
    snmp_v2_community: [['community', 'Community', 'password']],
    snmp_v3: [['username', 'Username', 'text'], ['auth_password', 'Authentication password', 'password'], ['priv_password', 'Privacy password', 'password']],
    api_token: [['token', 'API token', 'password']],
  };

  function element(tag, text, className) {
    const value = document.createElement(tag);
    if (text !== undefined) value.textContent = text;
    if (className) value.className = className;
    return value;
  }

  async function api(path, options = {}) {
    const headers = {'Content-Type': 'application/json'};
    if (options.method && options.method !== 'GET') headers['X-CSRF-Token'] = csrfToken;
    let response;
    try {
      response = await fetch(path, {...options, headers});
    } catch (_error) {
      throw new Error('The management request could not reach the server. No saved state was confirmed.');
    }
    let body;
    try {
      body = response.status === 204 ? {ok: true} : await response.json();
    } catch (_error) {
      throw new Error('The server returned an unexpected response. No saved state was confirmed.');
    }
    if (!response.ok) throw new Error(body?.error?.message || 'Management request failed.');
    if (!body || body.ok !== true) {
      throw new Error('The server did not confirm the management request. No saved state was confirmed.');
    }
    return body;
  }

  function show(message, error = false) {
    status.textContent = message;
    status.classList.toggle('warning', error);
  }

  function renderSecretFields() {
    secretFields.replaceChildren();
    const type = credentialForm.elements.credential_type.value;
    for (const [name, labelText, kind] of fieldDefinitions[type] || []) {
      const label = element('label', labelText);
      const input = document.createElement(kind === 'textarea' ? 'textarea' : 'input');
      input.name = name;
      if (kind !== 'textarea') input.type = kind;
      input.required = name !== 'passphrase';
      input.autocomplete = 'new-password';
      label.append(input);
      secretFields.append(label);
    }
  }

  function resetCredentialForm() {
    credentialForm.reset();
    credentialForm.elements.credential_id.value = '';
    credentialForm.elements.label.disabled = false;
    credentialForm.elements.credential_type.disabled = false;
    document.getElementById('management-credential-cancel').hidden = true;
    renderSecretFields();
    credentialEditor.open = false;
  }

  function credentialSecret() {
    const result = {};
    for (const [name] of fieldDefinitions[credentialForm.elements.credential_type.value] || []) {
      const value = credentialForm.elements[name].value;
      if (value || name !== 'passphrase') result[name] = value;
    }
    return result;
  }

  function actionButton(label, action, danger = false) {
    const button = element('button', label, danger ? 'danger' : 'secondary');
    button.type = 'button';
    button.addEventListener('click', action);
    return button;
  }

  function renderCredentials() {
    credentialList.replaceChildren();
    const select = sourceForm.elements.credential_id;
    const selected = select.value;
    select.replaceChildren(new Option('None', ''));
    credentials.forEach(item => {
      select.add(new Option(`${item.label} (${item.credential_type})`, item.id));
      const card = element('div', undefined, 'management-entry management-credential-entry');
      const identity = element('div', undefined, 'management-credential-identity');
      identity.append(element('strong', item.label), element('span', item.credential_type.replaceAll('_', ' '), 'badge'));
      const actions = element('div', undefined, 'settings-actions management-entry-actions');
      actions.append(
        actionButton('Rotate', () => {
          resetCredentialForm();
          credentialForm.elements.credential_id.value = item.id;
          credentialForm.elements.label.value = item.label;
          credentialForm.elements.credential_type.value = item.credential_type;
          credentialForm.elements.label.disabled = true;
          credentialForm.elements.credential_type.disabled = true;
          document.getElementById('management-credential-cancel').hidden = false;
          renderSecretFields();
          credentialEditor.open = true;
          credentialForm.scrollIntoView({behavior: 'smooth'});
        }),
        actionButton('Delete', async () => {
          if (!window.confirm(`Delete credential “${item.label}”?`)) return;
          try {
            await api(`/api/management/credentials/${item.id}`, {method: 'DELETE'});
            await refresh();
          } catch (error) { show(error.message, true); }
        }, true),
      );
      card.append(identity, actions);
      credentialList.append(card);
    });
    select.value = credentials.some(item => item.id === selected) ? selected : '';
  }

  function sourcePayload() {
    const [participant_kind, participant_id] = sourceForm.elements.participant.value.split(':', 2);
    const portValue = sourceForm.elements.management_port.value;
    const capabilities = {};
    sourceForm.querySelectorAll('input[name="capability"]').forEach(input => {
      capabilities[input.value] = input.checked;
    });
    return {
      participant_kind,
      participant_id,
      adapter_type: sourceForm.elements.adapter_type.value,
      management_address: sourceForm.elements.management_address.value,
      management_port: portValue ? Number(portValue) : null,
      enabled: sourceForm.elements.enabled.checked,
      credential_id: sourceForm.elements.credential_id.value || null,
      connection_timeout_seconds: Number(sourceForm.elements.connection_timeout_seconds.value),
      capabilities,
    };
  }

  function resetSourceForm() {
    sourceForm.reset();
    editingSourceId = '';
    editingSourceSnapshot = null;
    sourceForm.elements.source_id.value = '';
    sourceForm.elements.participant.disabled = false;
    sourceForm.elements.adapter_type.disabled = false;
    sourceForm.elements.connection_timeout_seconds.value = '5';
    document.getElementById('management-source-cancel').hidden = true;
    sourceFormTitle.textContent = 'New source configuration';
    sourceFormState.textContent = 'New';
    sourceFormState.classList.remove('management-form-state-editing');
  }

  function populateSourceForm(item) {
    sourceForm.elements.source_id.value = item.id;
    sourceForm.elements.participant.value = `${item.participant_kind}:${item.participant_id}`;
    sourceForm.elements.adapter_type.value = item.adapter_type;
    sourceForm.elements.management_address.value = item.management_address;
    sourceForm.elements.management_port.value = item.management_port ?? '';
    sourceForm.elements.enabled.checked = Boolean(item.enabled);
    sourceForm.elements.credential_id.value = item.credential_id || '';
    sourceForm.elements.connection_timeout_seconds.value = item.connection_timeout_seconds;
    sourceForm.querySelectorAll('input[name="capability"]').forEach(input => {
      input.checked = Boolean(item.capabilities?.[input.value]);
    });
  }

  function editSource(item, participant) {
    resetSourceForm();
    editingSourceId = item.id;
    editingSourceSnapshot = item;
    populateSourceForm(item);
    sourceForm.elements.participant.disabled = true;
    sourceForm.elements.adapter_type.disabled = true;
    document.getElementById('management-source-cancel').hidden = false;
    sourceFormTitle.textContent = `Editing ${participant}`;
    sourceFormState.textContent = 'Editing persisted source';
    sourceFormState.classList.add('management-form-state-editing');
    sourceForm.scrollIntoView({behavior: 'smooth'});

    // Browsers and password managers may restore form controls after a click.
    // Reassert the persisted snapshot once, before an administrator can edit it.
    requestAnimationFrame(() => {
      if (editingSourceId === item.id && editingSourceSnapshot === item) {
        populateSourceForm(item);
      }
    });
  }

  function sourceEndpoint(item) {
    return `${item.management_address}:${item.management_port || (item.adapter_type === 'ssh' ? 22 : 161)}`;
  }

  function candidateIsCurrent(item, pending) {
    return Boolean(
      pending
      && pending.sourceId === item.id
      && pending.endpoint === sourceEndpoint(item)
    );
  }

  function invalidateCandidate(sourceId) {
    candidates.delete(sourceId);
  }

  function renderInterfaceResults(container, interfaces) {
    container.replaceChildren();
    if (!interfaces.length) {
      container.append(element('p', 'No interfaces were returned.', 'muted'));
      return;
    }
    interfaces.forEach(item => {
      const row = element('div', undefined, 'management-interface-row');
      const identity = element('div', undefined, 'management-interface-identity');
      identity.append(
        element('strong', item.interface_name),
        element('span', item.interface_kind || 'unknown type', 'badge'),
      );
      const metadata = element('small', [
        item.interface_index != null ? `Index ${item.interface_index}` : null,
        item.operational_state ? `Operational ${item.operational_state}` : null,
        item.admin_state ? `Administrative ${item.admin_state}` : null,
        item.mtu != null ? `MTU ${item.mtu}` : null,
        item.mac_address || null,
      ].filter(Boolean).join(' · '));
      row.append(identity, metadata);
      if (item.addresses?.length) {
        row.append(element('code', item.addresses.join(' · '), 'management-interface-addresses'));
      }
      container.append(row);
    });
  }

  function renderFDBRows(container, entries) {
    if (!entries.length) {
      container.append(element('p', 'No saved Bridge FDB entries.', 'muted'));
      return;
    }
    entries.forEach(item => {
      const row = element('div', undefined, 'management-fdb-row');
      const identity = element('div', undefined, 'management-fdb-identity');
      identity.append(
        element('code', item.mac_address),
        element('span', item.entry_class || 'unknown', 'badge'),
      );
      const location = [
        item.interface_name ? `Interface ${item.interface_name}` : null,
        item.bridge_identifier ? `Bridge ${item.bridge_identifier}` : null,
        item.port_identifier ? `Port ${item.port_identifier}` : null,
        item.vlan_id != null ? `VLAN ${item.vlan_id}` : null,
      ].filter(Boolean);
      const flags = [
        item.is_local ? 'local' : null,
        item.is_self ? 'self' : null,
        item.is_router ? 'router' : null,
        item.is_offloaded ? 'offloaded' : null,
        item.is_external_learn ? 'external learn' : null,
      ].filter(Boolean);
      row.append(identity);
      if (location.length) row.append(element('small', location.join(' · ')));
      if (flags.length) row.append(element('small', `Flags: ${flags.join(', ')}`));
      if (item.interface_inventory_id) {
        row.append(element('small', `Interface inventory link: ${item.interface_inventory_id}`));
      }
      if (item.observed_at) row.append(element('small', `Observed: ${item.observed_at}`));
      container.append(row);
    });
  }

  function fdbSummaryText(body) {
    const summary = body.summary || {};
    const statusTime = body.status?.collected_at
      ? ` · ${body.status.status} ${body.status.collected_at}`
      : '';
    return [
      `${summary.total_entries || 0} entries`,
      `${summary.unique_mac_count || 0} unique MACs`,
      `${summary.interface_count || 0} interfaces`,
      `${summary.port_count || 0} ports`,
      `${summary.vlan_count || 0} VLANs`,
      `dynamic ${summary.entry_classes?.dynamic || 0}`,
      `static ${summary.entry_classes?.static || 0}`,
      `permanent ${summary.entry_classes?.permanent || 0}`,
      `unknown ${summary.entry_classes?.unknown || 0}`,
      `local ${summary.local_count || 0}${statusTime}`,
    ].join(' · ');
  }

  function renderSources() {
    sourceList.replaceChildren();
    sources.forEach(item => {
      if (item.ssh_trusted) invalidateCandidate(item.id);
      const card = element('article', undefined, 'management-entry management-source-entry');
      const participant = participantLabels.get(`${item.participant_kind}:${item.participant_id}`)
        || `${item.participant_kind} · ${item.participant_id}`;
      const credential = item.credential
        ? `${item.credential.label} (${item.credential.credential_type})`
        : 'None';
      const header = element('div', undefined, 'management-source-header');
      const heading = element('div', undefined, 'management-source-heading');
      heading.append(
        element('strong', participant, 'management-source-name'),
        element('code', sourceEndpoint(item), 'management-endpoint'),
      );
      const badges = element('div', undefined, 'management-source-badges');
      badges.append(
        element('span', item.adapter_type.toUpperCase(), 'badge'),
        element('span', item.enabled ? 'Enabled' : 'Disabled', `badge management-state-badge ${item.enabled ? 'management-state-enabled' : ''}`),
      );
      header.append(heading, badges);

      const details = element('dl', undefined, 'management-source-details');
      const detail = (label, value) => {
        const group = element('div');
        group.append(element('dt', label), element('dd', value));
        details.append(group);
      };
      detail('Persisted endpoint', sourceEndpoint(item));
      detail('Credential', credential);
      detail('Timeout', `${item.connection_timeout_seconds} seconds`);
      detail('Explicit management actions', item.enabled ? 'Enabled' : 'Disabled');
      card.append(header, details);

      if (item.adapter_type === 'ssh') {
        const trustPanel = element('div', undefined, `management-trust-state ${item.ssh_trusted ? 'management-trust-state-trusted' : ''}`);
        const trustHeader = element('div', undefined, 'management-trust-heading');
        trustHeader.append(
          element('strong', item.ssh_trusted ? 'Trusted SSH identity' : 'SSH identity not trusted'),
          element('span', item.ssh_trusted ? 'Trusted' : 'Not trusted', 'badge'),
        );
        trustPanel.append(trustHeader);
        if (item.ssh_trusted) {
          const trustMetadata = element('div', undefined, 'management-trust-metadata');
          trustMetadata.append(
            element('span', `Algorithm: ${item.ssh_host_key_algorithm}`),
            element('span', item.ssh_host_key_trusted_at ? `Trusted: ${item.ssh_host_key_trusted_at}` : ''),
          );
          const fingerprint = element('div', undefined, 'management-fingerprint-row');
          fingerprint.append(
            element('span', 'SHA256 fingerprint'),
            element('code', item.ssh_host_key_fingerprint, 'management-fingerprint'),
          );
          trustPanel.append(trustMetadata, fingerprint);
        }
        card.append(trustPanel);
      }
      const interfaceEnabled = Boolean(item.capabilities.interface_inventory);
      const capabilityPanel = element('div', undefined, 'management-capability-state');
      capabilityPanel.dataset.capability = 'interface_inventory';
      capabilityPanel.append(
        element('strong', 'Interface inventory'),
        element('span', interfaceEnabled ? 'Enabled' : 'Disabled', 'badge'),
      );
      if (interfaceEnabled) {
        const inventory = element('details', undefined, 'management-inventory-panel');
        const summary = element(
          'summary',
          item.interface_inventory
            ? `Last collection: ${item.interface_inventory.collected_at} · ${item.interface_inventory.item_count} interfaces`
            : 'No interface inventory collected',
        );
        const inventoryActions = element('div', undefined, 'settings-actions management-entry-actions');
        const inventoryResult = element('div', undefined, 'management-interface-results');
        inventoryActions.append(
          actionButton('Collect interface inventory', async () => {
            inventoryResult.textContent = 'Collecting…';
            try {
              const body = await api(`/api/management/sources/${item.id}/collect/interface-inventory`, {
                method: 'POST', body: '{}',
              });
              summary.textContent = `${body.result.message} · ${body.result.count} interfaces · ${body.result.collected_at}`;
              renderInterfaceResults(inventoryResult, body.result.interfaces);
            } catch (error) { inventoryResult.textContent = error.message; }
          }),
          actionButton('Inspect saved inventory', async () => {
            inventoryResult.textContent = 'Loading…';
            try {
              const body = await api(`/api/management/sources/${item.id}/interface-inventory`);
              renderInterfaceResults(inventoryResult, body.interfaces);
            } catch (error) { inventoryResult.textContent = error.message; }
          }),
        );
        inventory.append(summary, inventoryActions, inventoryResult);
        capabilityPanel.append(inventory);
      }
      card.append(capabilityPanel);

      const fdbEnabled = Boolean(item.capabilities.bridge_fdb);
      const fdbCapability = element('div', undefined, 'management-capability-state');
      fdbCapability.dataset.capability = 'bridge_fdb';
      fdbCapability.append(
        element('strong', 'Bridge FDB'),
        element('span', fdbEnabled ? 'Enabled' : 'Disabled', 'badge'),
      );
      if (fdbEnabled) {
        const fdbPanel = element('details', undefined, 'management-inventory-panel management-fdb-panel');
        const fdbSummary = element(
          'summary',
          fdbStatusText(item.bridge_fdb),
        );
        const fdbActions = element('div', undefined, 'settings-actions management-entry-actions');
        const fdbResult = element('div', undefined, 'management-fdb-results');
        let loadingFDB = false;
        let probingFDB = false;

        const loadFDB = async (offset = 0, message = '') => {
          const body = await api(`/api/management/sources/${item.id}/bridge-fdb?limit=100&offset=${offset}`);
          fdbResult.replaceChildren();
          if (message) fdbResult.append(element('p', message, 'management-fdb-message'));
          fdbResult.append(element('small', fdbSummaryText(body), 'management-fdb-summary'));
          const rows = element('div', undefined, 'management-fdb-rows');
          renderFDBRows(rows, body.entries || []);
          fdbResult.append(rows);
          const page = body.pagination || {};
          if ((page.total || 0) > (page.limit || 100)) {
            const pagination = element('div', undefined, 'settings-actions management-entry-actions management-fdb-pagination');
            const previous = actionButton('Previous FDB page', () => loadFDB(Math.max(0, offset - page.limit)));
            const next = actionButton('Next FDB page', () => loadFDB(offset + page.limit));
            previous.disabled = offset <= 0;
            next.disabled = offset + page.returned >= page.total;
            pagination.append(previous, next);
            fdbResult.append(pagination);
          }
          fdbSummary.textContent = fdbStatusText(body.status);
          return body;
        };

        const collectFDB = actionButton('Collect Bridge FDB', async () => {
          if (loadingFDB) return;
          loadingFDB = true;
          collectFDB.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Collecting Bridge FDB…';
          try {
            const body = await api(`/api/management/sources/${item.id}/collect/bridge-fdb`, {
              method: 'POST', body: '{}',
            });
            await loadFDB(0, `${body.result.message} ${body.result.total_entries} entries.`);
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            loadingFDB = false;
            collectFDB.disabled = false;
          }
        });
        const inspectFDB = actionButton('Inspect saved FDB', async () => {
          fdbPanel.open = true;
          fdbResult.textContent = 'Loading saved Bridge FDB…';
          try {
            await loadFDB();
          } catch (error) {
            fdbResult.textContent = error.message;
          }
        });
        const probeFDB = actionButton('Probe Bridge FDB compatibility', async () => {
          if (probingFDB) return;
          probingFDB = true;
          probeFDB.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking Bridge FDB compatibility…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/bridge-fdb-compatibility`,
              {method: 'POST', body: '{}'},
            );
            fdbResult.textContent = fdbCompatibilityMessages[body.result.diagnostic]
              || 'Bridge FDB compatibility could not be established.';
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            probeFDB.disabled = false;
          }
        });
        const probeBroadcomARL = actionButton('Probe Broadcom ARL compatibility', async () => {
          if (probingFDB) return;
          probingFDB = true;
          probeBroadcomARL.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking Broadcom ARL compatibility…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/broadcom-arl-compatibility`,
              {method: 'POST', body: '{}'},
            );
            fdbResult.textContent = broadcomArlCompatibilityMessages[body.result.diagnostic]
              || 'Broadcom ARL compatibility could not be established.';
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            probeBroadcomARL.disabled = false;
          }
        });
        const probeASUSNetworkmap = actionButton('Probe ASUS Networkmap compatibility', async () => {
          if (probingFDB) return;
          probingFDB = true;
          probeASUSNetworkmap.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking ASUS Networkmap compatibility…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/asus-networkmap-wired`,
              {method: 'POST', body: '{}'},
            );
            const result = body.result || {};
            const fields = Array.isArray(result.approved_fields) && result.approved_fields.length
              ? ` Approved fields: ${result.approved_fields.join(', ')}.`
              : '';
            const unknown = result.unknown_fields ? ' Unknown fields were present but not disclosed.' : '';
            fdbResult.textContent = `${networkmapWiredCompatibilityMessages[result.diagnostic] || result.message || 'ASUS Networkmap compatibility could not be established.'}${fields}${unknown}`;
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            probeASUSNetworkmap.disabled = false;
          }
        });
        const checkASUSNetworkmapArtifact = actionButton('Check ASUS Networkmap artifact', async () => {
          if (probingFDB) return;
          probingFDB = true;
          checkASUSNetworkmapArtifact.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking ASUS Networkmap artifact…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/asus-networkmap-artifact`,
              {method: 'POST', body: '{}'},
            );
            const result = body.result || {};
            fdbResult.textContent = networkmapArtifactMessages[result.diagnostic]
              || 'The ASUS Networkmap artifact check failed safely.';
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            checkASUSNetworkmapArtifact.disabled = false;
          }
        });
        const checkASUSNetworkmapFileAccess = actionButton('Check ASUS Networkmap file access', async () => {
          if (probingFDB) return;
          probingFDB = true;
          checkASUSNetworkmapFileAccess.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking ASUS Networkmap file access…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/asus-networkmap-file-access`,
              {method: 'POST', body: '{}'},
            );
            const result = body.result || {};
            fdbResult.textContent = networkmapFileAccessMessages[result.diagnostic]
              || 'The ASUS Networkmap file-access check failed safely.';
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            checkASUSNetworkmapFileAccess.disabled = false;
          }
        });
        const probeASUSNetworkmapBounded = actionButton('Check ASUS Networkmap format', async () => {
          if (probingFDB) return;
          probingFDB = true;
          probeASUSNetworkmapBounded.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking ASUS Networkmap format…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/asus-networkmap-wired-bounded`,
              {method: 'POST', body: '{}'},
            );
            const result = body.result || {};
            const fields = Array.isArray(result.approved_fields) && result.approved_fields.length
              ? ` Approved fields: ${result.approved_fields.join(', ')}.`
              : '';
            const unknown = result.unknown_fields ? ' Unknown fields were present but not disclosed.' : '';
            fdbResult.textContent = `${networkmapBoundedMessages[result.diagnostic] || 'The ASUS Networkmap format check failed safely.'}${fields}${unknown}`;
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            probeASUSNetworkmapBounded.disabled = false;
          }
        });
        const probeASUSNetworkmapStructure = actionButton('Check ASUS Networkmap structure', async () => {
          if (probingFDB) return;
          probingFDB = true;
          probeASUSNetworkmapStructure.disabled = true;
          fdbPanel.open = true;
          fdbResult.textContent = 'Checking ASUS Networkmap structure…';
          try {
            const body = await api(
              `/api/management/sources/${item.id}/probe/asus-networkmap-wired-structure`,
              {method: 'POST', body: '{}'},
            );
            const result = body.result || {};
            fdbResult.textContent = networkmapStructureMessages[result.diagnostic]
              || 'The ASUS Networkmap structural check failed safely.';
          } catch (error) {
            fdbResult.textContent = error.message;
          } finally {
            probingFDB = false;
            probeASUSNetworkmapStructure.disabled = false;
          }
        });
        fdbActions.append(
          collectFDB,
          inspectFDB,
          probeFDB,
          probeBroadcomARL,
          probeASUSNetworkmap,
          checkASUSNetworkmapArtifact,
          checkASUSNetworkmapFileAccess,
          probeASUSNetworkmapBounded,
          probeASUSNetworkmapStructure,
        );
        fdbCapability.append(element(
          'small',
          'Checks whether this device supports BEACN’s safe plain Bridge FDB format. No FDB data is saved.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks whether this Broadcom-based device exposes a safe hardware forwarding table for BEACN. No FDB data is saved.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks whether this ASUS/Merlin device exposes BEACN’s safe wired-client Networkmap format. No client data is saved; physical LAN-port attribution is not implied.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks only whether the ASUS wired-client Networkmap artifact exists. No client data is read or saved.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks only whether the ASUS Networkmap artifact is a regular file and is reported readable. No client data is read or saved.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks whether BEACN can safely read and recognize the ASUS wired-client Networkmap format. Client data is not saved or displayed; physical LAN-port attribution is not implied.',
          'muted',
        ));
        fdbCapability.append(element(
          'small',
          'Checks only the top-level JSON container structure and immediate child container types. No client values, keys, or data are displayed or saved; physical LAN-port attribution is not implied.',
          'muted',
        ));
        fdbPanel.append(fdbSummary, fdbActions, fdbResult);
        fdbCapability.append(fdbPanel);
      }
      // Bridge FDB and compatibility controls remain engineering-only. They
      // are intentionally not appended to the normal product source card.

      for (const [capability, label] of [
        ['wireless_associations', 'Wireless associations'],
        ['neighbours', 'Neighbours'],
      ]) {
        const panel = element('div', undefined, 'management-capability-state');
        panel.dataset.capability = capability;
        panel.append(
          element('strong', label),
          element('span', item.capabilities[capability] ? 'Enabled' : 'Disabled', 'badge'),
        );
      }
      const result = element('div', undefined, 'management-result');
      const actions = element('div', undefined, 'settings-actions management-entry-actions');
      const review = element('section', undefined, 'management-trust-review');
      review.hidden = true;
      const reviewTitle = element('strong', 'Review SSH host identity');
      const reviewExplanation = element(
        'span',
        'The SSH server presented this host identity. Verify it belongs to the intended device before trusting it.',
      );
      const reviewSource = element('span', undefined, 'management-review-source');
      const reviewAlgorithm = element('code', undefined, 'management-review-algorithm');
      const reviewFingerprint = element('code', undefined, 'management-fingerprint management-review-fingerprint');
      const reviewActions = element('div', undefined, 'settings-actions management-entry-actions');

      const dismiss = actionButton('Cancel / Dismiss', () => {
        invalidateCandidate(item.id);
        review.hidden = true;
      });

      const trust = actionButton('Trust this identity', async () => {
        const pending = candidates.get(item.id);
        const current = sources.find(source => source.id === item.id);
        if (!current || !candidateIsCurrent(current, pending)) {
          invalidateCandidate(item.id);
          review.hidden = true;
          show('The SSH identity candidate is stale. Test the current endpoint again before trusting.', true);
          return;
        }
        if (!window.confirm(`Trust ${pending.identity.algorithm} ${pending.identity.fingerprint} for ${pending.endpoint}?`)) return;
        try {
          await api(`/api/management/sources/${item.id}/trust`, {
            method: 'POST', body: JSON.stringify(pending.identity),
          });
          invalidateCandidate(item.id);
          review.hidden = true;
          await refresh();
        } catch (error) { show(error.message, true); }
      });
      reviewActions.append(trust, dismiss);
      review.append(
        reviewTitle,
        reviewExplanation,
        reviewSource,
        reviewAlgorithm,
        reviewFingerprint,
        reviewActions,
      );

      actions.append(
        actionButton('Edit', () => {
          invalidateCandidate(item.id);
          review.hidden = true;
          editSource(item, participant);
        }),
        actionButton('Test', async () => {
          result.textContent = 'Testing…';
          try {
            const body = await api(`/api/management/sources/${item.id}/test`, {method: 'POST', body: '{}'});
            result.textContent = body.result.message;
            if (
              !item.ssh_trusted
              && body.result.category === 'host_identity_untrusted'
              && body.result.candidate
            ) {
              const pending = {
                sourceId: item.id,
                endpoint: sourceEndpoint(item),
                identity: body.result.candidate,
              };
              candidates.set(item.id, pending);
              reviewSource.textContent = `${participant} · ${pending.endpoint}`;
              reviewAlgorithm.textContent = `Algorithm: ${pending.identity.algorithm}`;
              reviewFingerprint.textContent = `Fingerprint: ${pending.identity.fingerprint}`;
              review.hidden = false;
            } else {
              invalidateCandidate(item.id);
              review.hidden = true;
              if (body.result.category === 'host_identity_changed') {
                result.textContent = 'Security warning: the SSH host identity changed. No trust change was made.';
              }
            }
          } catch (error) { result.textContent = error.message; }
        }),
      );
      actions.append(
        actionButton('Delete', async () => {
          if (!window.confirm('Delete this management source?')) return;
          try {
            await api(`/api/management/sources/${item.id}`, {method: 'DELETE'});
            await refresh();
          } catch (error) { show(error.message, true); }
        }, true),
      );
      card.append(actions, result, review);
      sourceList.append(card);
    });
  }

  async function loadParticipants() {
    const [deviceResponse, infrastructureResponse] = await Promise.all([
      fetch('/api/devices').then(value => value.json()),
      fetch('/api/infrastructure').then(value => value.json()),
    ]);
    const select = sourceForm.elements.participant;
    select.replaceChildren();
    (deviceResponse.devices || []).forEach(item => {
      const label = `Device · ${item.display_name || item.hostname || item.ip}`;
      participantLabels.set(`device:${item.id}`, label);
      select.add(new Option(label, `device:${item.id}`));
    });
    (infrastructureResponse.infrastructure || []).forEach(item => {
      const label = `Infrastructure · ${item.name}`;
      participantLabels.set(`infrastructure_object:${item.id}`, label);
      select.add(new Option(label, `infrastructure_object:${item.id}`));
    });
  }

  async function refresh() {
    const [statusBody, credentialBody, sourceBody] = await Promise.all([
      api('/api/management/status'),
      api('/api/management/credentials'),
      api('/api/management/sources'),
    ]);
    credentials = credentialBody.credentials;
    sources = sourceBody.sources;
    show(statusBody.encryption_available
      ? 'Credential encryption is available.'
      : 'Credential encryption is locked. Provision the root-key file before creating credentials.',
      !statusBody.encryption_available);
    renderCredentials();
    renderSources();
  }

  credentialForm.elements.credential_type.addEventListener('change', renderSecretFields);
  credentialForm.addEventListener('submit', async event => {
    event.preventDefault();
    const id = credentialForm.elements.credential_id.value;
    const secret = credentialSecret();
    try {
      if (id) {
        await api(`/api/management/credentials/${id}`, {method: 'PUT', body: JSON.stringify({secret})});
      } else {
        await api('/api/management/credentials', {
          method: 'POST',
          body: JSON.stringify({
            credential_type: credentialForm.elements.credential_type.value,
            label: credentialForm.elements.label.value,
            secret,
          }),
        });
      }
      resetCredentialForm();
      await refresh();
    } catch (error) { show(error.message, true); }
  });
  sourceForm.addEventListener('submit', async event => {
    event.preventDefault();
    const id = editingSourceId || sourceForm.elements.source_id.value;
    const payload = sourcePayload();
    show(id ? 'Saving persisted source…' : 'Creating management source…');
    try {
      let saved;
      if (id) {
        invalidateCandidate(id);
        delete payload.participant_kind;
        delete payload.participant_id;
        delete payload.adapter_type;
        const body = await api(`/api/management/sources/${id}`, {method: 'PATCH', body: JSON.stringify(payload)});
        saved = body.source;
        if (!saved || saved.id !== id) {
          throw new Error('The server did not confirm the persisted source identity.');
        }
      } else {
        saved = (await api('/api/management/sources', {
          method: 'POST', body: JSON.stringify(payload),
        })).source;
      }
      await refresh();
      resetSourceForm();
      show(id ? 'Source saved and refreshed from persisted state.' : 'Source created and refreshed from persisted state.');
    } catch (error) { show(error.message, true); }
  });
  sourceForm.addEventListener('invalid', event => {
    const label = event.target.closest('label')?.textContent?.trim() || event.target.name || 'Source field';
    show(`${label} is invalid or incomplete. The source was not saved.`, true);
  }, true);
  document.getElementById('management-credential-cancel').addEventListener('click', resetCredentialForm);
  document.getElementById('management-source-cancel').addEventListener('click', resetSourceForm);

  (async () => {
    try {
      csrfToken = (await api('/api/management/csrf')).csrf_token;
      await loadParticipants();
      renderSecretFields();
      await refresh();
    } catch (error) { show(error.message, true); }
  })();
})();
