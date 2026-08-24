# Bridge FDB foundation contract

Status: deferred experimental integration. Bridge FDB and Broadcom ARL support
is retained for future adapter development. It is not exposed by the normal
Management Sources UI and is not a requirement for core topology. FDB evidence
must not be treated as physical port attribution or automatically consumed by
the generic relationship providers.

R2D.4B.1 stores Bridge Forwarding Database entries as management metadata. It
does not create observations, relationship candidates, relationships, or
topology authority. No collector, network operation, API route, or UI action is
part of this phase.

## Normalized identity

Each row belongs to one management source. Its canonical identity is a compact
JSON array containing, in order: normalized MAC address, bridge identifier,
VLAN ID, interface name, port identifier, numeric port number, local flag, and
self flag. JSON `null` represents every missing nullable component. The unique
database key is `(source_id, canonical_identity)`; MAC alone is never unique.

Learning state (`dynamic`, `static`, `permanent`, or `unknown`) and the router,
offload, and external-learn flags are mutable attributes. Their changes update
the stable logical row rather than creating another identity. Multicast and
broadcast classification is derived from normalized MAC bits. Locally
administered addresses are valid and carry no inferred identity or ownership.

## Parser boundary

The transport-free parsers accept only bounded synthetic iproute2 JSON or
plain-text forms. Input is limited to 256 KiB and a maximum of 4,096 parsed
entries. Location components use a 64-character safe grammar. VLAN IDs are
nullable and, when present, must be 1 through 4094. Missing VLAN is not VLAN 0.
Unknown entry state maps to `unknown`; unknown keys, flags, or plain tokens fail
closed. Parser errors expose only a stable category and never include input.
Duplicate canonical entries merge deterministically; distinct VLANs and
locations remain distinct.

## Snapshot and interface semantics

A successful complete snapshot atomically upserts entries, retains IDs for
unchanged canonical identities, updates mutable fields, and removes stale rows.
An empty success removes all rows for that source. Parse and transaction
failures cannot partially replace the last successful snapshot. Failure status
stores only a bounded category and does not delete snapshot rows.

Interface linkage is optional. Persistence resolves an exact interface name
only against inventory from the same management source. The normalized name is
retained independently, unknown names remain valid with a null link, and
deleting linked interface inventory sets the link to null. Names never imply
physical status, bridge membership, direction, attachment scope, or parentage.

## Controlled collection boundary

R2D.4B.2 adds one explicit administrator operation. The primary fixed SSH
operation is `bridge -j fdb show`. The only fallback is the fixed
`bridge fdb show` operation, and it runs solely when bounded stderr matches a
reviewed unsupported-JSON/unsupported-`-j` classification. Empty JSON success,
timeouts, output overflow, permission denial, authentication or trust failure,
malformed output, and generic failures never trigger fallback. Neither API
accepts command text or operational parameters.

The classifier remains deliberately narrow. It recognizes only bounded,
case-insensitive categories equivalent to: an unknown, unrecognized, or invalid
`-j` option; a `-j` option explicitly reported as unsupported; or JSON output
explicitly reported as unsupported. Any text containing `permission denied` is
excluded even if another phrase resembles a recognized category. No matched
text or other remote output is retained.

## Sanitized execution diagnostics

Bridge FDB failures persist one latest, capability-specific diagnostic from a
closed enum. Command-path outcomes distinguish a primary nonzero result for
which fallback was not applicable from a fallback nonzero result. Parse
failures distinguish primary JSON parsing from fallback plain parsing.
Persistence, timeout, output-bound, authentication, identity, configuration,
and generic collection failures retain separate content-free values. Successful
API results distinguish primary and fallback success, while successful status
continues to clear the failure field.

Diagnostics contain only BEACN control-flow state. They never contain command
text, executable paths, arguments, endpoints, credentials, environment values,
stdout, stderr, exit output, remote payload, exception text, or hashes/snippets
derived from remote content. The existing `management_collection_status`
latest-status row is reused; no schema migration or attempt-history ledger is
introduced. Interface Inventory status behavior is unchanged.

Collection writes remain capability-specific and explicit. POST requires an
empty JSON object, administrator authentication, CSRF, an eligible enabled
source, the enabled `bridge_fdb` capability, a supported SSH credential and
cipher, persisted host trust, and a capability-scoped rate-limit allowance.
The limiter key is administrator, source, and capability; connectivity callers
retain their original administrator/source key. GET is passive and returns a
bounded page of normalized rows plus sanitized status and summary metadata.

## Plain compatibility probe

The compatibility probe is distinct from collection. It runs only after an
authenticated administrator explicitly presses **Probe Bridge FDB
compatibility** for an eligible SSH source with `bridge_fdb` enabled. Saving or
enabling a source, startup, discovery, telemetry, failed collection, and other
background work never invoke it.

The source-scoped API accepts only an empty JSON object, requires the existing
CSRF, credential, cipher, trusted-host and authenticated-identity gates, and is
rate limited under the separate `bridge_fdb_compatibility` scope. Its sole
fixed semantic operation is `bridge fdb show`. It accepts no browser-provided
command, executable, arguments, interface, bridge, flags, shell text, or remote
options. It has no retry or fallback and reuses the collector's source timeout
and combined 256 KiB in-memory output bound.

On a zero exit, stdout is checked with the same strict plain FDB parser used by
collection; bounded stdout and stderr are then discarded. The closed results
are `plain_supported`, `plain_output_incompatible`, `plain_nonzero`,
`probe_timeout`, `probe_output_too_large`, `authentication_failed`,
`host_identity_changed`, `configuration_invalid`, and `probe_failed`. Remote
content, command text, exit output, endpoints, and credentials never enter a
result or browser message.

The result is returned only to the initiating administrator. The probe writes
no collection status or history, FDB snapshot or row, observation, source or
capability state, relationship evidence, unresolved placement, or topology
input. Probe success is evidence for a later reviewed design decision; it does
not change collection branching. Collection continues to attempt JSON first
and permits its one plain fallback only when the unchanged narrow classifier
matches.

## Broadcom HND ARL compatibility probe

The Broadcom probe is a second, platform-specific compatibility action; it is
not an FDB collector and is never selected automatically. An authenticated
administrator must explicitly press **Probe Broadcom ARL compatibility** on an
eligible SSH source with `bridge_fdb` enabled. Its source-scoped POST accepts
only an empty JSON object at
`/api/management/sources/<source_uuid>/probe/broadcom-arl-compatibility` and
reuses the existing administrator, CSRF, credential, cipher,
trusted-host, authenticated-identity, timeout, bounded-output, and cleanup
gates. It has the distinct `broadcom_arl_compatibility` limiter scope.

The only remote SSH exec request is the fixed executable `/bin/ethswctl` with
the fixed arguments `-c` and `arldump`. No caller can provide an executable,
argument, unit, interface, shell text, or option. There is no shell syntax,
PTY, sudo, retry, fallback, alternate operation, or collection transition.

On exit zero, a strict validator accepts only the documented optional switch
header and paired `MAC`/`VLAN ID` plus 16-bit
`Valid`/`Static`/`Age`/`Priority`/`Port-or-port-map` records. Empty, unknown,
invalid, oversized, or malformed grammar fails closed. Parsed values are not
retained or returned. The closed results are `broadcom_arl_supported`,
`broadcom_arl_output_incompatible`, `broadcom_arl_nonzero`, `probe_timeout`,
`probe_output_too_large`, `authentication_failed`, `host_identity_changed`,
`configuration_invalid`, and `probe_failed`.

Remote stdout and stderr exist only in bounded memory and are discarded. The
probe writes no status/history, FDB data, inventory, source configuration,
credential/trust state, observation, relationship evidence, unresolved
placement, or topology input. A successful result informs a separately
reviewed future platform-specific collector design; it does not change the
generic JSON-first Bridge FDB collector or its narrow single-fallback rule.
