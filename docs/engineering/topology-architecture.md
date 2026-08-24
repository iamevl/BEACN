# BEACN topology architecture

BEACN core topology is router-agnostic and evidence-based. It describes the
hierarchy that can be supported generically; it does not require a vendor
forwarding table or a vendor-specific client format.

## Core evidence

The core relationship evaluator consumes:

- discovered devices and stable participant references;
- classified infrastructure such as Internet, gateway, router, and switch;
- explicitly configured infrastructure parents;
- trustworthy agent network evidence;
- persisted manual relationships.

The current provider set is deliberately limited to infrastructure, manual,
and conservative generic evidence. Interface Inventory is discovery metadata,
not attachment evidence, and does not place a device in the topology.

## Relationship rules

Each relationship carries its provider, reason, confidence, and transport when
transport is known. A relationship is unresolved when evidence is insufficient,
ambiguous, invalid, or cyclic. Manual relationships have the highest authority
and persist as explicit corrections.

Wired or wireless transport is shown only when supported by a manual
relationship or a trustworthy discovery/agent source. Otherwise transport is
unknown. Device names, vendor names, or absence of wireless evidence are not
physical-link proof.

The current generic rules can establish a known infrastructure hierarchy, a
single known ISP gateway to a primary router, conservative distribution-switch
relationships, and selected strong endpoint evidence. These are inferred
relationships, not exact switch-port claims.

## Optional enrichment

LLDP, SNMP, wireless-controller, Bridge FDB, and Networkmap integrations may be
added later as isolated, opt-in evidence providers. They must not be required
for the core topology and must not silently replace unresolved results.

Exact physical LAN port, VLAN, or vendor-specific attachment is optional
integration-specific enrichment. It is never a core topology requirement.

## Manual corrections and regression safety

Manual corrections remain visible, persistent, and authoritative over lower-
confidence automatic candidates. Experimental adapter results do not enter the
relationship evaluator unless a later design explicitly adds a reviewed
provider.

The canonical `topology-structure-v1` fingerprint is a regression guard for
the resolved graph and unresolved participant set. Cleanup or adapter work
must preserve the approved baseline unless a separate topology review approves
a new one.
