# Topology structural fingerprint

The topology structural fingerprint is an engineering safety check. It detects
changes to BEACN's resolved relationship graph or unresolved device set without
including mutable presentation and operational metadata.

## Canonical schema

The only accepted schema is `topology-structure-v1`. The schema identifier is
part of the hashed payload. Each resolved relationship is normalized as:

```json
["child_ref", "parent_ref", "transport", "provider", "reason"]
```

Relationship tuples are sorted by all five fields. Unresolved participants are
normalized as `device:<address>` references and sorted lexically. The payload is:

```json
{
  "relationships": [],
  "schema": "topology-structure-v1",
  "unresolved": []
}
```

It is serialized as compact JSON with sorted object keys, encoded as UTF-8, and
hashed with SHA-256.

The fingerprint excludes confidence, evidence, diagnostics, names, display
labels, timestamps, online state, generated IDs, database row order, interface
or attachment inventory, FDB data, and other mutable presentation metadata.
Participant UUIDs appear only when they are intrinsic to an existing canonical
participant reference, such as an `infra:<uuid>` reference.

## Invocation

From the repository root, run:

```console
scripts/topology-structural-fingerprint
```

The command opens `data/beacn.db` read-only, evaluates the same infrastructure,
manual, and generic relationship providers as the application, and prints the
schema, fingerprint, relationship count, unresolved count, and diagnostic
count. A different database can be checked with `--database PATH`.

Do not reconstruct or hash relationship JSON manually. Call
`topology_structure_fingerprint()` from
`beacn.relationships.fingerprint`, or use the command above. Positional arrays,
named objects, and other JSON shapes have different byte representations even
when they appear semantically equivalent.

## Version-one baseline and legacy evidence

Adding the schema identifier intentionally changes the established digest:

- Legacy positional procedure: `9c42cc9e62ef262eadb2647c9e18eaa336831616db608dccdad03592f6031661`
- `topology-structure-v1`: `819e3517b91166c842d2c4f94575e0bc0ba5d9f7469b532b26a802e217639d9f`

The legacy digest remains regression evidence only. It must not be reported as
a `topology-structure-v1` fingerprint.

## 17 August 2026 validation incident

An unchanged topology was serialized with named relationship objects instead
of the legacy positional relationship arrays. That noncanonical representation
produced
`1a38dfb514cd855fa0d4fc4c38aac229bee1e7275aaa41176dc6e1473a440eb0`.
This was validation drift, not production topology drift. The versioned module
and command exist to prevent recurrence.
